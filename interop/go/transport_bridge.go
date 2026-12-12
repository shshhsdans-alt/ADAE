package verifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"

	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"filippo.io/mldsa"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	// PQTLSObservationHeader is reserved for the trusted Go TLS terminator.
	PQTLSObservationHeader = "X-ADAE-PQ-TLS-Observation"
	PQTLSObservationSchema = "adae-pq-tls-observation/1"
	defaultPQTLSBodyLimit  = int64(4 << 20)
	defaultPQTLSProofAge   = 5 * time.Second
	maxPQTLSObservationLen = 32 * 1024
)

type pqTLSConnContextKey struct{}

type pqTLSConnContext struct {
	connection   *tls.Conn
	connectionID string
}

// PQTLSConnContext captures the exact TLS connection accepted by net/http.
// Install it as http.Server.ConnContext. A non-TLS connection is retained as
// an invalid context and is rejected by the middleware rather than guessed.
func PQTLSConnContext(ctx context.Context, conn net.Conn) context.Context {
	state := pqTLSConnContext{}
	if tlsConn, ok := conn.(*tls.Conn); ok {
		state.connection = tlsConn
		state.connectionID = randomPQTLSID()
	}
	return context.WithValue(ctx, pqTLSConnContextKey{}, state)
}

// PQTLSObservationClaims is the authenticated, request-scoped bridge payload.
// It deliberately contains no caller-supplied identity fields.
type PQTLSObservationClaims struct {
	SchemaVersion        string   `json:"schema_version"`
	IssuedAtMS           int64    `json:"issued_at_ms"`
	ExpiresAtMS          int64    `json:"expires_at_ms"`
	Nonce                string   `json:"nonce"`
	ConnectionID         string   `json:"connection_id"`
	RequestMethod        string   `json:"request_method"`
	RequestPath          string   `json:"request_path"`
	QuerySHA256          string   `json:"query_sha256"`
	BodySHA256           string   `json:"body_sha256"`
	ProxySPIFFEID        string   `json:"proxy_spiffe_id"`
	PeerSPIFFEID         string   `json:"peer_spiffe_id"`
	PeerCertificateHash  string   `json:"peer_certificate_sha256"`
	PeerCertificateChain []string `json:"peer_certificate_chain"`
	TLSVersion           string   `json:"tls_version"`
	NegotiatedGroup      string   `json:"negotiated_group"`
	PolicyDigest         string   `json:"policy_digest"`
	ObserverAttestation  string   `json:"observer_attestation"`
}

// PQTLSObservationMiddleware signs evidence taken from the accepted *tls.Conn,
// then forwards a fresh request with the reserved proof header. The secret is
// a proxy-to-ASGI process-boundary key, not a remote-attestation key.
func PQTLSObservationMiddleware(
	policy VerifiedCryptoPolicy,
	secret []byte,
	proxySPIFFEID string,
	next http.Handler,
	maxBodyBytes int64,
	proofAge time.Duration,
	observerKID string,
	observerKey *mldsa.PrivateKey,
) (http.Handler, error) {
	if policy.PolicyDigest() == "" || next == nil {
		return nil, errors.New("PQ TLS bridge requires a verified policy and an upstream handler")
	}
	if len(secret) < 32 {
		return nil, errors.New("PQ TLS bridge secret must be at least 32 bytes")
	}
	if observerKey == nil || !cryptoPolicyKIDPattern.MatchString(observerKID) {
		return nil, errors.New("PQ TLS bridge requires an independently provisioned ML-DSA observer key and key id")
	}
	proxyID, err := spiffeid.FromString(proxySPIFFEID)
	if err != nil || proxyID.String() != proxySPIFFEID {
		return nil, errors.New("PQ TLS bridge proxy SPIFFE ID must be canonical")
	}
	if maxBodyBytes == 0 {
		maxBodyBytes = defaultPQTLSBodyLimit
	}
	if maxBodyBytes < 0 || maxBodyBytes > 16<<20 {
		return nil, errors.New("PQ TLS bridge body limit must be between 1 byte and 16 MiB")
	}
	if proofAge == 0 {
		proofAge = defaultPQTLSProofAge
	}
	if proofAge < time.Second || proofAge > 10*time.Second {
		return nil, errors.New("PQ TLS bridge proof lifetime must be between 1 and 10 seconds")
	}
	key := append([]byte(nil), secret...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
			http.Error(w, "protocol upgrades are not supported by the PQ TLS transport bridge", http.StatusNotImplemented)
			return
		}
		if r.Header.Get("Trailer") != "" || len(r.Trailer) != 0 {
			http.Error(w, "HTTP request trailers are not supported by the PQ TLS transport bridge", http.StatusBadRequest)
			return
		}
		ctxValue, ok := r.Context().Value(pqTLSConnContextKey{}).(pqTLSConnContext)
		if !ok || ctxValue.connection == nil || ctxValue.connectionID == "" || r.TLS == nil {
			http.Error(w, "authenticated PQ TLS transport required", http.StatusForbidden)
			return
		}
		body, err := readPQTLSRequestBody(r, maxBodyBytes)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errPQTLSBodyTooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, "request body rejected", status)
			return
		}
		contentTypes := r.Header.Values("Content-Type")
		if len(contentTypes) > 1 {
			http.Error(w, "multiple content-type values are not supported", http.StatusBadRequest)
			return
		}
		contentType := ""
		if len(contentTypes) == 1 {
			contentType = contentTypes[0]
			if !isASCII(contentType) || strings.ContainsAny(contentType, "\r\n") {
				http.Error(w, "content-type is not a canonical ASCII value", http.StatusBadRequest)
				return
			}
		}
		proof, err := SignPQTLSObservation(policy, ctxValue.connection, ctxValue.connectionID, proxyID.String(), r.Method, r.URL.Path, r.URL.RawQuery, body, contentType, key, observerKID, observerKey, time.Now().UTC(), proofAge)
		if err != nil {
			http.Error(w, "PQ TLS policy denied", http.StatusForbidden)
			return
		}
		forwarded := r.Clone(r.Context())
		forwarded.Header = r.Header.Clone()
		forwarded.Header.Del(PQTLSObservationHeader)
		forwarded.Header.Set(PQTLSObservationHeader, proof)
		forwarded.Body = io.NopCloser(bytes.NewReader(body))
		forwarded.ContentLength = int64(len(body))
		next.ServeHTTP(w, forwarded)
	}), nil
}

var errPQTLSBodyTooLarge = errors.New("PQ TLS request body too large")

func readPQTLSRequestBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return []byte{}, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	closeErr := r.Body.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(body)) > limit {
		return nil, errPQTLSBodyTooLarge
	}
	return body, nil
}

// SignPQTLSObservation measures a completed connection and covers the exact
// method, decoded path, raw query hash and body hash that will be forwarded.
func SignPQTLSObservation(
	policy VerifiedCryptoPolicy,
	connection *tls.Conn,
	connectionID string,
	proxySPIFFEID string,
	method string,
	path string,
	query string,
	body []byte,
	contentType string,
	secret []byte,
	observerKID string,
	observerKey *mldsa.PrivateKey,
	now time.Time,
	lifetime time.Duration,
) (string, error) {
	if len(secret) < 32 || connection == nil || connectionID == "" || observerKey == nil || !cryptoPolicyKIDPattern.MatchString(observerKID) {
		return "", errors.New("PQ TLS observation source or ML-DSA observer signer is incomplete")
	}
	if !isASCII(contentType) || strings.ContainsAny(contentType, "\r\n") {
		return "", errors.New("PQ TLS content-type must be a single ASCII value")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if lifetime < time.Second || lifetime > 10*time.Second {
		return "", errors.New("PQ TLS observation lifetime is outside the accepted range")
	}
	if method == "" || len(method) > 16 || path == "" || len(path) > 4096 || len(query) > 8192 || len(body) > 16<<20 {
		return "", errors.New("PQ TLS request binding fields exceed their limits")
	}
	for _, character := range method {
		if character < 'A' || character > 'Z' {
			return "", errors.New("PQ TLS request method must use uppercase ASCII letters")
		}
	}
	proxyID, err := spiffeid.FromString(proxySPIFFEID)
	if err != nil || proxyID.String() != proxySPIFFEID {
		return "", errors.New("PQ TLS proxy SPIFFE ID is invalid")
	}
	policySnapshot := policy.PolicySnapshot()
	measurement, err := ObserveCryptoPolicyTLSConnection(policy, connection, policySnapshot.TargetSPIFFEID, now)
	if err != nil {
		return "", err
	}
	connectionState := connection.ConnectionState()
	if !connectionState.HandshakeComplete || len(connectionState.PeerCertificates) == 0 || len(connectionState.VerifiedChains) == 0 || len(connectionState.VerifiedChains[0]) == 0 {
		return "", errors.New("PQ TLS observation requires a completed, certificate-verified peer handshake")
	}
	// Send the chain the Go TLS stack actually verified (leaf through trust
	// anchor), not only the peer-supplied list. This preserves intermediates
	// fetched from the local SPIFFE bundle for independent ASGI verification.
	verifiedChain := connectionState.VerifiedChains[0]
	peerCertificateChain := make([]string, 0, len(verifiedChain))
	peerChainBytes := 0
	for _, certificate := range verifiedChain {
		peerChainBytes += len(certificate.Raw)
		if peerChainBytes > 16*1024 || len(peerCertificateChain) >= 8 {
			return "", errors.New("PQ TLS peer certificate chain exceeds the observation size limit")
		}
		peerCertificateChain = append(peerCertificateChain, base64.RawURLEncoding.EncodeToString(certificate.Raw))
	}
	leafDigest := sha256.Sum256(verifiedChain[0].Raw)
	if "sha256:"+hex.EncodeToString(leafDigest[:]) != measurement.PeerCertificateSHA256() {
		return "", errors.New("PQ TLS peer certificate changed between verification and proof creation")
	}
	nonce := randomPQTLSID()
	if nonce == "" {
		return "", errors.New("could not generate PQ TLS request nonce")
	}
	queryDigest := sha256.Sum256([]byte(query))
	bodyDigest := sha256.Sum256(body)
	expiresAt := now.Add(lifetime)
	if policy.ExpiresAt().Before(expiresAt) {
		expiresAt = policy.ExpiresAt()
	}
	if !expiresAt.After(now) {
		return "", errors.New("verified crypto policy expires before the transport proof can be valid")
	}
	requestDigest, err := CryptoPolicyTLSRequestDigest(method, path, query, body, contentType)
	if err != nil {
		return "", fmt.Errorf("canonicalize transport request binding: %w", err)
	}
	observerAttestation, _, err := SignCryptoPolicyTLSAttestation(
		policy, connection, policySnapshot.TargetSPIFFEID, connectionID, nonce, requestDigest,
		observerKID, observerKey, now, expiresAt,
	)
	if err != nil {
		return "", fmt.Errorf("sign independent ML-DSA transport observer attestation: %w", err)
	}
	claims := PQTLSObservationClaims{
		SchemaVersion:        PQTLSObservationSchema,
		IssuedAtMS:           now.UnixMilli(),
		ExpiresAtMS:          expiresAt.UnixMilli(),
		Nonce:                nonce,
		ConnectionID:         connectionID,
		RequestMethod:        method,
		RequestPath:          path,
		QuerySHA256:          "sha256:" + hex.EncodeToString(queryDigest[:]),
		BodySHA256:           "sha256:" + hex.EncodeToString(bodyDigest[:]),
		ProxySPIFFEID:        proxyID.String(),
		PeerSPIFFEID:         measurement.PeerSPIFFEID(),
		PeerCertificateHash:  measurement.PeerCertificateSHA256(),
		PeerCertificateChain: peerCertificateChain,
		TLSVersion:           measurement.TLSVersion(),
		NegotiatedGroup:      measurement.NegotiatedGroup(),
		PolicyDigest:         measurement.PolicyDigest(),
		ObserverAttestation:  observerAttestation,
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal PQ TLS observation: %w", err)
	}
	payloadEncoded := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := "v1." + payloadEncoded
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	proof := signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if len(proof) > maxPQTLSObservationLen {
		return "", errors.New("PQ TLS observation exceeds the header size limit")
	}
	return proof, nil
}

// CryptoPolicyTLSRequestDigest binds the exact HTTP representation forwarded
// to ASGI. Method/path are canonical transport values; query and body use raw
// byte digests; content-type is either the exact single header value or empty.
func CryptoPolicyTLSRequestDigest(method, path, query string, body []byte, contentType string) (string, error) {
	if method == "" || len(method) > 16 || path == "" || len(path) > 4096 ||
		len(query) > 8192 || len(body) > 16<<20 || !isASCII(contentType) ||
		strings.ContainsAny(contentType, "\r\n") {
		return "", errors.New("transport request binding fields exceed their canonical limits")
	}
	queryDigest := sha256.Sum256([]byte(query))
	bodyDigest := sha256.Sum256(body)
	document, err := json.Marshal(map[string]string{
		"profile":      "adae-transport-request-binding/1",
		"method":       method,
		"path":         path,
		"query_sha256": "sha256:" + hex.EncodeToString(queryDigest[:]),
		"body_sha256":  "sha256:" + hex.EncodeToString(bodyDigest[:]),
		"content_type": contentType,
	})
	if err != nil {
		return "", err
	}
	canonical, err := Canonicalize(document)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func randomPQTLSID() string {
	var bytes [32]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(bytes[:])
}
