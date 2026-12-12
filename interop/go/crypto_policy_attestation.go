package verifier

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"filippo.io/mldsa"
)

const (
	CryptoPolicyTLSAttestationProfile = "adae-transport-observer-attestation/1"
	cryptoPolicyTLSAttestationType    = "application/adae-transport-observer+jws"
	maxCryptoPolicyTLSAttestationTTL  = 30 * time.Second
)

var (
	transportConnectionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{16,128}$`)
	transportRequestNoncePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
)

// CryptoPolicyTLSAttestation is signed by an independently trusted observer
// key. It authenticates measured transport facts, not an application action;
// the ASGI host must still bind it to the authenticated action and principal.
type CryptoPolicyTLSAttestation struct {
	Profile               string `json:"profile"`
	ObserverKID           string `json:"observer_kid"`
	TenantID              string `json:"tenant_id"`
	PolicyID              string `json:"policy_id"`
	PolicyEpoch           int64  `json:"policy_epoch"`
	PolicyDigest          string `json:"policy_digest"`
	TransportConnectionID string `json:"transport_connection_id"`
	RequestNonce          string `json:"request_nonce"`
	RequestDigest         string `json:"request_digest"`
	PeerSPIFFEID          string `json:"peer_spiffe_id"`
	PeerCertificateSHA256 string `json:"peer_certificate_sha256"`
	TLSVersion            string `json:"tls_version"`
	NegotiatedGroup       string `json:"negotiated_group"`
	ObservedAt            int64  `json:"observed_at"`
	ExpiresAt             int64  `json:"expires_at"`
}

// SignCryptoPolicyTLSAttestation observes the actual completed TLS connection
// and signs the resulting facts with a dedicated observer ML-DSA key. The
// private key must be provisioned independently of the agent and policy key.
// The returned compact JWS is not an action authorization or an execution grant.
func SignCryptoPolicyTLSAttestation(
	policy VerifiedCryptoPolicy,
	connection *tls.Conn,
	expectedPeerSPIFFE string,
	connectionID string,
	requestNonce string,
	requestDigest string,
	observerKID string,
	observerKey *mldsa.PrivateKey,
	now time.Time,
	expiresAt time.Time,
) (string, CryptoPolicyTLSAttestation, error) {
	var empty CryptoPolicyTLSAttestation
	fail := func(reason string) (string, CryptoPolicyTLSAttestation, error) {
		return "", empty, errors.New("crypto_policy_attestation_denied: " + reason)
	}
	if observerKey == nil || !cryptoPolicyKIDPattern.MatchString(observerKID) {
		return fail("an observer ML-DSA key and valid key id are required")
	}
	if !transportConnectionIDPattern.MatchString(connectionID) {
		return fail("server-generated transport connection id is invalid")
	}
	if !transportRequestNoncePattern.MatchString(requestNonce) {
		return fail("per-request observer nonce is invalid")
	}
	if !cryptoPolicyDigestPattern.MatchString(requestDigest) {
		return fail("canonical request digest is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	expiresAt = expiresAt.UTC()
	if expiresAt.IsZero() || !expiresAt.After(now) || expiresAt.Sub(now) > maxCryptoPolicyTLSAttestationTTL || expiresAt.After(policy.expiresAt) {
		return fail("attestation expiry is invalid or exceeds its freshness bound or policy")
	}
	algorithm := ""
	parameters := observerKey.PublicKey().Parameters()
	switch {
	case parameters == mldsa.MLDSA44():
		algorithm = "ML-DSA-44"
	case parameters == mldsa.MLDSA65():
		algorithm = "ML-DSA-65"
	case parameters == mldsa.MLDSA87():
		algorithm = "ML-DSA-87"
	default:
		return fail("observer key uses an unsupported ML-DSA parameter set")
	}
	purpose := policy.policy.Purposes.EvidenceSignature
	if len(purpose.RequiredAlgorithms) != 1 || purpose.RequiredAlgorithms[0] != algorithm || !contains(purpose.AllowedAlgorithms, algorithm) {
		return fail("observer signing algorithm does not satisfy the verified evidence-signature policy")
	}
	observation, err := ObserveCryptoPolicyTLSConnection(policy, connection, expectedPeerSPIFFE, now)
	if err != nil {
		return "", empty, err
	}
	state := connection.ConnectionState()
	if len(state.PeerCertificates) == 0 || !expiresAt.Before(state.PeerCertificates[0].NotAfter) {
		return fail("attestation must expire before the peer SVID")
	}
	attestation := CryptoPolicyTLSAttestation{
		Profile:               CryptoPolicyTLSAttestationProfile,
		ObserverKID:           observerKID,
		TenantID:              policy.policy.TenantID,
		PolicyID:              policy.policy.PolicyID,
		PolicyEpoch:           policy.policy.Epoch,
		PolicyDigest:          observation.policyDigest,
		TransportConnectionID: connectionID,
		RequestNonce:          requestNonce,
		RequestDigest:         requestDigest,
		PeerSPIFFEID:          observation.peerSPIFFEID,
		PeerCertificateSHA256: observation.peerCertSHA256,
		TLSVersion:            observation.tlsVersion,
		NegotiatedGroup:       observation.negotiatedGroup,
		ObservedAt:            observation.observedAt.Unix(),
		ExpiresAt:             expiresAt.Unix(),
	}
	payload, err := json.Marshal(attestation)
	if err != nil {
		return fail("attestation serialization failed")
	}
	canonical, err := Canonicalize(payload)
	if err != nil {
		return fail("attestation canonicalization failed")
	}
	header, err := Canonicalize([]byte(fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":%q}`, algorithm, observerKID, cryptoPolicyTLSAttestationType)))
	if err != nil {
		return fail("protected header canonicalization failed")
	}
	encode := base64.RawURLEncoding.EncodeToString
	protectedSegment := encode(header)
	payloadSegment := encode(canonical)
	signingInput := []byte(protectedSegment + "." + payloadSegment)
	signature, err := observerKey.Sign(rand.Reader, signingInput, &mldsa.Options{})
	if err != nil {
		return fail("ML-DSA signing failed")
	}
	token := protectedSegment + "." + payloadSegment + "." + encode(signature)
	return token, attestation, nil
}

// CryptoPolicyTLSAttestationDigest returns a stable digest for diagnostics and
// cross-language conformance tests. Signature verification is still required.
func CryptoPolicyTLSAttestationDigest(token string) string {
	digest := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(digest[:])
}
