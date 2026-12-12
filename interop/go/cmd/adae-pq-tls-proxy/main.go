package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/mldsa"

	verifier "github.com/shshhsdans-alt/ADAE/interop/go"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const maxConfigBytes = 64 * 1024

type proxyConfig struct {
	ListenAddress               string `json:"listen_address"`
	UpstreamUnixSocket          string `json:"upstream_unix_socket"`
	SPIFFEWorkloadAPISocket     string `json:"spiffe_workload_api_socket"`
	ServerSPIFFEID              string `json:"server_spiffe_id"`
	ServerName                  string `json:"server_name"`
	TrustDomain                 string `json:"trust_domain"`
	PolicyJWSFile               string `json:"policy_jws_file"`
	PolicyPublicKeyFile         string `json:"policy_public_key_file"`
	PolicyKeyID                 string `json:"policy_key_id"`
	PolicyKeyAlgorithm          string `json:"policy_key_algorithm"`
	PolicyKeyIssuer             string `json:"policy_key_issuer"`
	PolicyKeyNotBefore          string `json:"policy_key_not_before"`
	PolicyKeyNotAfter           string `json:"policy_key_not_after"`
	PolicyKeyRevoked            *bool  `json:"policy_key_revoked"`
	TenantID                    string `json:"tenant_id"`
	PeerSPIFFEID                string `json:"peer_spiffe_id"`
	MinimumPolicyEpoch          int64  `json:"minimum_policy_epoch"`
	ParentPolicyDigest          string `json:"parent_policy_digest"`
	BridgeSecretFile            string `json:"bridge_secret_file"`
	ObserverKeyID               string `json:"observer_key_id"`
	ObserverKeyAlgorithm        string `json:"observer_key_algorithm"`
	ObserverPrivateKeyFile      string `json:"observer_private_key_file"`
	EdgeAuthorizationSecretFile string `json:"edge_authorization_secret_file"`
	PolicyMaxLifetimeSeconds    int64  `json:"policy_max_lifetime_seconds"`
}

func main() {
	configPath := flag.String("config", "", "absolute path to the protected proxy JSON configuration")
	flag.Parse()
	if *configPath == "" {
		fatal(errors.New("--config is required"))
	}
	if err := run(*configPath); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "adae-pq-tls-proxy:", err)
	os.Exit(1)
}

func run(configPath string) error {
	config, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	if err := validateConfig(config); err != nil {
		return err
	}
	secret, err := readSecureFile(config.BridgeSecretFile, 4096, true)
	if err != nil {
		return fmt.Errorf("read process-boundary secret: %w", err)
	}
	edgeSecret, err := readSecureFile(config.EdgeAuthorizationSecretFile, 4096, true)
	if err != nil {
		return fmt.Errorf("read ASGI edge-authorization secret: %w", err)
	}
	if len(edgeSecret) < 32 || !isASCII(edgeSecret) || strings.ContainsAny(string(edgeSecret), "\r\n") {
		return errors.New("ASGI edge-authorization secret must be at least 32 ASCII bytes without line breaks")
	}
	jwsBytes, err := readSecureFile(config.PolicyJWSFile, 64*1024, false)
	if err != nil {
		return fmt.Errorf("read signed crypto policy: %w", err)
	}
	if !isASCII(jwsBytes) {
		return errors.New("crypto-policy JWS must contain only ASCII bytes")
	}
	publicKeyText, err := readSecureFile(config.PolicyPublicKeyFile, 16*1024, false)
	if err != nil {
		return fmt.Errorf("read policy public key: %w", err)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(publicKeyText)))
	if err != nil {
		return fmt.Errorf("decode policy ML-DSA public key: %w", err)
	}
	maxLifetime := time.Duration(config.PolicyMaxLifetimeSeconds) * time.Second
	if config.PolicyMaxLifetimeSeconds == 0 {
		maxLifetime = 30 * 24 * time.Hour
	}
	keyNotBefore, err := parseTrustedKeyTime(config.PolicyKeyNotBefore)
	if err != nil {
		return fmt.Errorf("parse trusted policy-key not-before: %w", err)
	}
	keyNotAfter, err := parseTrustedKeyTime(config.PolicyKeyNotAfter)
	if err != nil {
		return fmt.Errorf("parse trusted policy-key not-after: %w", err)
	}
	verifiedPolicy, err := verifier.VerifyCryptoPolicy(verifier.CryptoPolicyVerifyInput{
		CompactJWS: strings.TrimSpace(string(jwsBytes)),
		TrustedKeys: map[string]verifier.CryptoPolicyTrustedKey{
			config.PolicyKeyID: {
				KID:            config.PolicyKeyID,
				Algorithm:      config.PolicyKeyAlgorithm,
				Issuer:         config.PolicyKeyIssuer,
				PublicKeyBytes: publicKey,
				NotBefore:      &keyNotBefore,
				NotAfter:       &keyNotAfter,
				Revoked:        *config.PolicyKeyRevoked,
			},
		},
		ExpectedTenantID:     config.TenantID,
		ExpectedTargetSPIFFE: config.PeerSPIFFEID,
		MinimumEpoch:         config.MinimumPolicyEpoch,
		ExpectedParentDigest: config.ParentPolicyDigest,
		Now:                  time.Now().UTC(),
		MaxPolicyLifetime:    maxLifetime,
	})
	if err != nil {
		return fmt.Errorf("verify signed ML-DSA crypto policy: %w", err)
	}
	groups := verifiedPolicy.PolicySnapshot().Purposes.TLSKeyEstablishment.AllowedGroups
	curvePreferences, err := supportedPQGroups(groups)
	if err != nil {
		return err
	}
	if verifiedPolicy.PolicySnapshot().TargetSPIFFEID != config.PeerSPIFFEID {
		return errors.New("verified policy target does not match the configured TLS peer")
	}
	observerSeed, err := readSecureFile(config.ObserverPrivateKeyFile, mldsa.PrivateKeySize, true)
	if err != nil {
		return fmt.Errorf("read protected ML-DSA observer key seed: %w", err)
	}
	if len(observerSeed) != mldsa.PrivateKeySize {
		return fmt.Errorf("ML-DSA observer key seed must be exactly %d bytes", mldsa.PrivateKeySize)
	}
	observerParameters := map[string]mldsa.Parameters{
		"ML-DSA-44": mldsa.MLDSA44(),
		"ML-DSA-65": mldsa.MLDSA65(),
		"ML-DSA-87": mldsa.MLDSA87(),
	}[config.ObserverKeyAlgorithm]
	observerKey, err := mldsa.NewPrivateKey(observerParameters, observerSeed)
	for index := range observerSeed {
		observerSeed[index] = 0
	}
	if err != nil {
		return fmt.Errorf("decode ML-DSA observer key seed: %w", err)
	}
	evidencePolicy := verifiedPolicy.PolicySnapshot().Purposes.EvidenceSignature
	if len(evidencePolicy.RequiredAlgorithms) != 1 || evidencePolicy.RequiredAlgorithms[0] != config.ObserverKeyAlgorithm || !containsPolicyAlgorithm(evidencePolicy.AllowedAlgorithms, config.ObserverKeyAlgorithm) {
		return errors.New("observer key algorithm does not satisfy the verified policy evidence-signature requirement")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if !filepath.IsAbs(config.SPIFFEWorkloadAPISocket) {
		return errors.New("SPIFFE Workload API socket path must be absolute")
	}
	workloadSource, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(
		workloadapi.WithAddr("unix://"+config.SPIFFEWorkloadAPISocket),
	))
	if err != nil {
		return fmt.Errorf("connect to SPIFFE X.509 Workload API: %w", err)
	}
	defer workloadSource.Close()

	serverIdentity, err := spiffeid.FromString(config.ServerSPIFFEID)
	if err != nil || serverIdentity.String() != config.ServerSPIFFEID || serverIdentity.TrustDomain().String() != config.TrustDomain {
		return errors.New("configured proxy server SPIFFE ID is not canonical or is outside the trust domain")
	}
	peerIdentity, err := spiffeid.FromString(config.PeerSPIFFEID)
	if err != nil || peerIdentity.String() != config.PeerSPIFFEID || peerIdentity.TrustDomain().String() != config.TrustDomain {
		return errors.New("configured peer SPIFFE ID is not canonical or is outside the trust domain")
	}

	upstreamURL, _ := url.Parse("http://adae.internal")
	upstreamTransport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, "unix", config.UpstreamUnixSocket)
		},
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression:    true,
	}
	defer upstreamTransport.CloseIdleConnections()
	reverseProxy := httputil.NewSingleHostReverseProxy(upstreamURL)
	reverseProxy.Transport = upstreamTransport
	reverseProxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "ADAE upstream unavailable", http.StatusBadGateway)
	}
	trustedUpstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded := r.Clone(r.Context())
		forwarded.Header = r.Header.Clone()
		forwarded.Header.Del("X-ADAE-Edge-Authorization")
		forwarded.Header.Set("X-ADAE-Edge-Authorization", string(edgeSecret))
		reverseProxy.ServeHTTP(w, forwarded)
	})
	bridge, err := verifier.PQTLSObservationMiddleware(
		verifiedPolicy,
		secret,
		config.ServerSPIFFEID,
		trustedUpstream,
		4<<20,
		5*time.Second,
		config.ObserverKeyID,
		observerKey,
	)
	if err != nil {
		return fmt.Errorf("configure PQ TLS observation middleware: %w", err)
	}

	baseTLSConfig := newPQTLSConfig(curvePreferences)
	baseTLSConfig.GetConfigForClient = func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
		certificate, clientRoots, err := currentServerSVID(workloadSource, config.ServerSPIFFEID, config.ServerName, config.TrustDomain)
		if err != nil {
			return nil, fmt.Errorf("refresh SPIRE server identity/trust before handshake: %w", err)
		}
		clientTLSConfig := newPQTLSConfig(curvePreferences)
		clientTLSConfig.Certificates = []tls.Certificate{certificate}
		clientTLSConfig.ClientCAs = clientRoots
		return clientTLSConfig, nil
	}
	if err := validateUpstreamSocket(config.UpstreamUnixSocket); err != nil {
		return fmt.Errorf("validate private ASGI Unix socket: %w", err)
	}
	listener, err := net.Listen("tcp", config.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen on configured PQ TLS address: %w", err)
	}
	defer listener.Close()
	server := &http.Server{
		Handler:           bridge,
		ConnContext:       verifier.PQTLSConnContext,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Serve(tls.NewListener(listener, baseTLSConfig))
	}()
	fmt.Fprintf(os.Stderr, "ADAE PQ TLS proxy listening on %s; policy=%s; target=%s; groups=%s\n",
		config.ListenAddress, verifiedPolicy.PolicyDigest(), config.PeerSPIFFEID, strings.Join(groups, ","))
	select {
	case err := <-serverErr:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("PQ TLS proxy stopped: %w", err)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return fmt.Errorf("gracefully stop PQ TLS proxy: %w", err)
		}
		if err := <-serverErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("PQ TLS proxy shutdown: %w", err)
		}
	}
	return nil
}

// newPQTLSConfig enforces a fresh TLS 1.3 mutual-authenticated handshake
// for every accepted connection. Disabling session tickets prevents a
// resumed session from bypassing a new client-certificate/CRL evaluation.
func newPQTLSConfig(curvePreferences []tls.CurveID) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		CurvePreferences:       append([]tls.CurveID(nil), curvePreferences...),
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
	}
}

func loadConfig(path string) (proxyConfig, error) {
	var config proxyConfig
	if !filepath.IsAbs(path) {
		return config, errors.New("proxy config path must be absolute")
	}
	data, err := readSecureFile(path, maxConfigBytes, false)
	if err != nil {
		return config, fmt.Errorf("read proxy config: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, fmt.Errorf("decode proxy config: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return config, errors.New("proxy config contains trailing JSON values")
	}
	return config, nil
}

func validObserverKID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == ':' || character == '-') {
			return false
		}
	}
	return true
}

func containsPolicyAlgorithm(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func validateConfig(config proxyConfig) error {
	for name, value := range map[string]string{
		"listen_address":                 config.ListenAddress,
		"upstream_unix_socket":           config.UpstreamUnixSocket,
		"spiffe_workload_api_socket":     config.SPIFFEWorkloadAPISocket,
		"server_spiffe_id":               config.ServerSPIFFEID,
		"server_name":                    config.ServerName,
		"trust_domain":                   config.TrustDomain,
		"policy_jws_file":                config.PolicyJWSFile,
		"policy_public_key_file":         config.PolicyPublicKeyFile,
		"policy_key_id":                  config.PolicyKeyID,
		"policy_key_algorithm":           config.PolicyKeyAlgorithm,
		"policy_key_issuer":              config.PolicyKeyIssuer,
		"policy_key_not_before":          config.PolicyKeyNotBefore,
		"policy_key_not_after":           config.PolicyKeyNotAfter,
		"tenant_id":                      config.TenantID,
		"peer_spiffe_id":                 config.PeerSPIFFEID,
		"bridge_secret_file":             config.BridgeSecretFile,
		"observer_key_id":                config.ObserverKeyID,
		"observer_key_algorithm":         config.ObserverKeyAlgorithm,
		"observer_private_key_file":      config.ObserverPrivateKeyFile,
		"edge_authorization_secret_file": config.EdgeAuthorizationSecretFile,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("proxy config %s is required", name)
		}
	}
	if !filepath.IsAbs(config.UpstreamUnixSocket) || !filepath.IsAbs(config.SPIFFEWorkloadAPISocket) {
		return errors.New("upstream and Workload API socket paths must be absolute")
	}
	for label, value := range map[string]string{
		"policy_jws_file":                config.PolicyJWSFile,
		"policy_public_key_file":         config.PolicyPublicKeyFile,
		"bridge_secret_file":             config.BridgeSecretFile,
		"observer_private_key_file":      config.ObserverPrivateKeyFile,
		"edge_authorization_secret_file": config.EdgeAuthorizationSecretFile,
	} {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("%s must be an absolute path", label)
		}
	}
	if !validObserverKID(config.ObserverKeyID) {
		return errors.New("observer_key_id must be a valid bounded key identifier")
	}
	if config.ObserverKeyAlgorithm != "ML-DSA-44" && config.ObserverKeyAlgorithm != "ML-DSA-65" && config.ObserverKeyAlgorithm != "ML-DSA-87" {
		return errors.New("observer_key_algorithm must be ML-DSA-44, ML-DSA-65 or ML-DSA-87")
	}
	if config.PolicyKeyRevoked == nil {
		return errors.New("policy_key_revoked must be explicitly set to false or true")
	}
	if config.MinimumPolicyEpoch < 1 {
		return errors.New("minimum_policy_epoch must be positive")
	}
	if config.PolicyMaxLifetimeSeconds < 0 || config.PolicyMaxLifetimeSeconds > int64((30*24*time.Hour)/time.Second) {
		return errors.New("policy_max_lifetime_seconds must be between 1 and 2592000 when set")
	}
	if config.TrustDomain == "" || config.TenantID == "" {
		return errors.New("trust_domain and tenant_id are required")
	}
	return nil
}

func parseTrustedKeyTime(value string) (time.Time, error) {
	if !strings.HasSuffix(value, "Z") {
		return time.Time{}, errors.New("trusted-key validity timestamps must be UTC RFC 3339 values ending in Z")
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, errors.New("trusted-key validity timestamp is malformed")
	}
	return parsed.UTC(), nil
}

func validateUpstreamSocket(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("ASGI Unix socket path must be absolute")
	}
	parentPath := filepath.Clean(filepath.Dir(path))
	resolvedParent, err := filepath.EvalSymlinks(parentPath)
	if err != nil {
		return err
	}
	if resolvedParent != parentPath {
		return errors.New("ASGI Unix socket parent path must not contain symlinks or dot segments")
	}
	parent, err := os.Lstat(parentPath)
	if err != nil {
		return err
	}
	parentOwner, ok := parent.Sys().(*syscall.Stat_t)
	if !parent.IsDir() || !ok || int(parentOwner.Uid) != os.Getuid() ||
		parent.Mode().Perm()&0o077 != 0 || parent.Mode().Perm()&0o700 != 0o700 {
		return errors.New("ASGI Unix socket parent directory must be service-owned and private (0700 or stricter)")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("ASGI upstream path is not a Unix socket")
	}
	if info.Mode().Perm() != 0o600 {
		return errors.New("ASGI upstream Unix socket must have mode 0600")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Getuid() {
		return errors.New("ASGI upstream Unix socket must be owned by the proxy service user")
	}
	return nil
}

func readSecureFile(path string, maximum int64, secret bool) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("file path must be absolute")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maximum {
		return nil, errors.New("file has an invalid type or size")
	}
	if secret && info.Mode().Perm() != 0o400 && info.Mode().Perm() != 0o600 {
		return nil, errors.New("secret file must have mode 0400 or 0600")
	}
	if !secret && info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("policy/config file must not be group/world writable")
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() || int64(len(data)) > maximum {
		return nil, errors.New("file changed during read or exceeded its size limit")
	}
	return data, nil
}

func isASCII(value []byte) bool {
	for _, char := range value {
		if char > 0x7f {
			return false
		}
	}
	return true
}

func supportedPQGroups(groups []string) ([]tls.CurveID, error) {
	if len(groups) == 0 {
		return nil, errors.New("verified crypto policy contains no TLS key-establishment groups")
	}
	curves := make([]tls.CurveID, 0, len(groups))
	for _, group := range groups {
		switch group {
		case "X25519MLKEM768":
			curves = append(curves, tls.X25519MLKEM768)
		default:
			return nil, fmt.Errorf("Go crypto/tls does not implement policy group %q in this build; refusing fallback", group)
		}
	}
	return curves, nil
}

func currentServerSVID(source *workloadapi.X509Source, expectedID, serverName, trustDomain string) (tls.Certificate, *x509.CertPool, error) {
	svid, err := source.GetX509SVID()
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("fetch proxy X.509-SVID: %w", err)
	}
	if svid.ID.String() != expectedID || len(svid.Certificates) == 0 {
		return tls.Certificate{}, nil, errors.New("SPIRE returned an unexpected or empty proxy X.509-SVID")
	}
	leaf := svid.Certificates[0]
	now := time.Now().UTC()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.IsCA {
		return tls.Certificate{}, nil, errors.New("proxy X.509-SVID leaf is expired, not yet valid or a CA")
	}
	hasDNSName := false
	for _, dnsName := range leaf.DNSNames {
		if dnsName == serverName {
			hasDNSName = true
			break
		}
	}
	if !hasDNSName {
		return tls.Certificate{}, nil, errors.New("proxy X.509-SVID does not contain the configured DNS SAN")
	}
	certPEM, keyPEM, err := svid.Marshal()
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("marshal proxy X.509-SVID: %w", err)
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("load proxy X.509-SVID keypair: %w", err)
	}
	domain, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	bundle, err := source.GetX509BundleForTrustDomain(domain)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("read current SPIFFE trust bundle: %w", err)
	}
	roots := x509.NewCertPool()
	for _, authority := range bundle.X509Authorities() {
		roots.AddCert(authority)
	}
	if len(bundle.X509Authorities()) == 0 {
		return tls.Certificate{}, nil, errors.New("current SPIFFE X.509 trust bundle is empty")
	}
	return certificate, roots, nil
}
