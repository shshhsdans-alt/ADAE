package main

import (
	"bytes"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validConfig() proxyConfig {
	return proxyConfig{
		ListenAddress:               "127.0.0.1:8443",
		UpstreamUnixSocket:          "/run/adae/asgi.sock",
		SPIFFEWorkloadAPISocket:     "/run/spire/sockets/agent.sock",
		ServerSPIFFEID:              "spiffe://example.org/ns/prod/sa/adae-pq-proxy",
		ServerName:                  "adae-proxy.example.org",
		TrustDomain:                 "example.org",
		PolicyJWSFile:               "/etc/adae/policy.jws",
		PolicyPublicKeyFile:         "/etc/adae/policy.pub",
		PolicyKeyID:                 "policy-root",
		PolicyKeyAlgorithm:          "ML-DSA-65",
		PolicyKeyIssuer:             "security-root",
		PolicyKeyNotBefore:          "2026-01-01T00:00:00Z",
		PolicyKeyNotAfter:           "2027-01-01T00:00:00Z",
		PolicyKeyRevoked:            boolPointer(false),
		TenantID:                    "tenant-123",
		PeerSPIFFEID:                "spiffe://example.org/ns/prod/sa/agent",
		MinimumPolicyEpoch:          1,
		BridgeSecretFile:            "/etc/adae/bridge.secret",
		ObserverKeyID:               "adae-observer-2026",
		ObserverKeyAlgorithm:        "ML-DSA-65",
		ObserverPrivateKeyFile:      "/etc/adae/observer.seed",
		EdgeAuthorizationSecretFile: "/etc/adae/edge.secret",
	}
}

func boolPointer(value bool) *bool { return &value }

func TestProxyTLSConfigRequiresFreshVerifiedClientCertificateHandshakes(t *testing.T) {
	config := newPQTLSConfig([]tls.CurveID{tls.X25519MLKEM768})
	if !config.SessionTicketsDisabled {
		t.Fatal("TLS session tickets must be disabled so each connection rechecks the client certificate and revocation state")
	}
	if config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("proxy must require TLS 1.3 only: min=%d max=%d", config.MinVersion, config.MaxVersion)
	}
	if config.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("proxy must require a verified client certificate: %v", config.ClientAuth)
	}
	if len(config.NextProtos) != 1 || config.NextProtos[0] != "http/1.1" {
		t.Fatalf("proxy ALPN must be constrained to HTTP/1.1: %v", config.NextProtos)
	}
}

func TestProxyConfigRequiresAllTrustedInputsAndAbsolutePaths(t *testing.T) {
	config := validConfig()
	if err := validateConfig(config); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	config.EdgeAuthorizationSecretFile = ""
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("missing edge secret path was accepted: %v", err)
	}
	config = validConfig()
	config.PolicyKeyRevoked = nil
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "explicitly set") {
		t.Fatalf("missing signing-key revocation state was accepted: %v", err)
	}
	config = validConfig()
	config.MinimumPolicyEpoch = 0
	if err := validateConfig(config); err == nil {
		t.Fatal("policy epoch zero was accepted")
	}
	config = validConfig()
	config.UpstreamUnixSocket = "asgi.sock"
	if err := validateConfig(config); err == nil {
		t.Fatal("relative UDS path was accepted")
	}
}

func TestProxyConfigRejectsUnknownPropertiesAndTrailingValues(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "proxy.json")
	if err := os.WriteFile(path, []byte(`{"listen_address":"127.0.0.1:8443","unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("unknown configuration property was accepted")
	}
	if err := os.WriteFile(path, []byte(`{} {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing JSON object was accepted: %v", err)
	}
}

func TestProxyConfigRejectsInsecureFilesAndSymlinks(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "proxy.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("group/world-writable config file was accepted: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "proxy-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := loadConfig(link); err == nil {
		t.Fatal("symlink config file was accepted")
	}
}

func TestSecretFilesRequireDocumentedOwnerOnlyModes(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "bridge.secret")
	content := []byte(strings.Repeat("s", 48))
	if err := os.WriteFile(path, content, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecureFile(path, 4096, true); err == nil || !strings.Contains(err.Error(), "0400 or 0600") {
		t.Fatalf("owner-executable secret file was accepted: %v", err)
	}
	for _, mode := range []os.FileMode{0o400, 0o600} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		got, err := readSecureFile(path, 4096, true)
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("documented secret mode %04o rejected: %v", mode, err)
		}
	}
}

func TestProxyOnlyEnablesNamedGroupsImplementedByGoTLS(t *testing.T) {
	curves, err := supportedPQGroups([]string{"X25519MLKEM768"})
	if err != nil || len(curves) != 1 || curves[0] != tls.X25519MLKEM768 {
		t.Fatalf("supported Go hybrid group was not selected: %v %v", curves, err)
	}
	for _, group := range []string{"X25519", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", ""} {
		if _, err := supportedPQGroups([]string{group}); err == nil {
			t.Fatalf("unsupported or classical group %q was accepted", group)
		}
	}
}

func TestTrustedPolicyKeyValidityTimesMustBeExplicitUTC(t *testing.T) {
	if _, err := parseTrustedKeyTime("2026-01-01T00:00:00+00:00"); err == nil {
		t.Fatal("non-Z UTC timestamp was accepted")
	}
	if _, err := parseTrustedKeyTime("not-a-time"); err == nil {
		t.Fatal("malformed timestamp was accepted")
	}
	if parsed, err := parseTrustedKeyTime("2026-01-01T00:00:00Z"); err != nil || parsed.Location() != time.UTC {
		t.Fatalf("valid UTC timestamp was rejected: %v %v", parsed, err)
	}
}

func TestValidateUpstreamSocketRequiresPrivateSameUserUnixSocket(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "asgi.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateUpstreamSocket(path); err != nil {
		t.Fatalf("valid private same-user UDS rejected: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := validateUpstreamSocket(path); err == nil {
		t.Fatal("group/world-accessible UDS was accepted")
	}
}

func TestValidateUpstreamSocketRejectsSymlinkedParent(t *testing.T) {
	directory := t.TempDir()
	realDirectory := filepath.Join(directory, "real")
	if err := os.Mkdir(realDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	linkedDirectory := filepath.Join(directory, "linked")
	if err := os.Symlink(realDirectory, linkedDirectory); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := validateUpstreamSocket(filepath.Join(linkedDirectory, "asgi.sock")); err == nil {
		t.Fatal("symlinked UDS parent directory was accepted")
	}
}
