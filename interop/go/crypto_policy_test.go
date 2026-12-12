package verifier

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/mldsa"
	"testing"
	"time"
)

type cryptoPolicyTestVector struct {
	Algorithm       string `json:"algorithm"`
	KID             string `json:"kid"`
	Issuer          string `json:"issuer"`
	TenantID        string `json:"tenant_id"`
	TargetSPIFFEID  string `json:"target_spiffe_id"`
	MinimumEpoch    int64  `json:"minimum_epoch"`
	Now             string `json:"now"`
	PublicKeyBase64 string `json:"public_key_b64u"`
	CompactJWS      string `json:"compact_jws"`
}

func loadCryptoPolicyTestVector(t *testing.T) cryptoPolicyTestVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "crypto_policy_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector cryptoPolicyTestVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func cryptoPolicyInputFromVector(t *testing.T, vector cryptoPolicyTestVector) CryptoPolicyVerifyInput {
	t.Helper()
	publicKey, err := base64.RawURLEncoding.DecodeString(vector.PublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339Nano, vector.Now)
	if err != nil {
		t.Fatal(err)
	}
	return CryptoPolicyVerifyInput{
		CompactJWS: vector.CompactJWS,
		TrustedKeys: map[string]CryptoPolicyTrustedKey{
			vector.KID: {
				KID: vector.KID, Algorithm: vector.Algorithm, Issuer: vector.Issuer,
				PublicKeyBytes: publicKey,
			},
		},
		ExpectedTenantID: vector.TenantID, ExpectedTargetSPIFFE: vector.TargetSPIFFEID,
		MinimumEpoch: vector.MinimumEpoch, Now: now,
	}
}

// liveCryptoPolicyForTest creates a short-lived, freshly signed policy for
// tests that exercise time.Now()-based runtime enforcement. The fixed
// interop vectors intentionally keep their historical timestamps.
func liveCryptoPolicyForTest(t *testing.T) VerifiedCryptoPolicy {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	issued := now.Format(time.RFC3339)
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ephemeral ML-DSA test key: %v", err)
	}
	const kid = "live-test-ml-dsa-65"
	const issuer = "urn:adae:crypto-policy-authority:live-test"
	const tenant = "interop-tenant"
	const target = "spiffe://example.org/ns/prod/sa/interop-agent"
	pqOnly := func() CryptoPolicySignaturePurpose {
		return CryptoPolicySignaturePurpose{
			RequiredAlgorithms: []string{"ML-DSA-65"},
			AllowedAlgorithms:  []string{"ML-DSA-65"},
		}
	}
	policy := CryptoPolicyPayload{
		SchemaVersion:  CryptoPolicySchemaVersion,
		PolicyID:       "live-transport-test-policy",
		Issuer:         issuer,
		TenantID:       tenant,
		TargetSPIFFEID: target,
		Epoch:          1,
		IssuedAt:       issued,
		NotBefore:      issued,
		ExpiresAt:      now.Add(24 * time.Hour).Format(time.RFC3339),
		Purposes: CryptoPolicyPurposes{
			TLSKeyEstablishment: CryptoPolicyTLSKeyEstablishment{
				AllowedGroups: []string{"X25519MLKEM768", "SecP256r1MLKEM768"},
			},
			DelegationSignature: pqOnly(),
			RevocationSignature: pqOnly(),
			EvidenceSignature:   pqOnly(),
		},
	}
	payloadRaw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	payloadCanonical, err := Canonicalize(payloadRaw)
	if err != nil {
		t.Fatalf("canonicalize live test policy: %v", err)
	}
	headerRaw, err := json.Marshal(map[string]string{
		"alg": "ML-DSA-65", "kid": kid, "typ": cryptoPolicyJWSContentType,
	})
	if err != nil {
		t.Fatal(err)
	}
	headerCanonical, err := Canonicalize(headerRaw)
	if err != nil {
		t.Fatalf("canonicalize live test JWS header: %v", err)
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerCanonical)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadCanonical)
	signingInput := encodedHeader + "." + encodedPayload
	signature, err := privateKey.Sign(nil, []byte(signingInput), &mldsa.Options{Context: ""})
	if err != nil {
		t.Fatalf("sign live test policy: %v", err)
	}
	compact := signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	verified, err := VerifyCryptoPolicy(CryptoPolicyVerifyInput{
		CompactJWS: compact,
		TrustedKeys: map[string]CryptoPolicyTrustedKey{
			kid: {
				KID: kid, Algorithm: "ML-DSA-65", Issuer: issuer,
				PublicKeyBytes: privateKey.PublicKey().Bytes(),
			},
		},
		ExpectedTenantID: tenant, ExpectedTargetSPIFFE: target,
		MinimumEpoch: 1, Now: now,
	})
	if err != nil {
		t.Fatalf("verify freshly signed live test policy: %v", err)
	}
	return verified
}

func TestCryptoPolicyVerifiesPythonRFC9964Vector(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	input := cryptoPolicyInputFromVector(t, vector)
	verified, err := VerifyCryptoPolicy(input)
	if err != nil {
		t.Fatalf("Python-generated ML-DSA policy vector failed Go verification: %v", err)
	}
	if verified.SigningAlgorithm() != "ML-DSA-65" || verified.SigningKID() != vector.KID {
		t.Fatalf("unexpected signature profile: %+v", verified)
	}
	if verified.PolicySnapshot().PolicyID != "interop-ml-dsa-65-vector" || verified.PolicySnapshot().Epoch != 1 {
		t.Fatalf("unexpected verified policy: %+v", verified.PolicySnapshot())
	}
	if verified.PolicyDigest() == "" || !strings.HasPrefix(verified.PolicyDigest(), "sha256:") {
		t.Fatalf("missing canonical policy digest: %q", verified.PolicyDigest())
	}
}

func TestCryptoPolicyRejectsTamperingScopeRollbackAndRevokedKey(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	input := cryptoPolicyInputFromVector(t, vector)
	input.CompactJWS = input.CompactJWS[:len(input.CompactJWS)-1] + "A"
	if _, err := VerifyCryptoPolicy(input); err == nil || !strings.Contains(err.Error(), "signature_invalid") {
		t.Fatalf("tampered policy was not rejected as a signature failure: %v", err)
	}

	input = cryptoPolicyInputFromVector(t, vector)
	input.ExpectedTenantID = "other-tenant"
	if _, err := VerifyCryptoPolicy(input); err == nil || !strings.Contains(err.Error(), "scope_invalid") {
		t.Fatalf("tenant scope mismatch was not rejected: %v", err)
	}

	input = cryptoPolicyInputFromVector(t, vector)
	input.MinimumEpoch = 2
	if _, err := VerifyCryptoPolicy(input); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("policy rollback was not rejected: %v", err)
	}

	input = cryptoPolicyInputFromVector(t, vector)
	key := input.TrustedKeys[vector.KID]
	key.Revoked = true
	input.TrustedKeys[vector.KID] = key
	if _, err := VerifyCryptoPolicy(input); err == nil || !strings.Contains(err.Error(), "key_untrusted") {
		t.Fatalf("revoked policy key was not rejected: %v", err)
	}
}

func TestCryptoPolicyEnforcesTLSAndApplicationSignatureAlgorithms(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	verified, err := VerifyCryptoPolicy(cryptoPolicyInputFromVector(t, vector))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCryptoPolicyTLSAt(verified, "TLSv1.3", "X25519MLKEM768", verified.NotBefore()); err != nil {
		t.Fatalf("allowed hybrid TLS group was rejected: %v", err)
	}
	if err := CheckCryptoPolicyTLSAt(verified, "TLSv1.2", "X25519MLKEM768", verified.NotBefore()); err == nil {
		t.Fatal("classical TLS version was unexpectedly accepted")
	}
	if err := CheckCryptoPolicyTLSAt(verified, "TLSv1.3", "secp256r1", verified.NotBefore()); err == nil {
		t.Fatal("classical-only negotiated group was unexpectedly accepted")
	}
	if err := CheckCryptoPolicySignatureAlgorithms(verified, "delegation_signature", []string{"ML-DSA-65"}, verified.NotBefore()); err != nil {
		t.Fatalf("required ML-DSA signature was rejected: %v", err)
	}
	if err := CheckCryptoPolicySignatureAlgorithms(verified, "delegation_signature", []string{"ML-DSA-65"}, verified.ExpiresAt()); err == nil || !strings.Contains(err.Error(), "not currently valid") {
		t.Fatalf("expired policy was not denied by the signature policy gate: %v", err)
	}
	if err := CheckCryptoPolicySignatureAlgorithms(verified, "delegation_signature", []string{"EdDSA"}, verified.NotBefore()); err == nil {
		t.Fatal("classical-only signature was unexpectedly accepted")
	}
	if err := CheckCryptoPolicySignatureAlgorithms(verified, "delegation_signature", []string{"ML-DSA-65", "EdDSA"}, verified.NotBefore()); err == nil {
		t.Fatal("unapproved legacy signature was unexpectedly accepted")
	}
}

func TestCryptoPolicyTLSDecisionChecksPolicyValidityWindow(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	verified, err := VerifyCryptoPolicy(cryptoPolicyInputFromVector(t, vector))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCryptoPolicyTLSAt(verified, "TLSv1.3", "X25519MLKEM768", verified.NotBefore()); err != nil {
		t.Fatalf("not_before boundary should be inclusive: %v", err)
	}
	if err := CheckCryptoPolicyTLSAt(verified, "TLSv1.3", "X25519MLKEM768", verified.ExpiresAt()); err == nil || !strings.Contains(err.Error(), "not currently valid") {
		t.Fatalf("expires_at boundary should be exclusive: %v", err)
	}
}

func TestCryptoPolicyTimeRejectsYearZeroAndAcceptsYearOne(t *testing.T) {
	if _, err := parseCryptoPolicyTime("0000-01-01T00:00:00Z", "issued_at"); err == nil {
		t.Fatal("year zero was accepted as an RFC 3339 policy timestamp")
	}
	if _, err := parseCryptoPolicyTime("0001-01-01T00:00:00Z", "issued_at"); err != nil {
		t.Fatalf("year one should remain valid: %v", err)
	}
}

func TestCryptoPolicyExpiredLegacyDeadlineDoesNotInvalidatePQPurposes(t *testing.T) {
	deadline := "2026-12-09T05:59:59Z"
	purpose := CryptoPolicySignaturePurpose{
		RequiredAlgorithms: []string{"ML-DSA-65"},
		AllowedAlgorithms:  []string{"ML-DSA-65", "EdDSA"},
		LegacyAllowedUntil: &deadline,
	}
	purposes := CryptoPolicyPurposes{
		TLSKeyEstablishment: CryptoPolicyTLSKeyEstablishment{AllowedGroups: []string{"X25519MLKEM768"}},
		DelegationSignature: purpose,
		RevocationSignature: CryptoPolicySignaturePurpose{RequiredAlgorithms: []string{"ML-DSA-65"}, AllowedAlgorithms: []string{"ML-DSA-65"}},
		EvidenceSignature:   CryptoPolicySignaturePurpose{RequiredAlgorithms: []string{"ML-DSA-65"}, AllowedAlgorithms: []string{"ML-DSA-65"}},
	}
	expires := time.Date(2026, time.December, 11, 5, 59, 0, 0, time.UTC)
	if err := validateCryptoPolicyPurposes(purposes, expires); err != nil {
		t.Fatalf("an expired transition deadline must not invalidate PQ-only policy use: %v", err)
	}
}

func TestCryptoPolicyRejectsNonCanonicalOrMalformedJWS(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	input := cryptoPolicyInputFromVector(t, vector)
	input.CompactJWS = strings.Replace(input.CompactJWS, ".", "..", 1)
	if _, err := VerifyCryptoPolicy(input); err == nil {
		t.Fatal("malformed compact JWS was unexpectedly accepted")
	}

	input = cryptoPolicyInputFromVector(t, vector)
	input.CompactJWS = "\xff" + input.CompactJWS
	if _, err := VerifyCryptoPolicy(input); err == nil {
		t.Fatal("non-ASCII JWS was unexpectedly accepted")
	}
}

func FuzzVerifyCryptoPolicyNeverPanics(f *testing.F) {
	vectorRaw, err := os.ReadFile(filepath.Join("testdata", "crypto_policy_v1.json"))
	if err != nil {
		f.Fatal(err)
	}
	var vector cryptoPolicyTestVector
	if err := json.Unmarshal(vectorRaw, &vector); err != nil {
		f.Fatal(err)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(vector.PublicKeyBase64)
	if err != nil {
		f.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339Nano, vector.Now)
	if err != nil {
		f.Fatal(err)
	}
	input := CryptoPolicyVerifyInput{
		CompactJWS: vector.CompactJWS,
		TrustedKeys: map[string]CryptoPolicyTrustedKey{vector.KID: {
			KID: vector.KID, Algorithm: vector.Algorithm, Issuer: vector.Issuer, PublicKeyBytes: publicKey,
		}},
		ExpectedTenantID: vector.TenantID, ExpectedTargetSPIFFE: vector.TargetSPIFFEID,
		MinimumEpoch: vector.MinimumEpoch, Now: now,
	}
	f.Add(vector.CompactJWS)
	f.Add(".")
	f.Add("a.b.c")
	f.Fuzz(func(t *testing.T, token string) {
		if len(token) > maxCryptoPolicyJWSBytes+1 {
			token = token[:maxCryptoPolicyJWSBytes+1]
		}
		input.CompactJWS = token
		_, _ = VerifyCryptoPolicy(input)
	})
}

func TestCryptoPolicySnapshotCannotMutateVerifiedEnforcementState(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	verified, err := VerifyCryptoPolicy(cryptoPolicyInputFromVector(t, vector))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := verified.PolicySnapshot()
	snapshot.Purposes.TLSKeyEstablishment.AllowedGroups[0] = "secp256r1"
	snapshot.Purposes.DelegationSignature.RequiredAlgorithms[0] = "EdDSA"
	snapshot.PolicyID = "attacker-mutated-copy"
	if err := CheckCryptoPolicyTLSAt(verified, "TLSv1.3", "X25519MLKEM768", verified.NotBefore()); err != nil {
		t.Fatalf("external snapshot mutation changed verified TLS policy: %v", err)
	}
	if err := CheckCryptoPolicySignatureAlgorithms(verified, "delegation_signature", []string{"ML-DSA-65"}, verified.NotBefore()); err != nil {
		t.Fatalf("external snapshot mutation changed verified signature policy: %v", err)
	}
	if verified.PolicySnapshot().PolicyID == "attacker-mutated-copy" {
		t.Fatal("verified policy identity changed after snapshot mutation")
	}
}

func TestCryptoPolicyRejectsInvalidTrustedKeyValidityWindow(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	input := cryptoPolicyInputFromVector(t, vector)
	key := input.TrustedKeys[vector.KID]
	notBefore := input.Now
	notAfter := input.Now.Add(-time.Second)
	key.NotBefore = &notBefore
	key.NotAfter = &notAfter
	input.TrustedKeys[vector.KID] = key
	if _, err := VerifyCryptoPolicy(input); err == nil || !strings.Contains(err.Error(), "validity window") {
		t.Fatalf("invalid policy-key validity window was not rejected: %v", err)
	}
}

func makeCryptoPolicyTLSServerCertificate(t *testing.T, peerSPIFFE string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "ADAE PQC test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	peerURI, err := url.Parse(peerSPIFFE)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(101), Subject: pkix.Name{CommonName: "ADAE PQC test workload"},
		DNSNames: []string{"server.example.org"}, URIs: []*url.URL{peerURI},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey, Leaf: leafCert}, roots
}

func performCryptoPolicyTLSHandshake(t *testing.T, curve tls.CurveID, roots *x509.CertPool, cert tls.Certificate, insecureSkipVerify ...bool) *tls.Conn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	type serverHandshakeResult struct {
		connection *tls.Conn
		err        error
	}
	serverResult := make(chan serverHandshakeResult, 1)
	serverOwned := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		var server *tls.Conn
		handedOff := false
		defer func() {
			if server != nil && !handedOff {
				_ = server.Close()
			}
			close(serverDone)
		}()
		raw, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverResult <- serverHandshakeResult{err: acceptErr}
			return
		}
		server = tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{curve},
		})
		_ = server.SetDeadline(time.Now().Add(10 * time.Second))
		if handshakeErr := server.Handshake(); handshakeErr != nil {
			serverResult <- serverHandshakeResult{connection: server, err: handshakeErr}
			return
		}
		serverResult <- serverHandshakeResult{connection: server}
		select {
		case <-serverOwned:
			handedOff = true
		case <-time.After(10 * time.Second):
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case result := <-serverResult:
			if result.connection != nil {
				_ = result.connection.Close()
			}
		default:
		}
		select {
		case <-serverDone:
		case <-time.After(11 * time.Second):
			t.Error("server TLS handshake goroutine did not terminate")
		}
	})

	rawClient, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	insecure := len(insecureSkipVerify) > 0 && insecureSkipVerify[0]
	client := tls.Client(rawClient, &tls.Config{
		RootCAs: roots, ServerName: "server.example.org", MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{curve},
		// InsecureSkipVerify is only enabled by the negative observer test below.
		InsecureSkipVerify: insecure,
	})
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	if err := client.Handshake(); err != nil {
		_ = client.Close()
		select {
		case result := <-serverResult:
			if result.connection != nil {
				_ = result.connection.Close()
			}
			close(serverOwned)
		case <-serverDone:
		}
		t.Fatalf("client TLS handshake failed: %v", err)
	}
	result := <-serverResult
	if result.err != nil {
		_ = client.Close()
		close(serverOwned)
		if result.connection != nil {
			_ = result.connection.Close()
		}
		t.Fatalf("server TLS handshake failed: %v", result.err)
	}
	close(serverOwned)
	if err := client.SetDeadline(time.Time{}); err != nil {
		_ = client.Close()
		_ = result.connection.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = result.connection.Close()
	})
	return client
}

func TestCryptoPolicyMeasuresActualHybridTLSHandshakeAndDeniesClassicalDowngrade(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	verified, err := VerifyCryptoPolicy(cryptoPolicyInputFromVector(t, vector))
	if err != nil {
		t.Fatal(err)
	}
	cert, roots := makeCryptoPolicyTLSServerCertificate(t, vector.TargetSPIFFEID)

	hybridConnection := performCryptoPolicyTLSHandshake(t, tls.X25519MLKEM768, roots, cert)
	state := hybridConnection.ConnectionState()
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected actual X25519MLKEM768 negotiation, got %s", state.CurveID)
	}
	observation, err := ObserveCryptoPolicyTLSConnection(verified, hybridConnection, vector.TargetSPIFFEID, verified.NotBefore())
	if err != nil {
		t.Fatalf("verified hybrid TLS handshake was denied: %v", err)
	}
	if observation.NegotiatedGroup() != "X25519MLKEM768" || observation.PeerSPIFFEID() != vector.TargetSPIFFEID {
		t.Fatalf("unexpected TLS observation: group=%s peer=%s", observation.NegotiatedGroup(), observation.PeerSPIFFEID())
	}
	if observation.PeerCertificateSHA256() == "" || observation.PolicyDigest() != verified.PolicyDigest() {
		t.Fatal("TLS observation omitted peer certificate or policy binding")
	}

	classicalConnection := performCryptoPolicyTLSHandshake(t, tls.X25519, roots, cert)
	if classicalConnection.ConnectionState().CurveID != tls.X25519 {
		t.Fatal("test did not negotiate the intended classical-only TLS group")
	}
	if _, err := ObserveCryptoPolicyTLSConnection(verified, classicalConnection, vector.TargetSPIFFEID, verified.NotBefore()); err == nil || !strings.Contains(err.Error(), "hybrid group") {
		t.Fatalf("classical-only TLS downgrade was not denied: %v", err)
	}

	if _, err := ObserveCryptoPolicyTLSConnection(verified, hybridConnection, "spiffe://example.org/ns/prod/sa/other", verified.NotBefore()); err == nil || !strings.Contains(err.Error(), "expected SPIFFE ID") {
		t.Fatalf("wrong peer SPIFFE ID was not denied: %v", err)
	}
	if _, err := ObserveCryptoPolicyTLSConnection(verified, hybridConnection, vector.TargetSPIFFEID, verified.ExpiresAt()); err == nil || !strings.Contains(err.Error(), "not currently valid") {
		t.Fatalf("expired crypto policy was not denied: %v", err)
	}

	unverifiedConnection := performCryptoPolicyTLSHandshake(t, tls.X25519MLKEM768, roots, cert, true)
	if len(unverifiedConnection.ConnectionState().VerifiedChains) != 0 {
		t.Fatal("negative fixture unexpectedly verified the server certificate chain")
	}
	if _, err := ObserveCryptoPolicyTLSConnection(verified, unverifiedConnection, vector.TargetSPIFFEID, verified.NotBefore()); err == nil || !strings.Contains(err.Error(), "chain was not verified") {
		t.Fatalf("TLS measurement without an authenticated certificate chain was accepted: %v", err)
	}
}
