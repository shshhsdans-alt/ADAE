package verifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/mldsa"
)

func TestPQTLSObservationMiddlewareBindsLiveHybridConnectionAndRequest(t *testing.T) {
	policy := liveCryptoPolicyForTest(t)
	targetSPIFFEID := policy.PolicySnapshot().TargetSPIFFEID
	certificate, roots := makeCryptoPolicyTLSServerCertificate(t, targetSPIFFEID)
	connection := performServerSideCryptoPolicyTLSHandshake(t, tls.X25519MLKEM768, roots, certificate)
	if state := connection.ConnectionState(); state.CurveID != tls.X25519MLKEM768 || !state.HandshakeComplete || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		t.Fatalf("fixture did not complete the intended hybrid TLS handshake: %+v", state)
	}

	secret := []byte(strings.Repeat("b", 48))
	const connectionID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const proxyID = "spiffe://example.org/ns/prod/sa/adae-pq-proxy"
	body := []byte(`{"action":"transfer","amount_minor":100}`)
	upstreamCalls := 0
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		if got, _ := io.ReadAll(r.Body); string(got) != string(body) {
			t.Fatalf("body changed while attaching observation: %q", got)
		}
		proof := r.Header.Get(PQTLSObservationHeader)
		parts := strings.Split(proof, ".")
		if len(parts) != 3 || parts[0] != "v1" {
			t.Fatalf("unexpected proof framing: %q", proof)
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims PQTLSObservationClaims
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Fatal(err)
		}
		if claims.ConnectionID != connectionID || claims.RequestMethod != http.MethodPost || claims.RequestPath != "/mcp" {
			t.Fatalf("observation did not bind request and connection: %+v", claims)
		}
		if claims.PeerSPIFFEID != targetSPIFFEID || claims.NegotiatedGroup != "X25519MLKEM768" || claims.PolicyDigest != policy.PolicyDigest() {
			t.Fatalf("observation does not contain verified TLS policy facts: %+v", claims)
		}
		if claims.BodySHA256 != "sha256:"+hashBytes(body) || claims.QuerySHA256 != "sha256:"+hashBytes([]byte("tenant=one")) {
			t.Fatalf("request body/query digest mismatch: %+v", claims)
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte("v1." + parts[1]))
		gotSignature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || !hmac.Equal(gotSignature, mac.Sum(nil)) {
			t.Fatalf("bridge HMAC did not verify: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	middleware, err := PQTLSObservationMiddleware(policy, secret, proxyID, upstream, 1024, 5*time.Second, "observer-test-key", newTestObserverKey(t))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://adae.example/mcp?tenant=one", strings.NewReader(string(body)))
	state := connection.ConnectionState()
	request.TLS = &state
	request.Header.Set(PQTLSObservationHeader, "forged-client-supplied-proof")
	request = request.WithContext(context.WithValue(request.Context(), pqTLSConnContextKey{}, pqTLSConnContext{
		connection: connection, connectionID: connectionID,
	}))
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || upstreamCalls != 1 {
		t.Fatalf("middleware failed to forward the authenticated request: status=%d calls=%d body=%s", response.Code, upstreamCalls, response.Body.String())
	}
}

func newTestObserverKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate temporary ML-DSA observer test key: %v", err)
	}
	return key
}

func TestPQTLSObservationMiddlewareRejectsUnboundRequestTrailers(t *testing.T) {
	policy := liveCryptoPolicyForTest(t)
	targetSPIFFEID := policy.PolicySnapshot().TargetSPIFFEID
	certificate, roots := makeCryptoPolicyTLSServerCertificate(t, targetSPIFFEID)
	connection := performServerSideCryptoPolicyTLSHandshake(t, tls.X25519MLKEM768, roots, certificate)
	upstreamCalls := 0
	middleware, err := PQTLSObservationMiddleware(
		policy,
		[]byte(strings.Repeat("t", 48)),
		"spiffe://example.org/ns/prod/sa/adae-pq-proxy",
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { upstreamCalls++ }),
		1024,
		time.Second,
		"observer-test-key",
		newTestObserverKey(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://adae.example/mcp", strings.NewReader("{}"))
	request.Header.Set("Trailer", "X-Request-Context")
	request.Trailer = http.Header{"X-Request-Context": []string{"not-covered-by-proof"}}
	state := connection.ConnectionState()
	request.TLS = &state
	request = request.WithContext(context.WithValue(request.Context(), pqTLSConnContextKey{}, pqTLSConnContext{
		connection: connection, connectionID: strings.Repeat("1", 64),
	}))
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || upstreamCalls != 0 {
		t.Fatalf("unbound HTTP trailers were not rejected: status=%d upstream_calls=%d", response.Code, upstreamCalls)
	}
}

func TestPQTLSObservationMiddlewareFailsClosedWithoutLiveConnection(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	policy, err := VerifyCryptoPolicy(cryptoPolicyInputFromVector(t, vector))
	if err != nil {
		t.Fatal(err)
	}
	middleware, err := PQTLSObservationMiddleware(
		policy,
		[]byte(strings.Repeat("x", 32)),
		"spiffe://example.org/ns/prod/sa/adae-pq-proxy",
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("untrusted request reached upstream") }),
		1024,
		time.Second,
		"observer-test-key",
		newTestObserverKey(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://adae.example/mcp", strings.NewReader("{}"))
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing TLS evidence was not denied: %d", response.Code)
	}
}

func TestPQTLSObservationMiddlewareEnforcesBodyLimit(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	policy, err := VerifyCryptoPolicy(cryptoPolicyInputFromVector(t, vector))
	if err != nil {
		t.Fatal(err)
	}
	certificate, roots := makeCryptoPolicyTLSServerCertificate(t, vector.TargetSPIFFEID)
	connection := performServerSideCryptoPolicyTLSHandshake(t, tls.X25519MLKEM768, roots, certificate)
	middleware, err := PQTLSObservationMiddleware(
		policy,
		[]byte(strings.Repeat("x", 32)),
		"spiffe://example.org/ns/prod/sa/adae-pq-proxy",
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("oversized request reached upstream") }),
		3,
		time.Second,
		"observer-test-key",
		newTestObserverKey(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://adae.example/mcp", strings.NewReader("oversized"))
	state := connection.ConnectionState()
	request.TLS = &state
	request = request.WithContext(context.WithValue(request.Context(), pqTLSConnContextKey{}, pqTLSConnContext{
		connection: connection, connectionID: strings.Repeat("1", 64),
	}))
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request was not rejected: %d", response.Code)
	}
}

func hashBytes(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func performServerSideCryptoPolicyTLSHandshake(t *testing.T, curve tls.CurveID, roots *x509.CertPool, cert tls.Certificate) *tls.Conn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	type handshakeResult struct {
		connection *tls.Conn
		err        error
	}
	resultCh := make(chan handshakeResult, 1)
	go func() {
		raw, acceptErr := listener.Accept()
		if acceptErr != nil {
			resultCh <- handshakeResult{err: acceptErr}
			return
		}
		server := tls.Server(raw, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			ClientAuth:       tls.RequireAndVerifyClientCert,
			ClientCAs:        roots,
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{curve},
		})
		_ = server.SetDeadline(time.Now().Add(10 * time.Second))
		if handshakeErr := server.Handshake(); handshakeErr != nil {
			resultCh <- handshakeResult{connection: server, err: handshakeErr}
			return
		}
		resultCh <- handshakeResult{connection: server}
	}()
	rawClient, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	client := tls.Client(rawClient, &tls.Config{
		RootCAs:          roots,
		ServerName:       "server.example.org",
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{curve},
	})
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	if err := client.Handshake(); err != nil {
		_ = client.Close()
		_ = listener.Close()
		t.Fatalf("client mTLS handshake failed: %v", err)
	}
	handshake := <-resultCh
	_ = listener.Close()
	if handshake.err != nil {
		_ = client.Close()
		if handshake.connection != nil {
			_ = handshake.connection.Close()
		}
		t.Fatalf("server mTLS handshake failed: %v", handshake.err)
	}
	if state := handshake.connection.ConnectionState(); !state.HandshakeComplete || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		_ = client.Close()
		_ = handshake.connection.Close()
		t.Fatalf("server-side handshake did not authenticate the client workload: %+v", state)
	}
	if err := handshake.connection.SetDeadline(time.Time{}); err != nil {
		_ = client.Close()
		_ = handshake.connection.Close()
		t.Fatal(err)
	}
	if err := client.SetDeadline(time.Time{}); err != nil {
		_ = client.Close()
		_ = handshake.connection.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = handshake.connection.Close()
	})
	return handshake.connection
}

func TestPQTLSProxyObservesRealHTTPServerSideClientHandshake(t *testing.T) {
	policy := liveCryptoPolicyForTest(t)
	targetSPIFFEID := policy.PolicySnapshot().TargetSPIFFEID
	certificate, roots := makeCryptoPolicyTLSServerCertificate(t, targetSPIFFEID)
	secret := []byte(strings.Repeat("z", 48))
	body := []byte(`{"agent":"workload","operation":"mcp"}`)
	proofChannel := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read forwarded request body: %v", err)
		}
		if string(gotBody) != string(body) {
			t.Errorf("forwarded body mismatch: %q", gotBody)
		}
		proofChannel <- r.Header.Get(PQTLSObservationHeader)
		w.WriteHeader(http.StatusNoContent)
	})
	middleware, err := PQTLSObservationMiddleware(
		policy,
		secret,
		"spiffe://example.org/ns/prod/sa/adae-pq-proxy",
		upstream,
		1024,
		5*time.Second,
		"observer-test-key",
		newTestObserverKey(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler:           middleware,
		ConnContext:       PQTLSConnContext,
		ReadHeaderTimeout: 5 * time.Second,
	}
	serveResult := make(chan error, 1)
	go func() {
		serveResult <- server.Serve(tls.NewListener(listener, &tls.Config{
			Certificates:           []tls.Certificate{certificate},
			ClientAuth:             tls.RequireAndVerifyClientCert,
			ClientCAs:              roots,
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
			SessionTicketsDisabled: true,
		}))
	}()
	defer func() {
		_ = server.Close()
		if err := <-serveResult; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("HTTP proxy server returned error: %v", err)
		}
	}()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:          roots,
		ServerName:       "server.example.org",
		Certificates:     []tls.Certificate{certificate},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	request, err := http.NewRequest(http.MethodPost, "https://"+listener.Addr().String()+"/mcp?tenant=one", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(PQTLSObservationHeader, "untrusted-client-value")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("real mTLS HTTP request failed: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("unexpected proxy response status: %d", response.StatusCode)
	}
	select {
	case proof := <-proofChannel:
		parts := strings.Split(proof, ".")
		if len(parts) != 3 || parts[0] != "v1" {
			t.Fatalf("invalid proxy proof framing: %q", proof)
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims PQTLSObservationClaims
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Fatal(err)
		}
		if claims.PeerSPIFFEID != targetSPIFFEID || claims.NegotiatedGroup != "X25519MLKEM768" || claims.TLSVersion != "TLSv1.3" {
			t.Fatalf("proof does not describe the actual client mTLS handshake: %+v", claims)
		}
		if len(claims.PeerCertificateChain) < 2 {
			t.Fatalf("proof does not include the verified certificate path through its trust anchor: %+v", claims.PeerCertificateChain)
		}
		if claims.ExpiresAtMS-claims.IssuedAtMS > 5_000 {
			t.Fatalf("request proof lifetime exceeds the configured bound: %+v", claims)
		}
		if claims.RequestPath != "/mcp" || claims.QuerySHA256 != "sha256:"+hashBytes([]byte("tenant=one")) || claims.BodySHA256 != "sha256:"+hashBytes(body) {
			t.Fatalf("proof did not bind the real HTTP request: %+v", claims)
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte("v1." + parts[1]))
		gotMAC, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || !hmac.Equal(gotMAC, mac.Sum(nil)) {
			t.Fatalf("proxy proof HMAC invalid: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not produce a PQ TLS observation")
	}
}

func TestPQTLSObservationMiddlewareRejectsProtocolUpgrades(t *testing.T) {
	vector := loadCryptoPolicyTestVector(t)
	policy, err := VerifyCryptoPolicy(cryptoPolicyInputFromVector(t, vector))
	if err != nil {
		t.Fatal(err)
	}
	middleware, err := PQTLSObservationMiddleware(
		policy,
		[]byte(strings.Repeat("u", 32)),
		"spiffe://example.org/ns/prod/sa/adae-pq-proxy",
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("protocol upgrade reached the upstream") }),
		1024,
		time.Second,
		"observer-test-key",
		newTestObserverKey(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "https://adae.example/mcp", nil),
		httptest.NewRequest(http.MethodConnect, "https://adae.example/mcp", nil),
	} {
		if request.Method == http.MethodGet {
			request.Header.Set("Connection", "keep-alive, Upgrade")
			request.Header.Set("Upgrade", "websocket")
		}
		response := httptest.NewRecorder()
		middleware.ServeHTTP(response, request)
		if response.Code != http.StatusNotImplemented {
			t.Fatalf("protocol upgrade or CONNECT was not rejected: method=%s status=%d", request.Method, response.Code)
		}
	}
}

func TestCryptoPolicyTLSRequestDigestMatchesPythonCanonicalVector(t *testing.T) {
	got, err := CryptoPolicyTLSRequestDigest(
		http.MethodPost,
		"/mcp",
		"tenant=one",
		[]byte("{\"action\":\"read\"}"),
		"application/json",
	)
	if err != nil {
		t.Fatal(err)
	}
	const want = "sha256:fe96f3e1b1c3735712494fb239518a682da4886b09a950a297a15ae0064c4edf"
	if got != want {
		t.Fatalf("Go/Python transport request digest mismatch: got %s want %s", got, want)
	}
}
