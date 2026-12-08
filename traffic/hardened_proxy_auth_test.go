package traffic

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEphemeralProxyAndHMACIngest(t *testing.T) {
	store := NewEphemeralProxyAuthStore()
	cred, err := store.Issue("sess-1", 5*time.Minute)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(cred.Username+":"+cred.Password))
	if sid, ok := store.VerifyProxyAuthorization(basic); !ok || sid != "sess-1" {
		t.Fatalf("VerifyProxyAuthorization failed: sid=%q ok=%v", sid, ok)
	}
	if _, ok := store.VerifyProxyAuthorization("Basic " + base64.StdEncoding.EncodeToString([]byte("artex-pace:artex-pace"))); ok {
		t.Fatalf("expected legacy static credential rejection")
	}

	key := []byte("0123456789abcdef0123456789abcdef")
	auth, err := NewHMACIngestAuthenticator(key, 60*time.Second)
	if err != nil {
		t.Fatalf("NewHMACIngestAuthenticator: %v", err)
	}
	h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))

	body := []byte(`{"event":"http_req"}`)
	ts := fmt.Sprintf("%d", time.Now().Unix())
	nonce := "nonce-unique-0001"
	sum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("POST\n/api/traffic/ingest\n" + ts + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])))
	sig := hex.EncodeToString(mac.Sum(nil))

	mkReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/api/traffic/ingest", bytes.NewReader(body))
		req.Header.Set("X-ARTEX-Timestamp", ts)
		req.Header.Set("X-ARTEX-Nonce", nonce)
		req.Header.Set("X-ARTEX-Signature", sig)
		return req
	}

	r1 := httptest.NewRecorder()
	h.ServeHTTP(r1, mkReq())
	if r1.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", r1.Code)
	}
	r2 := httptest.NewRecorder()
	h.ServeHTTP(r2, mkReq())
	if r2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 replay rejection, got %d", r2.Code)
	}
}
