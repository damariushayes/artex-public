package traffic

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type EphemeralProxyCred struct {
	SessionID string
	Username  string
	Password  string
	ExpiresAt time.Time
}

type EphemeralProxyAuthStore struct {
	mu    sync.RWMutex
	creds map[string]EphemeralProxyCred
}

func NewEphemeralProxyAuthStore() *EphemeralProxyAuthStore {
	return &EphemeralProxyAuthStore{creds: make(map[string]EphemeralProxyCred)}
}

func (s *EphemeralProxyAuthStore) Issue(sessionID string, ttl time.Duration) (EphemeralProxyCred, error) {
	var uBuf [12]byte
	var pBuf [32]byte
	if _, err := rand.Read(uBuf[:]); err != nil {
		return EphemeralProxyCred{}, err
	}
	if _, err := rand.Read(pBuf[:]); err != nil {
		return EphemeralProxyCred{}, err
	}
	cred := EphemeralProxyCred{
		SessionID: sessionID,
		Username:  "artex-s-" + hex.EncodeToString(uBuf[:]),
		Password:  hex.EncodeToString(pBuf[:]),
		ExpiresAt: time.Now().Add(ttl),
	}
	s.mu.Lock()
	s.creds[cred.Username] = cred
	s.mu.Unlock()
	return cred, nil
}

func (s *EphemeralProxyAuthStore) Revoke(username string) {
	s.mu.Lock()
	delete(s.creds, username)
	s.mu.Unlock()
}

func (s *EphemeralProxyAuthStore) FormatProxyURL(cred EphemeralProxyCred, proxyAddr string) string {
	return fmt.Sprintf("http://%s:%s@%s", cred.Username, cred.Password, proxyAddr)
}

func (s *EphemeralProxyAuthStore) VerifyProxyAuthorization(headerVal string) (string, bool) {
	const prefix = "Basic "
	if !strings.HasPrefix(headerVal, prefix) {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(headerVal, prefix))
	if err != nil {
		return "", false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok || user == "" || pass == "" {
		return "", false
	}
	s.mu.RLock()
	cred, exists := s.creds[user]
	s.mu.RUnlock()
	if !exists || time.Now().After(cred.ExpiresAt) {
		_ = subtle.ConstantTimeCompare([]byte(pass), make([]byte, 64))
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(pass), []byte(cred.Password)) != 1 {
		return "", false
	}
	return cred.SessionID, true
}

type HMACIngestAuthenticator struct {
	key        []byte
	maxSkew    time.Duration
	nonceMu    sync.Mutex
	seenNonces map[string]time.Time
}

func NewHMACIngestAuthenticator(key []byte, maxSkew time.Duration) (*HMACIngestAuthenticator, error) {
	if len(key) < 32 {
		return nil, errors.New("ingest auth: HMAC key must be >= 32 bytes")
	}
	if maxSkew <= 0 {
		maxSkew = 60 * time.Second
	}
	return &HMACIngestAuthenticator{
		key:        append([]byte(nil), key...),
		maxSkew:    maxSkew,
		seenNonces: make(map[string]time.Time),
	}, nil
}

func (a *HMACIngestAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tsStr := r.Header.Get("X-ARTEX-Timestamp")
		nonce := r.Header.Get("X-ARTEX-Nonce")
		sigHex := r.Header.Get("X-ARTEX-Signature")
		if tsStr == "" || len(nonce) < 16 || len(sigHex) != 64 {
			http.Error(w, `{"error":"missing_or_malformed_hmac_headers"}`, http.StatusUnauthorized)
			return
		}
		tsSec, err := strconv.ParseInt(tsStr, 10, 64)
		if err != nil {
			http.Error(w, `{"error":"invalid_timestamp"}`, http.StatusUnauthorized)
			return
		}
		delta := time.Since(time.Unix(tsSec, 0))
		if delta < -a.maxSkew || delta > a.maxSkew {
			http.Error(w, `{"error":"timestamp_skew_exceeded"}`, http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			http.Error(w, `{"error":"body_read_error"}`, http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		bodyDigest := sha256.Sum256(body)
		canonical := fmt.Sprintf("%s\n%s\n%s\n%s\n%s",
			r.Method, r.URL.Path, tsStr, nonce, hex.EncodeToString(bodyDigest[:]))
		mac := hmac.New(sha256.New, a.key)
		mac.Write([]byte(canonical))
		if !hmac.Equal([]byte(sigHex), []byte(hex.EncodeToString(mac.Sum(nil)))) {
			http.Error(w, `{"error":"invalid_hmac_signature"}`, http.StatusUnauthorized)
			return
		}
		now := time.Now()
		a.nonceMu.Lock()
		for k, exp := range a.seenNonces {
			if now.After(exp) {
				delete(a.seenNonces, k)
			}
		}
		if _, replay := a.seenNonces[nonce]; replay {
			a.nonceMu.Unlock()
			http.Error(w, `{"error":"replay_detected"}`, http.StatusUnauthorized)
			return
		}
		a.seenNonces[nonce] = now.Add(2 * a.maxSkew)
		a.nonceMu.Unlock()
		next.ServeHTTP(w, r)
	})
}
