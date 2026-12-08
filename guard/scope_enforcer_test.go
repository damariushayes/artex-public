package guard

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestScopeEnforcerBlocksAndPins(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	manifest := ScopeManifest{
		EngagementID:    "eng-test-01",
		IssuedAtUnix:    time.Now().Add(-1 * time.Minute).Unix(),
		ExpiresAtUnix:   time.Now().Add(1 * time.Hour).Unix(),
		AllowedDomains:  []string{"example.test"},
		MaxRedirectHops: 3,
	}
	canon, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	sig := ed25519.Sign(priv, canon)
	envBytes, _ := json.Marshal(SignedScopeEnvelope{
		ManifestCanonicalJSON: canon,
		SignatureHex:          hex.EncodeToString(sig),
	})

	enf, err := LoadVerifiedScope(envBytes, pub)
	if err != nil {
		t.Fatalf("LoadVerifiedScope: %v", err)
	}
	if err := enf.ValidateHost("example.test"); err != nil {
		t.Fatalf("expected allowed domain pass: %v", err)
	}
	if err := enf.ValidateHost("agency.gov"); err == nil {
		t.Fatalf("expected .gov block")
	}
	if err := enf.ValidateAddr(netip.MustParseAddr("169.254.169.254")); err == nil {
		t.Fatalf("expected IMDS block")
	}
	if err := enf.DialControl("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatalf("expected DialControl IP pin block")
	}
}
