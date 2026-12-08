package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var immutableDeniedSuffixes = []string{
	".gov", ".gov.cn", ".gov.uk", ".mil", ".edu", ".edu.cn", ".int",
}

var defaultBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

type ScopeManifest struct {
	EngagementID      string   `json:"engagement_id"`
	IssuedAtUnix      int64    `json:"issued_at_unix"`
	ExpiresAtUnix     int64    `json:"expires_at_unix"`
	AllowedDomains    []string `json:"allowed_domains"`
	AllowedCIDRs      []string `json:"allowed_cidrs"`
	AllowPrivateCIDRs []string `json:"allow_private_cidrs,omitempty"`
	MaxRedirectHops   int      `json:"max_redirect_hops"`
}

type SignedScopeEnvelope struct {
	ManifestCanonicalJSON json.RawMessage `json:"manifest_canonical_json"`
	SignatureHex          string          `json:"signature_hex"`
}

type ScopeEnforcer struct {
	manifest        ScopeManifest
	manifestDigest  string
	allowedPrefixes []netip.Prefix
	privateAllowed  []netip.Prefix
	allowedDomains  []string
	maxRedirects    int
}

func LoadVerifiedScope(envelopeBytes []byte, pubKey ed25519.PublicKey) (*ScopeEnforcer, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, errors.New("scope: invalid Ed25519 public key length")
	}
	var env SignedScopeEnvelope
	if err := json.Unmarshal(envelopeBytes, &env); err != nil {
		return nil, fmt.Errorf("scope: parse signed envelope: %w", err)
	}
	sig, err := hex.DecodeString(env.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("scope: malformed Ed25519 signature")
	}
	if !ed25519.Verify(pubKey, env.ManifestCanonicalJSON, sig) {
		return nil, errors.New("SCOPE_VETO: Ed25519 signature verification failed")
	}
	var m ScopeManifest
	if err := json.Unmarshal(env.ManifestCanonicalJSON, &m); err != nil {
		return nil, fmt.Errorf("scope: parse manifest: %w", err)
	}
	now := time.Now().Unix()
	if now < m.IssuedAtUnix || now >= m.ExpiresAtUnix {
		return nil, fmt.Errorf("SCOPE_VETO: manifest expired or outside active window")
	}
	if len(m.AllowedDomains) == 0 && len(m.AllowedCIDRs) == 0 {
		return nil, errors.New("SCOPE_VETO: manifest contains zero authorized targets")
	}
	e := &ScopeEnforcer{manifest: m, maxRedirects: m.MaxRedirectHops}
	if e.maxRedirects <= 0 || e.maxRedirects > 10 {
		e.maxRedirects = 5
	}
	sum := sha256.Sum256(env.ManifestCanonicalJSON)
	e.manifestDigest = hex.EncodeToString(sum[:])

	for _, d := range m.AllowedDomains {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		for _, blocked := range immutableDeniedSuffixes {
			if norm == strings.TrimPrefix(blocked, ".") || strings.HasSuffix(norm, blocked) {
				return nil, fmt.Errorf("SCOPE_VETO: immutable blocklist forbids domain %q", norm)
			}
		}
		e.allowedDomains = append(e.allowedDomains, norm)
	}
	for _, c := range m.AllowedCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("scope: bad allowed CIDR %q: %w", c, err)
		}
		e.allowedPrefixes = append(e.allowedPrefixes, p)
	}
	for _, c := range m.AllowPrivateCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("scope: bad allow_private CIDR %q: %w", c, err)
		}
		e.privateAllowed = append(e.privateAllowed, p)
	}
	return e, nil
}

func (e *ScopeEnforcer) Digest() string { return e.manifestDigest }

func (e *ScopeEnforcer) ValidateHost(rawHost string) error {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawHost)), ".")
	if host == "" {
		return errors.New("SCOPE_VETO: empty target host")
	}
	for _, suffix := range immutableDeniedSuffixes {
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return fmt.Errorf("SCOPE_VETO: host %q matches immutable suffix %q", host, suffix)
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return e.ValidateAddr(addr)
	}
	for _, allowed := range e.allowedDomains {
		if host == allowed || (strings.HasPrefix(allowed, "*.") && strings.HasSuffix(host, allowed[1:])) {
			return nil
		}
	}
	return fmt.Errorf("SCOPE_VETO: host %q outside signed scope manifest", host)
}

func (e *ScopeEnforcer) ValidateAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return errors.New("SCOPE_VETO: invalid IP address")
	}
	for _, blocked := range defaultBlockedPrefixes {
		if blocked.Contains(addr) {
			allowedPriv := false
			for _, priv := range e.privateAllowed {
				if priv.Contains(addr) {
					allowedPriv = true
					break
				}
			}
			if !allowedPriv {
				return fmt.Errorf("SCOPE_VETO: resolved IP %s blocked", addr)
			}
		}
	}
	if len(e.allowedPrefixes) > 0 {
		for _, p := range e.allowedPrefixes {
			if p.Contains(addr) {
				return nil
			}
		}
		return fmt.Errorf("SCOPE_VETO: resolved IP %s outside AllowedCIDRs", addr)
	}
	return nil
}

func (e *ScopeEnforcer) DialControl(network, address string, _ syscall.RawConn) error {
	if time.Now().Unix() >= e.manifest.ExpiresAtUnix {
		return errors.New("SCOPE_VETO: signed scope manifest expired")
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("SCOPE_VETO: parse dial addr %q: %w", address, err)
	}
	return e.ValidateAddr(ap.Addr())
}

func (e *ScopeEnforcer) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= e.maxRedirects {
		return fmt.Errorf("SCOPE_VETO: redirect hop limit (%d) exceeded", e.maxRedirects)
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("SCOPE_VETO: disallowed redirect scheme %q", scheme)
	}
	host := req.URL.Hostname()
	if err := e.ValidateHost(host); err != nil {
		return fmt.Errorf("redirect hop %d rejected: %w", len(via), err)
	}
	ctx, cancel := context.WithTimeout(req.Context(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("SCOPE_VETO: redirect host %q DNS lookup failed: %w", host, err)
	}
	for _, ip := range ips {
		if err := e.ValidateAddr(ip); err != nil {
			return fmt.Errorf("redirect hop %d IP %s rejected: %w", len(via), ip, err)
		}
	}
	return nil
}

func (e *ScopeEnforcer) NewPinnedTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   e.DialControl,
	}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("SCOPE_VETO: split host/port %q: %w", addr, err)
			}
			if err := e.ValidateHost(host); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func (e *ScopeEnforcer) NewPinnedHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport:     e.NewPinnedTransport(),
		Timeout:       timeout,
		CheckRedirect: e.CheckRedirect,
	}
}

func (e *ScopeEnforcer) ValidateToolURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("SCOPE_VETO: invalid URL %q", rawURL)
	}
	return e.ValidateHost(u.Hostname())
}
