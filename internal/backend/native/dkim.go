// Package native implements the native_smtp backend of docs/SPEC.md section
// 7.4: DKIM key generation, the DNS record set and checklist, and veil's own
// destination verification code flow. The SMTP listener itself lives in
// internal/mail/ingress/smtp.
package native

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/SwathiMystery/veil/internal/dns"
)

// DKIM key parameters. RSA-2048 because Gmail does not verify Ed25519 DKIM
// (section 7.4).
const (
	DKIMBits        = 2048
	DefaultSelector = dns.DefaultDKIMSelector
	selectorPrefix  = "veil"
)

// DKIMKey is a freshly generated signing key. PrivateDER is PKCS#1 and is
// stored S-class in domain.dkim_priv_senc; PublicTXT is the TXT record value
// stored in domain.dkim_pub_txt.
type DKIMKey struct {
	Selector   string
	PrivateDER []byte
	PublicTXT  string
}

// GenerateDKIM creates an RSA-2048 key for selector (DefaultSelector when
// empty).
func GenerateDKIM(selector string) (*DKIMKey, error) {
	if selector == "" {
		selector = DefaultSelector
	}
	if !ValidSelector(selector) {
		return nil, fmt.Errorf("native: invalid dkim selector %q", selector)
	}
	priv, err := rsa.GenerateKey(rand.Reader, DKIMBits)
	if err != nil {
		return nil, fmt.Errorf("native: dkim keygen: %w", err)
	}
	return &DKIMKey{
		Selector:   selector,
		PrivateDER: x509.MarshalPKCS1PrivateKey(priv),
		PublicTXT:  DKIMTXT(&priv.PublicKey),
	}, nil
}

// DKIMTXT renders the public key as the TXT record value
// "v=DKIM1; k=rsa; p=<base64 SubjectPublicKeyInfo>".
func DKIMTXT(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		// Marshalling an RSA public key cannot fail in practice.
		panic("native: marshal dkim public key: " + err.Error())
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

// ParsePrivateKey decodes a stored PKCS#1 DER private key.
func ParsePrivateKey(der []byte) (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("native: parse dkim key: %w", err)
	}
	return k, nil
}

// ValidSelector accepts DNS label characters only (letters, digits,
// hyphen, no leading or trailing hyphen, at most 63 bytes).
func ValidSelector(s string) bool {
	if s == "" || len(s) > 63 || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}

// NextSelector returns the selector a rotation would move to: veil1 to
// veil2 and so on. A selector outside the veilN scheme restarts at veil1,
// or veil2 when the current one is already veil1-like but unparsable.
// Rotation itself is R2 (SCOPE_R1.md); the function is kept so the CLI and
// the R2 endpoint share one rule.
func NextSelector(current string) string {
	if strings.HasPrefix(current, selectorPrefix) {
		if n, err := strconv.Atoi(strings.TrimPrefix(current, selectorPrefix)); err == nil && n > 0 {
			return selectorPrefix + strconv.Itoa(n+1)
		}
	}
	return DefaultSelector
}

// RecordName returns the DNS owner name of the key.
func (k *DKIMKey) RecordName(domain string) string {
	return dns.DKIMName(k.Selector, domain)
}
