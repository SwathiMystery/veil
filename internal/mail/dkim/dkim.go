// Package dkim signs outbound mail with a domain's RSA key (section 7.7).
// Key generation, the TXT record and the record name live in
// internal/backend/native (GenerateDKIM, DKIMTXT, DKIMKey.RecordName), the
// one home for the published key format. The private key is stored S class
// in domain.dkim_priv_senc; SignForDomain decrypts it through the vault at
// send time, so signing works while the vault is locked.
package dkim

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	msgdkim "github.com/emersion/go-msgauth/dkim"

	"github.com/SwathiMystery/veil/internal/model"
)

// Defaults of section 7.4 and 7.7.
const (
	DefaultSelector = "veil1"
	// Table and column of the stored private key, for the AAD.
	keyTable  = "domain"
	keyColumn = "dkim_priv_senc"
)

// SignedHeaders is the h= list of section 7.7.
var SignedHeaders = []string{
	"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type",
	"Content-Transfer-Encoding", "In-Reply-To", "References", "Reply-To",
}

// Errors.
var (
	ErrNoKey = errors.New("dkim: domain has no DKIM key")
)

// KeyMaterial decrypts S class blobs; *vault.Vault satisfies it.
type KeyMaterial interface {
	DecS(table, id, col string, blob []byte) ([]byte, error)
}

// ParsePrivateKey decodes a PKCS#1 DER private key.
func ParsePrivateKey(der []byte) (*rsa.PrivateKey, error) {
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("dkim: parse private key: %w", err)
	}
	return key, nil
}

// Sign prepends a DKIM-Signature to raw for domain and selector using key,
// rsa-sha256, relaxed/relaxed, over SignedHeaders (only those present are
// signed; From is always present on veil's outbound).
func Sign(raw []byte, domain, selector string, key *rsa.PrivateKey) ([]byte, error) {
	if key == nil {
		return nil, ErrNoKey
	}
	opts := &msgdkim.SignOptions{
		Domain:                 domain,
		Selector:               selector,
		Signer:                 key,
		Hash:                   crypto.SHA256,
		HeaderCanonicalization: msgdkim.CanonicalizationRelaxed,
		BodyCanonicalization:   msgdkim.CanonicalizationRelaxed,
		HeaderKeys:             SignedHeaders,
	}
	var out bytes.Buffer
	out.Grow(len(raw) + 512)
	if err := msgdkim.Sign(&out, bytes.NewReader(raw), opts); err != nil {
		return nil, fmt.Errorf("dkim: sign: %w", err)
	}
	return out.Bytes(), nil
}

// SignForDomain decrypts the domain's private key and signs raw. The domain
// must have a selector and a key; ErrNoKey otherwise.
func SignForDomain(ctx context.Context, km KeyMaterial, dom *model.Domain, raw []byte) ([]byte, error) {
	_ = ctx
	if dom == nil || len(dom.DKIMPrivSenc) == 0 || dom.DKIMSelector == "" {
		return nil, ErrNoKey
	}
	der, err := km.DecS(keyTable, dom.ID, keyColumn, dom.DKIMPrivSenc)
	if err != nil {
		return nil, fmt.Errorf("dkim: decrypt key for %s: %w", dom.Name, err)
	}
	key, err := ParsePrivateKey(der)
	for i := range der {
		der[i] = 0
	}
	if err != nil {
		return nil, err
	}
	return Sign(raw, dom.Name, dom.DKIMSelector, key)
}

// SigningDomain picks the d= for a From address: the domain row's name. The
// From address must be under that domain or its reply domain.
func SigningDomain(dom *model.Domain, from string) (string, error) {
	i := strings.LastIndexByte(from, '@')
	if i < 0 {
		return "", fmt.Errorf("dkim: bad from %q", from)
	}
	fd := strings.ToLower(from[i+1:])
	if fd != dom.Name && fd != dom.ReplyDomain {
		return "", fmt.Errorf("dkim: from domain %s is not %s", fd, dom.Name)
	}
	return dom.Name, nil
}
