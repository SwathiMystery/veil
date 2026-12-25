package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/gen"
	"github.com/SwathiMystery/veil/internal/mail/dkim"
	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
)

// genAdapter gives the alias service the EFF wordlist generator of package
// gen (alias.Generator).
type genAdapter struct{}

func (genAdapter) LocalPart(format, site string) (string, error) {
	return gen.Local(format, site)
}

// limiterAdapter is mail.Limiter over the persistent rate_counter table.
type limiterAdapter struct{ p *ratelimit.Persistent }

func (l limiterAdapter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	ok, _, err := l.p.Allow(ctx, key, limit, window)
	return ok, err
}

// bounceAdapter is mail.BounceHandler over the outbox (VERP correlation).
type bounceAdapter struct{ o *egress.Outbox }

func (b bounceAdapter) HandleBounce(ctx context.Context, outboxID string, raw []byte) error {
	_, err := b.o.HandleBounce(ctx, outboxID, raw)
	return err
}

// outboxerAdapter maps the mail.Outboxer names onto the outbox methods.
type outboxerAdapter struct{ o *egress.Outbox }

func (a outboxerAdapter) Outbox(ctx context.Context, status string) ([]model.OutboxView, error) {
	return a.o.List(ctx, status)
}

func (a outboxerAdapter) RetryOutbox(ctx context.Context, id string) error {
	return a.o.Retry(ctx, id)
}

func (a outboxerAdapter) DeleteOutbox(ctx context.Context, id string) error {
	return a.o.Delete(ctx, id)
}

func (a outboxerAdapter) TestEgress(ctx context.Context, to string) (bool, string, error) {
	return a.o.Test(ctx, to)
}

// domainSigner is egress.Signer: it finds the domain row by name and signs
// with its S class DKIM key. A domain without a key, or an unknown domain,
// leaves the message unsigned (the relay may sign for it).
type domainSigner struct {
	st   *store.Store
	keys dkim.KeyMaterial
}

func (s *domainSigner) Sign(ctx context.Context, domain string, raw []byte) ([]byte, error) {
	dom, err := store.GetDomainByName(ctx, s.st.DB, domain)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return raw, nil
		}
		return nil, fmt.Errorf("app: dkim domain lookup: %w", err)
	}
	if dom.DKIMSelector == "" || len(dom.DKIMPrivSenc) == 0 {
		return raw, nil
	}
	signed, err := dkim.SignForDomain(ctx, s.keys, dom, raw)
	if err != nil {
		if errors.Is(err, dkim.ErrNoKey) {
			return raw, nil
		}
		return nil, err
	}
	return signed, nil
}

// aliasPurgeHook is jobs.Options.OnAliasPurge: it tells the alias backend
// to drop its rule before the row is deleted. A missing domain or an
// unknown backend is not a reason to keep the alias around.
func aliasPurgeHook(st *store.Store, reg *backend.Registry) func(ctx context.Context, a model.Alias) error {
	return func(ctx context.Context, a model.Alias) error {
		dom, err := store.GetDomain(ctx, st.DB, a.DomainID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("app: purge domain lookup: %w", err)
		}
		b, err := reg.For(dom)
		if err != nil {
			return nil
		}
		return b.DeleteAlias(ctx, &a, true)
	}
}
