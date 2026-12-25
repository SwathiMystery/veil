// Package phone defines the phone alias provider interface of docs/SPEC.md
// section 8.1. Phone aliases are R2; this file exists so the schema and the
// hooks in later releases do not move. No implementation ships in R1.
package phone

import (
	"context"
	"net/http"
)

// Number is a provider phone number with its capabilities.
type Number struct {
	E164  string
	SID   string
	Voice bool
	SMS   bool
	MMS   bool
}

// HookURLs are the absolute webhook URLs a bought number is configured with.
type HookURLs struct {
	SMS    string
	Voice  string
	Status string
}

// Provider is implemented by internal/phone/twilio and internal/phone/telnyx
// in R2.
type Provider interface {
	Name() string
	VerifyWebhook(r *http.Request, body []byte) error
	Search(ctx context.Context, areaCode string, sms, voice bool) ([]Number, error)
	Buy(ctx context.Context, e164 string, hooks HookURLs) (Number, error)
	Release(ctx context.Context, sid string) error
	SendSMS(ctx context.Context, from, to, body string, mediaURLs []string) (providerID string, err error)
	FetchMedia(ctx context.Context, url string) (contentType string, data []byte, err error)
}
