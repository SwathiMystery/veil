// Package cloudflare implements the two Cloudflare Email Routing backends of
// docs/SPEC.md sections 7.2 and 7.3 on top of a small net/http client for
// the v4 REST API: zones, routing status, rules, catch-all and destination
// addresses. Nothing here retries; a 429 is reported through ErrRateLimited
// with its Retry-After so the job runner can requeue.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/model"
)

// DefaultBaseURL is the production API root.
const DefaultBaseURL = "https://api.cloudflare.com/client/v4"

// PerPage is the page size used for every list call.
const PerPage = 50

// maxBody caps API response bodies read into memory.
const maxBody = 4 << 20

// Sentinel errors. APIError matches them through Is by status.
var (
	// ErrRateLimited is a 429; use RetryAfter for the wait.
	ErrRateLimited = errors.New("cloudflare: rate limited")
	// ErrNotFound is a 404 (rule or address already gone).
	ErrNotFound = errors.New("cloudflare: not found")
	// ErrTokenMissing means no cf_api_token secret is configured. It is a
	// *model.Error so handlers answer 409 cf_token_missing.
	ErrTokenMissing = model.Conflict("cf_token_missing", "Add a Cloudflare API token under Settings, Secrets first.")
	// ErrZoneMissing means the domain row has no cf_zone_id.
	ErrZoneMissing = model.Conflict("cf_zone_missing", "This domain has no Cloudflare zone id.")
	// ErrAccountMissing means no account id could be determined.
	ErrAccountMissing = model.Conflict("cf_account_missing", "Set cf_account_id in settings or add a zone first.")
)

// TokenFunc returns the API token at call time (read from the S-class
// secret so a rotated token takes effect without a restart). An empty token
// means ErrTokenMissing.
type TokenFunc func(ctx context.Context) (string, error)

// StaticToken returns a TokenFunc for a fixed token (tests, CLI).
func StaticToken(tok string) TokenFunc {
	return func(context.Context) (string, error) { return tok, nil }
}

// Message is one entry of the errors or messages arrays of the envelope.
type Message struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// APIError is a non-success response.
type APIError struct {
	Status     int
	Method     string
	Path       string
	Errors     []Message
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "cloudflare: %s %s: HTTP %d", e.Method, e.Path, e.Status)
	for _, m := range e.Errors {
		fmt.Fprintf(&b, "; %d %s", m.Code, m.Message)
	}
	return b.String()
}

// Is maps 429 to ErrRateLimited and 404 to ErrNotFound.
func (e *APIError) Is(target error) bool {
	switch target {
	case ErrRateLimited:
		return e.Status == http.StatusTooManyRequests
	case ErrNotFound:
		return e.Status == http.StatusNotFound
	}
	return false
}

// HasCode reports whether the response carried the given Cloudflare error
// code.
func (e *APIError) HasCode(code int) bool {
	for _, m := range e.Errors {
		if m.Code == code {
			return true
		}
	}
	return false
}

// RetryAfter returns how long to wait before retrying after err and whether
// err is a rate limit at all. A 429 without a header waits DefaultRetry.
func RetryAfter(err error) (time.Duration, bool) {
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusTooManyRequests {
		return 0, false
	}
	if ae.RetryAfter > 0 {
		return ae.RetryAfter, true
	}
	return DefaultRetry, true
}

// DefaultRetry is the requeue delay for a 429 without Retry-After.
const DefaultRetry = time.Minute

// Zone is one zone of GET /zones.
type Zone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Account struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"account"`
}

// RoutingStatus is the result of GET /zones/{zone}/email/routing.
type RoutingStatus struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Status  string `json:"status"`
	Tag     string `json:"tag"`
}

// DNSRecord is one record Cloudflare requires for routing.
type DNSRecord struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	Priority int    `json:"priority,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
}

// Matcher is one rule matcher.
type Matcher struct {
	Type  string `json:"type"`            // literal | all
	Field string `json:"field,omitempty"` // to
	Value string `json:"value,omitempty"`
}

// Action is one rule action.
type Action struct {
	Type  string   `json:"type"` // forward | drop | worker
	Value []string `json:"value,omitempty"`
}

// Rule is a routing rule (also the catch-all, whose matcher is type all).
type Rule struct {
	ID       string    `json:"id,omitempty"`
	Tag      string    `json:"tag,omitempty"`
	Name     string    `json:"name"`
	Enabled  bool      `json:"enabled"`
	Priority int       `json:"priority"`
	Matchers []Matcher `json:"matchers"`
	Actions  []Action  `json:"actions"`
}

// Address is a destination address of the account.
type Address struct {
	ID       string `json:"id"`
	Tag      string `json:"tag,omitempty"`
	Email    string `json:"email"`
	Verified string `json:"verified,omitempty"` // timestamp when verified
	Created  string `json:"created,omitempty"`
	Modified string `json:"modified,omitempty"`
}

// IsVerified reports whether Cloudflare confirmed the address.
func (a Address) IsVerified() bool { return strings.TrimSpace(a.Verified) != "" }

type envelope struct {
	Success    bool            `json:"success"`
	Errors     []Message       `json:"errors"`
	Messages   []Message       `json:"messages"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *struct {
		Page       int `json:"page"`
		PerPage    int `json:"per_page"`
		Count      int `json:"count"`
		TotalCount int `json:"total_count"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

// Client talks to the Cloudflare API with a bearer token.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Token   TokenFunc
	// UserAgent is sent on every request.
	UserAgent string
}

// NewClient builds a client. baseURL "" means DefaultBaseURL; httpClient
// nil means a client with a 30 s timeout.
func NewClient(baseURL string, httpClient *http.Client, token TokenFunc) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{BaseURL: strings.TrimSuffix(baseURL, "/"), HTTP: httpClient, Token: token, UserAgent: "veil"}
}

// do performs one request; body (when not nil) is JSON encoded and the
// envelope result decoded into out (when not nil). It returns the envelope
// for paging callers.
func (c *Client) do(ctx context.Context, method, path string, body any, out any) (*envelope, error) {
	tok, err := c.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: token: %w", err)
	}
	if strings.TrimSpace(tok) == "" {
		return nil, ErrTokenMissing
	}
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("cloudflare: encode: %w", err)
		}
		rdr = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("cloudflare: %s %s: read: %w", method, path, err)
	}
	var env envelope
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &env); err != nil && resp.StatusCode < 300 {
			return nil, fmt.Errorf("cloudflare: %s %s: decode: %w", method, path, err)
		}
	}
	if resp.StatusCode >= 300 || !env.Success {
		ae := &APIError{Status: resp.StatusCode, Method: method, Path: path, Errors: env.Errors}
		if ae.Status < 300 {
			// success=false with a 2xx; treat as a bad request so callers
			// never mistake it for a transient failure
			ae.Status = http.StatusBadRequest
		}
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if secs, err := strconv.Atoi(strings.TrimSpace(ra)); err == nil && secs > 0 {
				ae.RetryAfter = time.Duration(secs) * time.Second
			} else if t, err := http.ParseTime(ra); err == nil {
				if d := time.Until(t); d > 0 {
					ae.RetryAfter = d
				}
			}
		}
		return nil, ae
	}
	if out != nil && len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return nil, fmt.Errorf("cloudflare: %s %s: decode result: %w", method, path, err)
		}
	}
	return &env, nil
}

// list pages through a collection endpoint, appending each page's result
// array into out (a pointer to a slice).
func (c *Client) list(ctx context.Context, path string, query url.Values, appendPage func(json.RawMessage) error) error {
	if query == nil {
		query = url.Values{}
	}
	query.Set("per_page", strconv.Itoa(PerPage))
	for page := 1; page <= 1000; page++ {
		query.Set("page", strconv.Itoa(page))
		env, err := c.do(ctx, http.MethodGet, path+"?"+query.Encode(), nil, nil)
		if err != nil {
			return err
		}
		n := 0
		if len(env.Result) > 0 && string(env.Result) != "null" {
			var probe []json.RawMessage
			if err := json.Unmarshal(env.Result, &probe); err != nil {
				return fmt.Errorf("cloudflare: GET %s: decode page: %w", path, err)
			}
			n = len(probe)
			if err := appendPage(env.Result); err != nil {
				return err
			}
		}
		if env.ResultInfo != nil {
			if env.ResultInfo.TotalPages > 0 && page >= env.ResultInfo.TotalPages {
				return nil
			}
			if env.ResultInfo.TotalPages == 0 && n < PerPage {
				return nil
			}
			continue
		}
		if n < PerPage {
			return nil
		}
	}
	return errors.New("cloudflare: too many pages")
}

// Zones lists every zone the token can read.
func (c *Client) Zones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	err := c.list(ctx, "/zones", nil, func(raw json.RawMessage) error {
		var page []Zone
		if err := json.Unmarshal(raw, &page); err != nil {
			return fmt.Errorf("cloudflare: decode zones: %w", err)
		}
		out = append(out, page...)
		return nil
	})
	return out, err
}

// Zone fetches one zone by id.
func (c *Client) Zone(ctx context.Context, zoneID string) (*Zone, error) {
	var z Zone
	if _, err := c.do(ctx, http.MethodGet, "/zones/"+url.PathEscape(zoneID), nil, &z); err != nil {
		return nil, err
	}
	return &z, nil
}

// RoutingStatus returns whether Email Routing is enabled on the zone.
func (c *Client) RoutingStatus(ctx context.Context, zoneID string) (*RoutingStatus, error) {
	var s RoutingStatus
	if _, err := c.do(ctx, http.MethodGet, "/zones/"+url.PathEscape(zoneID)+"/email/routing", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// EnableRouting turns Email Routing on (Cloudflare adds its MX and SPF).
func (c *Client) EnableRouting(ctx context.Context, zoneID string) (*RoutingStatus, error) {
	var s RoutingStatus
	if _, err := c.do(ctx, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/email/routing/enable", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// RoutingDNS returns the records Cloudflare requires for routing. Both
// response shapes (a bare array, or an object with "record") are accepted.
func (c *Client) RoutingDNS(ctx context.Context, zoneID string) ([]DNSRecord, error) {
	var raw json.RawMessage
	if _, err := c.do(ctx, http.MethodGet, "/zones/"+url.PathEscape(zoneID)+"/email/routing/dns", nil, &raw); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var recs []DNSRecord
	if err := json.Unmarshal(raw, &recs); err == nil {
		return recs, nil
	}
	var obj struct {
		Record []DNSRecord `json:"record"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("cloudflare: decode routing dns: %w", err)
	}
	return obj.Record, nil
}

func rulesPath(zoneID string) string {
	return "/zones/" + url.PathEscape(zoneID) + "/email/routing/rules"
}

// ListRules returns every routing rule of the zone (the catch-all is not
// part of this list).
func (c *Client) ListRules(ctx context.Context, zoneID string) ([]Rule, error) {
	var out []Rule
	err := c.list(ctx, rulesPath(zoneID), nil, func(raw json.RawMessage) error {
		var page []Rule
		if err := json.Unmarshal(raw, &page); err != nil {
			return fmt.Errorf("cloudflare: decode rules: %w", err)
		}
		out = append(out, page...)
		return nil
	})
	return out, err
}

// CreateRule adds a rule and returns it with its id.
func (c *Client) CreateRule(ctx context.Context, zoneID string, r Rule) (*Rule, error) {
	var out Rule
	if _, err := c.do(ctx, http.MethodPost, rulesPath(zoneID), r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetRule fetches one rule.
func (c *Client) GetRule(ctx context.Context, zoneID, ruleID string) (*Rule, error) {
	var out Rule
	if _, err := c.do(ctx, http.MethodGet, rulesPath(zoneID)+"/"+url.PathEscape(ruleID), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateRule replaces a rule.
func (c *Client) UpdateRule(ctx context.Context, zoneID, ruleID string, r Rule) (*Rule, error) {
	var out Rule
	if _, err := c.do(ctx, http.MethodPut, rulesPath(zoneID)+"/"+url.PathEscape(ruleID), r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteRule removes a rule. A 404 is returned as ErrNotFound.
func (c *Client) DeleteRule(ctx context.Context, zoneID, ruleID string) error {
	_, err := c.do(ctx, http.MethodDelete, rulesPath(zoneID)+"/"+url.PathEscape(ruleID), nil, nil)
	return err
}

// GetCatchAll returns the zone catch-all rule.
func (c *Client) GetCatchAll(ctx context.Context, zoneID string) (*Rule, error) {
	var out Rule
	if _, err := c.do(ctx, http.MethodGet, rulesPath(zoneID)+"/catch_all", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetCatchAll replaces the zone catch-all rule.
func (c *Client) SetCatchAll(ctx context.Context, zoneID string, r Rule) (*Rule, error) {
	var out Rule
	if _, err := c.do(ctx, http.MethodPut, rulesPath(zoneID)+"/catch_all", r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func addressesPath(accountID string) string {
	return "/accounts/" + url.PathEscape(accountID) + "/email/routing/addresses"
}

// ListAddresses returns every destination address of the account.
func (c *Client) ListAddresses(ctx context.Context, accountID string) ([]Address, error) {
	var out []Address
	err := c.list(ctx, addressesPath(accountID), nil, func(raw json.RawMessage) error {
		var page []Address
		if err := json.Unmarshal(raw, &page); err != nil {
			return fmt.Errorf("cloudflare: decode addresses: %w", err)
		}
		out = append(out, page...)
		return nil
	})
	return out, err
}

// CreateAddress registers a destination address; Cloudflare mails the
// verification itself.
func (c *Client) CreateAddress(ctx context.Context, accountID, email string) (*Address, error) {
	var out Address
	if _, err := c.do(ctx, http.MethodPost, addressesPath(accountID), map[string]string{"email": email}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetAddress fetches one address (Verified is set once confirmed).
func (c *Client) GetAddress(ctx context.Context, accountID, addressID string) (*Address, error) {
	var out Address
	if _, err := c.do(ctx, http.MethodGet, addressesPath(accountID)+"/"+url.PathEscape(addressID), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteAddress removes a destination address.
func (c *Client) DeleteAddress(ctx context.Context, accountID, addressID string) error {
	_, err := c.do(ctx, http.MethodDelete, addressesPath(accountID)+"/"+url.PathEscape(addressID), nil, nil)
	return err
}
