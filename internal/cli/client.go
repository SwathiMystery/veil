package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/version"
)

// Client is the thin HTTP client the online commands share. It sends the
// bearer token, never an Origin header (cli tokens refuse one), decodes the
// section 6 error envelope and, on 423, asks OnLocked to unlock and retries
// once.
type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
	// OnLocked runs when a response is 423 vault_locked. Returning nil makes
	// the client repeat the request once.
	OnLocked func(ctx context.Context, c *Client) error
	// OnResponse receives every response body (for --json).
	OnResponse func(body []byte)
}

// NewClient builds a client for base with token (may be empty for the few
// public routes).
func NewClient(base, token string) *Client {
	return &Client{
		Base:  strings.TrimRight(base, "/"),
		Token: token,
		HTTP:  &http.Client{Timeout: 60 * time.Second},
	}
}

// APIError is a non 2xx response decoded from the error envelope.
type APIError struct {
	Status     int
	Code       string
	Message    string
	Fields     map[string]string
	RetryAfter int
}

func (e *APIError) Error() string {
	var b strings.Builder
	switch {
	case e.Message != "":
		b.WriteString(e.Message)
	case e.Code != "":
		b.WriteString(e.Code)
	default:
		fmt.Fprintf(&b, "HTTP %d", e.Status)
	}
	if e.Code != "" && e.Message != "" {
		fmt.Fprintf(&b, " (%s)", e.Code)
	}
	if len(e.Fields) > 0 {
		keys := make([]string, 0, len(e.Fields))
		for k := range e.Fields {
			keys = append(keys, k)
		}
		sortStrings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "\n  %s: %s", k, e.Fields[k])
		}
	}
	if e.RetryAfter > 0 {
		fmt.Fprintf(&b, "\n  retry after %d s", e.RetryAfter)
	}
	switch e.Status {
	case http.StatusUnauthorized:
		b.WriteString("\n  The token was not accepted. Pass --token, or create a cli token in the web UI under Settings, Extension and tokens, Create CLI or SMTP token.")
	case http.StatusForbidden:
		if e.Code == "scope" {
			b.WriteString("\n  This route needs a web session; use the web UI for it.")
		}
	case http.StatusNotImplemented:
		b.WriteString("\n  Not available in this release.")
	}
	return b.String()
}

// ConnError means the server could not be reached (exit 4).
type ConnError struct {
	URL string
	Err error
}

func (e *ConnError) Error() string {
	return fmt.Sprintf("cannot reach %s: %v\n  Is \"veil serve\" running? Pass --server to point elsewhere.", e.URL, e.Err)
}

func (e *ConnError) Unwrap() error { return e.Err }

// Do sends a JSON request and decodes a JSON response into out (nil to
// discard). The raw body is returned as well.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) ([]byte, error) {
	return c.do(ctx, method, path, in, out, true)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any, retryOnLock bool) ([]byte, error) {
	var body io.Reader
	contentType := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(b)
		contentType = "application/json"
	}
	status, _, raw, err := c.Raw(ctx, method, path, contentType, body, retryOnLock)
	if err != nil {
		return raw, err
	}
	_ = status
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return raw, fmt.Errorf("decode response: %w", err)
		}
	}
	return raw, nil
}

// Raw sends a request with an arbitrary body and returns status, headers and
// body. Non 2xx statuses come back as *APIError.
func (c *Client) Raw(ctx context.Context, method, path, contentType string, body io.Reader, retryOnLock bool) (int, http.Header, []byte, error) {
	var buf []byte
	if body != nil {
		var err error
		buf, err = io.ReadAll(body)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("read request body: %w", err)
		}
	}
	for attempt := 0; ; attempt++ {
		var rd io.Reader
		if buf != nil {
			rd = bytes.NewReader(buf)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("build request: %w", err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("Accept", "application/json, */*")
		req.Header.Set("User-Agent", "veil-cli/"+version.Version)
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return 0, nil, nil, &ConnError{URL: c.Base, Err: unwrapURLError(err)}
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return resp.StatusCode, resp.Header, nil, fmt.Errorf("read response: %w", err)
		}
		if c.OnResponse != nil {
			c.OnResponse(raw)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp.StatusCode, resp.Header, raw, nil
		}
		apiErr := decodeError(resp, raw)
		if resp.StatusCode == http.StatusLocked && retryOnLock && attempt == 0 && c.OnLocked != nil {
			if uerr := c.OnLocked(ctx, c); uerr != nil {
				return resp.StatusCode, resp.Header, raw, uerr
			}
			continue
		}
		return resp.StatusCode, resp.Header, raw, apiErr
	}
}

func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func decodeError(resp *http.Response, raw []byte) *APIError {
	e := &APIError{Status: resp.StatusCode}
	var env struct {
		Error struct {
			Code    string            `json:"code"`
			Message string            `json:"message"`
			Fields  map[string]string `json:"fields"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &env) == nil && (env.Error.Code != "" || env.Error.Message != "") {
		e.Code, e.Message, e.Fields = env.Error.Code, env.Error.Message, env.Error.Fields
	} else {
		e.Code = "http_" + strconv.Itoa(resp.StatusCode)
		snippet := strings.TrimSpace(string(raw))
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		if snippet != "" && !strings.HasPrefix(snippet, "<") {
			e.Message = snippet
		} else {
			e.Message = http.StatusText(resp.StatusCode)
		}
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if n, err := strconv.Atoi(ra); err == nil {
			e.RetryAfter = n
		}
	}
	return e
}

// IsStatus reports whether err is an *APIError with the given status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// isTimeout reports whether a connection error is a timeout (for doctor).
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// list fetches a paginated list route, following next_cursor until the
// server stops returning one (at most 100 pages), and returns the items.
// Routes that return a bare array work too.
func (c *Client) list(ctx context.Context, path string, q url.Values) ([]any, error) {
	if q == nil {
		q = url.Values{}
	}
	var all []any
	var bodies [][]byte
	for page := 0; page < 100; page++ {
		p := path
		if len(q) > 0 {
			p += "?" + q.Encode()
		}
		raw, err := c.Do(ctx, "GET", p, nil, nil)
		if err != nil {
			return nil, err
		}
		bodies = append(bodies, raw)
		items, next, err := decodeList(raw)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if next == "" {
			break
		}
		q.Set("cursor", next)
	}
	if len(bodies) > 1 && c.OnResponse != nil {
		// Present the merged list to --json instead of the last page only.
		merged, _ := json.Marshal(map[string]any{"items": all, "next_cursor": ""})
		c.OnResponse(merged)
	}
	return all, nil
}

// decodeList accepts {"items":[...],"next_cursor":"..."} or a bare array.
func decodeList(raw []byte) ([]any, string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, "", nil
	}
	if raw[0] == '[' {
		var items []any
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, "", fmt.Errorf("decode list: %w", err)
		}
		return items, "", nil
	}
	var env struct {
		Items      []any  `json:"items"`
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, "", fmt.Errorf("decode list: %w", err)
	}
	return env.Items, env.NextCursor, nil
}
