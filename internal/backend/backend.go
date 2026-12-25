// Package backend defines the email alias backend interface of docs/SPEC.md
// section 7.1 and the registry keyed by domain.backend. Implementations live
// in internal/backend/cloudflare and internal/backend/native (the backends
// step).
package backend

import (
	"context"
	"errors"
	"sort"
	"sync"

	"github.com/SwathiMystery/veil/internal/model"
)

// Backend names, equal to the domain.backend CHECK values.
const (
	CloudflareRules  = model.BackendCloudflareRules
	CloudflareWorker = model.BackendCloudflareWorker
	NativeSMTP       = model.BackendNativeSMTP
)

// CloudflareRulesLimit is the number of routing rules a zone may hold.
const CloudflareRulesLimit = 200

// Caps describes what a backend can do. MaxAliases 0 means unlimited.
type Caps struct {
	Inbox        bool
	ReverseAlias bool
	Policy       bool
	CatchAll     bool
	MaxAliases   int
}

// Check is one row of the DNS and provider checklist.
type Check struct {
	Name     string `json:"check"`
	Expected string `json:"expected"`
	Found    string `json:"found"`
	Help     string `json:"help"`
	OK       bool   `json:"ok"`
}

// UnmanagedRule is a provider rule that veil did not create.
type UnmanagedRule struct {
	RuleID  string   `json:"rule_id"`
	Matcher string   `json:"matcher"`
	Actions []string `json:"actions"`
}

// Report is the result of Reconcile.
type Report struct {
	Managed   int             `json:"managed"`
	Unmanaged []UnmanagedRule `json:"unmanaged"`
	Missing   []string        `json:"missing"`
	Repaired  int             `json:"repaired"`
}

// Backend is implemented once per backend kind. Implementations load the
// alias domain through the store when they need zone or key material.
type Backend interface {
	Caps() Caps
	CreateAlias(ctx context.Context, a *model.Alias, d *model.Destination) (ref string, err error)
	UpdateAlias(ctx context.Context, a *model.Alias, d *model.Destination) error // status, forward, destination changes
	DeleteAlias(ctx context.Context, a *model.Alias, purge bool) error           // soft (keep dead) or purge
	AddDestination(ctx context.Context, d *model.Destination) (ref string, err error)
	DestinationVerified(ctx context.Context, d *model.Destination) (bool, error)
	DNSChecks(ctx context.Context, dom *model.Domain) ([]Check, error)
	Reconcile(ctx context.Context, dom *model.Domain) (Report, error)
}

// ErrUnknownBackend is returned by Registry.Get for a name nobody registered.
var ErrUnknownBackend = errors.New("backend: unknown backend")

// Registry maps a backend name to its implementation. It is safe for
// concurrent use.
type Registry struct {
	mu sync.RWMutex
	m  map[string]Backend
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{m: map[string]Backend{}}
}

// Register adds or replaces the implementation for name.
func (r *Registry) Register(name string, b Backend) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[name] = b
}

// Get returns the backend for name.
func (r *Registry) Get(name string) (Backend, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.m[name]
	if !ok {
		return nil, ErrUnknownBackend
	}
	return b, nil
}

// For returns the backend of a domain row.
func (r *Registry) For(dom *model.Domain) (Backend, error) {
	if dom == nil {
		return nil, ErrUnknownBackend
	}
	return r.Get(dom.Backend)
}

// Names lists the registered backend names, sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.m))
	for n := range r.m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
