package dns

import (
	"context"
	"net"
	"sync"
)

// Stub is an in-memory Resolver for tests in this and other packages. Keys
// are normalized names (lowercase, no trailing dot) or IP strings. A name
// absent from every map answers "not found"; a name in Err answers that
// error instead.
type Stub struct {
	mu    sync.Mutex
	MXs   map[string][]*net.MX
	TXTs  map[string][]string
	PTRs  map[string][]string
	IPs   map[string][]net.IPAddr
	Err   map[string]error
	Calls int
}

// NewStub returns an empty stub.
func NewStub() *Stub {
	return &Stub{
		MXs:  map[string][]*net.MX{},
		TXTs: map[string][]string{},
		PTRs: map[string][]string{},
		IPs:  map[string][]net.IPAddr{},
		Err:  map[string]error{},
	}
}

func (s *Stub) count(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls++
	return s.Err[name]
}

func nxdomain(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// LookupMX implements Resolver.
func (s *Stub) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	name = Normalize(name)
	if err := s.count(name); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.MXs[name]
	if !ok {
		return nil, nxdomain(name)
	}
	return v, nil
}

// LookupTXT implements Resolver.
func (s *Stub) LookupTXT(ctx context.Context, name string) ([]string, error) {
	name = Normalize(name)
	if err := s.count(name); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.TXTs[name]
	if !ok {
		return nil, nxdomain(name)
	}
	return v, nil
}

// LookupAddr implements Resolver.
func (s *Stub) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if err := s.count(addr); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.PTRs[addr]
	if !ok {
		return nil, nxdomain(addr)
	}
	return v, nil
}

// LookupIPAddr implements Resolver.
func (s *Stub) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	host = Normalize(host)
	if err := s.count(host); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.IPs[host]
	if !ok {
		return nil, nxdomain(host)
	}
	return v, nil
}
