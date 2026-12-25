package smtp

import (
	"log/slog"
	"net"
	"sync"
	"time"
)

// ipLimiter enforces the section 4.7 connection limits per remote IP: a cap
// on concurrent connections and a sliding window on connections per minute.
// It is in memory only; the spec keeps these limits transient.
type ipLimiter struct {
	maxConcurrent int           // <= 0 disables
	maxPerWindow  int           // <= 0 disables
	window        time.Duration // one minute
	now           func() time.Time

	mu      sync.Mutex
	entries map[string]*ipEntry
}

type ipEntry struct {
	active int
	starts []time.Time
}

func newIPLimiter(maxConcurrent, maxPerWindow int, window time.Duration) *ipLimiter {
	return &ipLimiter{
		maxConcurrent: maxConcurrent,
		maxPerWindow:  maxPerWindow,
		window:        window,
		now:           time.Now,
		entries:       make(map[string]*ipEntry),
	}
}

// acquire registers a new connection from ip. It returns false when either
// limit is exceeded; the caller then replies 421 and closes without calling
// release.
func (l *ipLimiter) acquire(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e := l.entries[ip]
	if e == nil {
		e = &ipEntry{}
		l.entries[ip] = e
	}
	// Drop starts outside the window.
	cut := now.Add(-l.window)
	kept := e.starts[:0]
	for _, t := range e.starts {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	e.starts = kept
	if l.maxConcurrent > 0 && e.active >= l.maxConcurrent {
		return false
	}
	if l.maxPerWindow > 0 && len(e.starts) >= l.maxPerWindow {
		return false
	}
	e.active++
	e.starts = append(e.starts, now)
	// Opportunistic cleanup of idle entries so the map does not grow forever.
	if len(l.entries) > 1024 {
		for k, v := range l.entries {
			if v.active == 0 && (len(v.starts) == 0 || !v.starts[len(v.starts)-1].After(cut)) {
				delete(l.entries, k)
			}
		}
	}
	return true
}

// release ends one connection from ip.
func (l *ipLimiter) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[ip]
	if e == nil {
		return
	}
	if e.active > 0 {
		e.active--
	}
	if e.active == 0 && len(e.starts) == 0 {
		delete(l.entries, ip)
	}
}

// limitListener applies ipLimiter at accept time. An over limit connection
// gets a 421 greeting and is closed; Accept keeps serving the next one.
type limitListener struct {
	net.Listener
	lim      *ipLimiter
	hostname string
	log      *slog.Logger
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := remoteIP(c.RemoteAddr())
		if l.lim.acquire(ip) {
			return &limitedConn{Conn: c, ip: ip, lim: l.lim}, nil
		}
		l.log.Warn("connection limit reached", "remote_ip", ip)
		go func(c net.Conn) {
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Write([]byte("421 4.7.0 " + l.hostname + " Too many connections, try again later\r\n"))
			_ = c.Close()
		}(c)
	}
}

// limitedConn releases its IP slot exactly once on Close.
type limitedConn struct {
	net.Conn
	ip   string
	lim  *ipLimiter
	once sync.Once
}

func (c *limitedConn) Close() error {
	c.once.Do(func() { c.lim.release(c.ip) })
	return c.Conn.Close()
}

// remoteIP returns the host part of addr, or the whole string when it has no
// port (unix sockets, tests with fake addresses).
func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}
