package traffic

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// WAFState is the adaptive pacing decision for one host. Blocked is transient:
// once a normal 2xx/3xx response is observed the host returns to clear.
type WAFState struct {
	Host              string `json:"host"`
	Status            string `json:"status"`
	Blocked           bool   `json:"blocked"`
	LastStatus        int    `json:"last_status,omitempty"`
	Reason            string `json:"reason,omitempty"`
	ConsecutiveBlocks int    `json:"consecutive_blocks"`
	CooldownUntil     int64  `json:"cooldown_until,omitempty"`
	NextDelayMs       int64  `json:"next_delay_ms"`
	UpdatedAt         int64  `json:"updated_at"`
}

type hostWAF struct {
	blocked    bool
	lastStatus int
	reason     string
	blocks     int
	cooldown   time.Time
	next       time.Time
	delay      time.Duration
	updated    time.Time
}

// WAFGuard observes WAF responses and makes requests to the affected host wait
// through an exponential cooldown. Other hosts continue without delay.
type WAFGuard struct {
	mu     sync.Mutex
	hosts  map[string]*hostWAF
	base   time.Duration
	max    time.Duration
	now    func() time.Time
	sleep  func(time.Duration)
	jitter func() time.Duration
}

func newWAFGuard() *WAFGuard {
	return &WAFGuard{
		hosts:  make(map[string]*hostWAF),
		base:   2 * time.Second,
		max:    30 * time.Second,
		now:    time.Now,
		sleep:  time.Sleep,
		jitter: func() time.Duration { return time.Duration(time.Now().UnixNano() % int64(300*time.Millisecond)) },
	}
}

var wafFingerprints = []string{
	"cloudflare", "attention required", "cf-error", "cf-mitigated", "ray id",
	"request blocked", "web application firewall", "access denied", "forbidden by",
	"incapsula", "imperva", "akamai reference", "modsecurity", "safeline",
	"访问被拒绝", "请求被拦截", "安全狗", "宝塔防火墙", "防火墙拦截", "网站防火墙", "您的请求已被拦截",
}

func classifyWAF(status int, body, contentType string) (bool, string) {
	if status == 420 {
		return true, "HTTP 420 限流/反自动化"
	}
	if status == 429 {
		return true, "HTTP 429 请求过多"
	}
	if status != 403 && status != 406 && status != 503 {
		return false, ""
	}
	lower := strings.ToLower(body + "\n" + contentType)
	for _, fp := range wafFingerprints {
		if strings.Contains(lower, fp) {
			return true, "WAF 指纹匹配: " + fp
		}
	}
	return false, ""
}

func (g *WAFGuard) Wait(host string) {
	if g == nil {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	g.mu.Lock()
	s := g.hosts[host]
	now := g.now()
	var wait time.Duration
	if s != nil && s.blocked {
		// Reserve a per-host slot instead of merely sleeping on the shared
		// cooldown: concurrent requests after a 420/429 must not all wake at
		// the same instant and burst at the WAF again.
		if s.next.Before(now) {
			s.next = now
		}
		wait = s.next.Sub(now)
		if wait <= 0 && s.delay > 0 {
			wait = s.delay
			s.next = now.Add(wait)
		} else if s.delay > 0 {
			s.next = s.next.Add(s.delay)
		}
	}
	g.mu.Unlock()
	if wait > 0 {
		if g.jitter != nil {
			wait += g.jitter()
		}
		g.sleep(wait)
	}
}

// IsBlocked reports whether the host is currently in WAF backoff. The sink uses
// it to change request identity only while backing off, leaving healthy traffic
// untouched.
func (g *WAFGuard) IsBlocked(host string) bool {
	if g == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.hosts[host]
	return s != nil && s.blocked
}

// Observe records the host's latest response. A 2xx/3xx clears the guard;
// repeated WAF blocks double the cooldown up to the configured maximum.
func (g *WAFGuard) Observe(host string, status int, body, contentType string) WAFState {
	if g == nil {
		return WAFState{}
	}
	host = strings.ToLower(strings.TrimSpace(host))
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	s := g.hosts[host]
	if s == nil {
		s = &hostWAF{}
		g.hosts[host] = s
	}
	s.lastStatus = status
	s.updated = now
	if blocked, reason := classifyWAF(status, body, contentType); blocked {
		s.blocked = true
		s.blocks++
		s.reason = reason
		s.delay = g.base
		for i := 1; i < s.blocks && s.delay < g.max; i++ {
			s.delay *= 2
		}
		if s.delay > g.max {
			s.delay = g.max
		}
		s.cooldown = now.Add(s.delay)
		if s.next.Before(s.cooldown) {
			s.next = s.cooldown
		}
	} else if status >= 200 && status < 400 {
		s.blocked = false
		s.blocks = 0
		s.reason = ""
		s.delay = 0
		s.cooldown = time.Time{}
		s.next = time.Time{}
	}
	return toWAFState(host, s)
}

// States returns a stable, read-only snapshot ordered by host name.
func (g *WAFGuard) States() []WAFState {
	if g == nil {
		return []WAFState{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]WAFState, 0, len(g.hosts))
	for host, s := range g.hosts {
		out = append(out, toWAFState(host, s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func toWAFState(host string, s *hostWAF) WAFState {
	st := WAFState{
		Host: host, Status: "clear", Blocked: s.blocked, LastStatus: s.lastStatus,
		Reason: s.reason, ConsecutiveBlocks: s.blocks, NextDelayMs: s.delay.Milliseconds(),
		UpdatedAt: s.updated.Unix(),
	}
	if s.blocked {
		st.Status = "blocked_cooldown"
		st.CooldownUntil = s.cooldown.Unix()
	}
	return st
}
