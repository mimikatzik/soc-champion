// Package ctxstore — окна счётчиков и справочники контекста в памяти.
// Интерфейс Source можно заменить реализацией поверх Redis/БД/внешнего API.
package ctxstore

import (
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// Context — контекст события из справочников.
type Context struct {
	Criticality float64 // критичность учётной записи/актива 0..1
	Reputation  float64 // «плохость» IP 0..1
	KnownIP     bool    // были успешные входы этой учётки с этого IP
}

var ErrUnavailable = errors.New("справочники контекста недоступны")

// Source — то, что нужно конвейеру обработки от контекста и счётчиков.
type Source interface {
	RecordFailed(user, ip string, at time.Time)
	CountFailed(user, ip string, at time.Time) (byIP, byUser int)
	RecordSuccess(user, ip string)
	Lookup(user, ip string) (Context, error)
}

type Memory struct {
	mu       sync.Mutex
	window   time.Duration
	failIP   map[string][]time.Time
	failUser map[string][]time.Time
	success  map[string]map[string]bool
	crit     map[string]float64
	bad      map[string]float64
}

func NewMemory(window time.Duration, crit, bad map[string]float64, known map[string][]string) *Memory {
	m := &Memory{
		window:   window,
		failIP:   map[string][]time.Time{},
		failUser: map[string][]time.Time{},
		success:  map[string]map[string]bool{},
		crit:     crit,
		bad:      bad,
	}
	for u, ips := range known {
		for _, ip := range ips {
			m.markSuccess(u, ip)
		}
	}
	return m
}

func (m *Memory) prune(list []time.Time, at time.Time) []time.Time {
	cut := at.Add(-m.window)
	out := list[:0]
	for _, t := range list {
		if t.After(cut) {
			out = append(out, t)
		}
	}
	return out
}

func (m *Memory) RecordFailed(user, ip string, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failIP[ip] = append(m.prune(m.failIP[ip], at), at)
	m.failUser[user] = append(m.prune(m.failUser[user], at), at)
}

func (m *Memory) CountFailed(user, ip string, at time.Time) (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cut := at.Add(-m.window)
	count := func(list []time.Time) int {
		n := 0
		for _, t := range list {
			if t.After(cut) && !t.After(at) {
				n++
			}
		}
		return n
	}
	return count(m.failIP[ip]), count(m.failUser[user])
}

func (m *Memory) markSuccess(user, ip string) {
	if m.success[user] == nil {
		m.success[user] = map[string]bool{}
	}
	m.success[user][ip] = true
}

func (m *Memory) RecordSuccess(user, ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.markSuccess(user, ip)
}

func (m *Memory) Lookup(user, ip string) (Context, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := Context{Criticality: m.criticality(user), Reputation: m.reputation(ip)}
	c.KnownIP = m.success[user][ip]
	return c, nil
}

func (m *Memory) criticality(user string) float64 {
	if v, ok := m.crit[user]; ok {
		return v
	}
	u := strings.ToLower(user)
	switch {
	case u == "admin" || u == "root" || u == "administrator":
		return 1.0
	case strings.HasPrefix(u, "svc"):
		return 0.7
	case user == "":
		return 0.3
	}
	return 0.3
}

func (m *Memory) reputation(ip string) float64 {
	if v, ok := m.bad[ip]; ok {
		return v
	}
	if p := net.ParseIP(ip); p != nil && (p.IsPrivate() || p.IsLoopback()) {
		return 0.1
	}
	return 0.4
}
