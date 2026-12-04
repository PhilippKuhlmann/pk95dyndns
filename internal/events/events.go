// Package events delivers events to PK95 Core (app protocol §4) with an in-memory retry queue.
package events

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Event types (docs/api.md → Events).
const (
	IPChanged       = "dyndns.ip.changed"
	DetectionFailed = "dyndns.ip.detection_failed"
	CGNAT           = "dyndns.ip.cgnat"
	UpdateFailed    = "dyndns.update.failed"
	UpdateRecovered = "dyndns.update.recovered"
	AuthFailed      = "dyndns.auth.failed"
	EntryBlocked    = "dyndns.entry.blocked"
)

// All lists the event types for the manifest.
var All = []string{IPChanged, DetectionFailed, CGNAT, UpdateFailed, UpdateRecovered, AuthFailed, EntryBlocked}

// Severities.
const (
	Info     = "info"
	Warning  = "warning"
	Critical = "critical"
)

// Limits (app protocol §4: buffer, give up after one hour).
const (
	maxAge     = time.Hour
	maxQueue   = 500
	retryEvery = 30 * time.Second
	timeout    = 10 * time.Second
)

// Event is the JSON body of POST {CORE_URL}/api/v1/events.
type Event struct {
	Type       string         `json:"type"`
	Severity   string         `json:"severity"`
	Title      string         `json:"title"`
	Body       string         `json:"body"`
	Data       map[string]any `json:"data"`
	OccurredAt string         `json:"occurred_at"`
}

// Emitter is what the engine sends events to.
type Emitter interface {
	Send(typ, severity, title, body string, data map[string]any)
}

// Log is the emitter of the standalone mode: events only go to the log.
type Log struct{}

// Send logs the event.
func (Log) Send(typ, severity, title, _ string, _ map[string]any) {
	slog.Info("event", "type", typ, "severity", severity, "title", title)
}

type queued struct {
	ev     Event
	queued time.Time
	seq    uint64
}

// Sender delivers events to Core.
type Sender struct {
	url    string
	token  string
	client *http.Client
	now    func() time.Time

	mu    sync.Mutex
	queue []queued
	seq   uint64
	wake  chan struct{}

	sendMu sync.Mutex
}

// NewSender returns a sender for PK95_CORE_URL.
func NewSender(coreURL, token string) *Sender {
	return &Sender{
		url:    strings.TrimRight(coreURL, "/") + "/api/v1/events",
		token:  token,
		client: &http.Client{Timeout: timeout},
		now:    time.Now,
		wake:   make(chan struct{}, 1),
	}
}

// Send queues an event and wakes the delivery loop.
func (s *Sender) Send(typ, severity, title, body string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	now := s.now()
	ev := Event{Type: typ, Severity: severity, Title: title, Body: body, Data: data,
		OccurredAt: now.UTC().Format(time.RFC3339)}
	s.mu.Lock()
	s.seq++
	s.queue = append(s.queue, queued{ev: ev, queued: now, seq: s.seq})
	if len(s.queue) > maxQueue {
		dropped := len(s.queue) - maxQueue
		slog.Warn("events: queue full, oldest events dropped", "dropped", dropped)
		s.queue = append([]queued(nil), s.queue[dropped:]...)
	}
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Pending returns the number of queued events.
func (s *Sender) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue)
}

// Run delivers events until ctx is done, then makes one last short attempt.
func (s *Sender) Run(ctx context.Context) {
	t := time.NewTicker(retryEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			s.Deliver(final)
			cancel()
			return
		case <-s.wake:
			s.Deliver(ctx)
		case <-t.C:
			s.Deliver(ctx)
		}
	}
}

// Deliver sends the queue in order and stops at the first failure. Events older than one
// hour are dropped.
func (s *Sender) Deliver(ctx context.Context) {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	for {
		s.mu.Lock()
		now := s.now()
		for len(s.queue) > 0 && now.Sub(s.queue[0].queued) > maxAge {
			slog.Warn("events: dropped after one hour", "type", s.queue[0].ev.Type)
			s.queue = s.queue[1:]
		}
		if len(s.queue) == 0 {
			s.mu.Unlock()
			return
		}
		head := s.queue[0]
		s.mu.Unlock()
		if !s.post(ctx, head.ev) {
			return
		}
		s.mu.Lock()
		if len(s.queue) > 0 && s.queue[0].seq == head.seq {
			s.queue = s.queue[1:]
		}
		s.mu.Unlock()
	}
}

// post sends one event. true: done (2xx, or 422 – Core will never take it).
func (s *Sender) post(ctx context.Context, ev Event) bool {
	body, err := json.Marshal(ev)
	if err != nil {
		return true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		slog.Error("events: bad Core URL", "error", err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.token)
	resp, err := s.client.Do(req)
	if err != nil {
		slog.Warn("events: Core not reachable, will retry", "type", ev.Type)
		return false
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return true
	case resp.StatusCode == http.StatusUnprocessableEntity:
		slog.Warn("events: Core rejected the event", "type", ev.Type)
		return true
	default:
		slog.Warn("events: Core answered with an error, will retry", "type", ev.Type, "status", resp.StatusCode)
		return false
	}
}
