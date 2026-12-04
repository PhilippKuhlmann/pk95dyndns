package events

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestSenderRetryOrderAndDrop(t *testing.T) {
	var mu sync.Mutex
	var got []string
	status := 503
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/events" || r.Header.Get("Authorization") != "Bearer core-token" {
			t.Errorf("request %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var ev Event
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		defer mu.Unlock()
		if status < 300 || status == 422 {
			got = append(got, ev.Type)
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	s := NewSender(srv.URL+"/", "core-token")
	s.now = func() time.Time { return now }
	s.Send(IPChanged, Info, "a", "", nil)
	s.Send(UpdateFailed, Warning, "b", "", map[string]any{"x": 1})
	s.Deliver(context.Background())
	if s.Pending() != 2 {
		t.Fatalf("Core down: %d pending", s.Pending())
	}
	mu.Lock()
	status = 202
	mu.Unlock()
	s.Deliver(context.Background())
	if s.Pending() != 0 || len(got) != 2 || got[0] != IPChanged || got[1] != UpdateFailed {
		t.Fatalf("delivered %v, pending %d", got, s.Pending())
	}
	// 422: Core will never take it, so it is dropped instead of blocking the queue.
	mu.Lock()
	status = 422
	mu.Unlock()
	s.Send(CGNAT, Warning, "c", "", nil)
	s.Deliver(context.Background())
	if s.Pending() != 0 {
		t.Fatal("422 not dropped")
	}
	// Older than one hour: dropped without a request.
	mu.Lock()
	status = 503
	mu.Unlock()
	s.Send(AuthFailed, Critical, "d", "", nil)
	now = now.Add(61 * time.Minute)
	s.Deliver(context.Background())
	if s.Pending() != 0 {
		t.Fatal("old event kept")
	}
}
