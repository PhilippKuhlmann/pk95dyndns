// Package routes is http.ServeMux with a readable route table: every registered pattern is
// recorded, so a test can walk all routes (demo mode: every write is refused).
package routes

import (
	"net/http"
	"slices"
)

// Mux records the patterns registered with Handle and HandleFunc.
type Mux struct {
	mux      http.ServeMux
	patterns []string
}

// Handle registers h for pattern, as http.ServeMux.Handle.
func (m *Mux) Handle(pattern string, h http.Handler) {
	m.mux.Handle(pattern, h)
	m.patterns = append(m.patterns, pattern)
}

// HandleFunc registers h for pattern, as http.ServeMux.HandleFunc.
func (m *Mux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(h))
}

// ServeHTTP dispatches as http.ServeMux.
func (m *Mux) ServeHTTP(w http.ResponseWriter, r *http.Request) { m.mux.ServeHTTP(w, r) }

// Patterns returns all registered patterns in the order of their registration.
func (m *Mux) Patterns() []string { return slices.Clone(m.patterns) }
