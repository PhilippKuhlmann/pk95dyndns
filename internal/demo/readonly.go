package demo

import (
	"io"
	"net/http"
)

// Refused is the answer (403) to everything the demo does not allow.
const Refused = "In der Demo nicht möglich."

// AllowedWrites are the only requests other than GET and HEAD the demo lets through: they
// change nothing another visitor could see. Everything else is refused, a new route too, until
// it is listed here with the reason why it is harmless.
var AllowedWrites = []string{
	"POST /login",  // opens the visitor's own session; the login limit stays on
	"POST /logout", // closes the visitor's own session

	// Tests: answered by the fakes (Internet, Providers), shown to this visitor, not stored.
	"POST /ui-api/accounts/{id}/test",
	"POST /ui-api/settings/fritzbox/test",
	"POST /ui-api/ip/detect", // "Adressen jetzt ermitteln": diagnosis only, the stored state stays

	// Not here: "Jetzt aktualisieren" (POST /ui-api/entries/{id}/update) and "Erneut versuchen"
	// (…/reset) save the entry, and the update adds a line to the history everyone sees.
	// POST /account/confirm only unlocks passkey changes, which the demo refuses anyway.
}

// ReadOnly makes the demo read-only: in front of the whole app it refuses every request that
// is not GET, HEAD or one of AllowedWrites with 403 {"error": Refused}.
func ReadOnly(next http.Handler) http.Handler {
	allowed := http.NewServeMux()
	for _, pattern := range AllowedWrites {
		allowed.Handle(pattern, next)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			_, pattern := allowed.Handler(r)
			// RawPath: an encoded slash could mean another route further in, so never allowed
			if pattern == "" || r.URL.RawPath != "" {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"`+Refused+`"}`+"\n")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
