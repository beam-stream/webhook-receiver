package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
)

const maxBodyBytes = 64 * 1024

// receiver answers BEAM's deliveries. handle does your work; an error answers 500, so BEAM retries.
type receiver struct {
	secret string
	handle func(event map[string]any) error
	now    func() int64
	seen   seenIDs
}

func (rc *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(rc.receive(w, r))
}

func (rc *receiver) receive(w http.ResponseWriter, r *http.Request) int {
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, os.ErrDeadlineExceeded):
		return http.StatusRequestTimeout
	case err != nil:
		return http.StatusBadRequest
	}
	id, timestamp, signature := r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature")
	if id == "" || !isFresh(timestamp, rc.now()) || !verifySignature(rc.secret, id, timestamp, raw, signature) {
		return http.StatusUnauthorized
	}
	var event map[string]any
	if json.Unmarshal(raw, &event) != nil {
		return http.StatusBadRequest
	}
	// A retry keeps its webhook-id. Mark the id first, so a copy arriving meanwhile is not handled twice.
	if !rc.seen.mark(id) {
		return http.StatusNoContent
	}
	// A panic in handle fails like an error, so the retry runs handle again.
	handled := func() bool { defer func() { recover() }(); return rc.handle(event) == nil }
	if !handled() {
		rc.seen.forget(id)
		return http.StatusInternalServerError
	}
	return http.StatusNoContent
}
