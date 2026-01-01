package main

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"
)

const requestTimeout = 10 * time.Second

// newServer serves each request on its own goroutine. The whole request, headers and body, must arrive within
// timeout.
func newServer(addr string, handler http.Handler, timeout time.Duration) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: timeout,
		ReadTimeout:       timeout,
		WriteTimeout:      2 * timeout,
		// Otherwise net/http answers OPTIONS * with 200 itself.
		DisableGeneralOptionsHandler: true,
	}
}

func newReceiver(secret string, handle func(event map[string]any) error) (*receiver, error) {
	if secret == "" {
		return nil, errors.New("set BEAM_WEBHOOK_SECRET")
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "beam_whsec_"))
	if !strings.HasPrefix(secret, "beam_whsec_") || err != nil || len(key) == 0 {
		return nil, errors.New("BEAM_WEBHOOK_SECRET is not a signing secret")
	}
	return &receiver{secret: secret, handle: handle, now: func() int64 { return time.Now().Unix() }}, nil
}
