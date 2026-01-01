package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testVector struct {
	Secret    string `json:"secret"`
	ID        string `json:"id"`
	Timestamp int64  `json:"timestamp"`
	Body      string `json:"body"`
	Signature string `json:"signature"`
	Rotation  struct {
		Header string `json:"header"`
	} `json:"rotation"`
}

func loadVector(t *testing.T) testVector {
	t.Helper()
	raw, err := os.ReadFile("../vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v testVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func signedFor(v testVector, id, body string) http.Header {
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(v.Secret, "beam_whsec_"))
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%s.%d.%s", id, v.Timestamp, body)
	h := http.Header{}
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", strconv.FormatInt(v.Timestamp, 10))
	h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return h
}

type testServer struct {
	addr    string
	handled atomic.Int32
}

// serve starts a receiver on a free port. A nil handle counts the events it is given.
func serve(t *testing.T, now int64, handle func(map[string]any) error, timeout time.Duration) *testServer {
	t.Helper()
	ts := &testServer{}
	if handle == nil {
		handle = func(map[string]any) error { ts.handled.Add(1); return nil }
	}
	rc, err := newReceiver(loadVector(t).Secret, handle)
	if err != nil {
		t.Fatal(err)
	}
	rc.now = func() int64 { return now }
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(ln.Addr().String(), rc, timeout)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	ts.addr = ln.Addr().String()
	return ts
}

func (ts *testServer) send(t *testing.T, method string, h http.Header, body string) int {
	req, _ := http.NewRequest(method, "http://"+ts.addr+"/", strings.NewReader(body))
	for k, vs := range h {
		req.Header[k] = vs
	}
	client := http.Client{Timeout: 5 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Error(err)
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

func (ts *testServer) sendAll(t *testing.T, body string, headers ...http.Header) []int {
	answers := make([]int, len(headers))
	var wg sync.WaitGroup
	for i, h := range headers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i] = ts.send(t, "POST", h, body)
		}()
	}
	wg.Wait()
	return answers
}

func TestVerifierPassesVector(t *testing.T) {
	v := loadVector(t)
	ts := strconv.FormatInt(v.Timestamp, 10)
	for _, header := range []string{v.Signature, v.Rotation.Header} {
		if !verifySignature(v.Secret, v.ID, ts, []byte(v.Body), header) {
			t.Fatalf("%q does not verify", header)
		}
	}
}

func TestFreshWithinFiveMinutes(t *testing.T) {
	if !isFresh("1000", 1300) || isFresh("1000", 1301) || isFresh("1000", 699) || isFresh("not a number", 1000) {
		t.Fatal("wrong freshness")
	}
}

func TestEmptySecretIsRefusedAtStart(t *testing.T) {
	if _, err := newReceiver("", nil); err == nil || err.Error() != "set BEAM_WEBHOOK_SECRET" {
		t.Fatalf("got %v", err)
	}
}

func TestMalformedSecretIsRefused(t *testing.T) {
	for _, malformed := range []string{"not a secret", "beam_whsec_", "beam_whsec_!!!!"} {
		if _, err := newReceiver(malformed, nil); err == nil || err.Error() != "BEAM_WEBHOOK_SECRET is not a signing secret" {
			t.Fatalf("%q: got %v", malformed, err)
		}
	}
}

func TestSignedDeliveryHandledOnce(t *testing.T) {
	v := loadVector(t)
	ts := serve(t, v.Timestamp, nil, requestTimeout)
	started := time.Now()
	if got := ts.send(t, "POST", signedFor(v, v.ID, v.Body), v.Body); got != 204 {
		t.Fatalf("got %d", got)
	}
	if time.Since(started) >= time.Second {
		t.Fatal("the answer took a second or more")
	}
	if got := ts.send(t, "POST", signedFor(v, v.ID, v.Body), v.Body); got != 204 {
		t.Fatalf("got %d", got)
	}
	if ts.handled.Load() != 1 {
		t.Fatalf("handled %d times", ts.handled.Load())
	}
}

func TestSignatureCoversRawBodyBytes(t *testing.T) {
	// The same JSON with different spacing has a different signature.
	v := loadVector(t)
	ts := serve(t, v.Timestamp, nil, requestTimeout)
	var respaced bytes.Buffer
	json.Indent(&respaced, []byte(v.Body), "", " ")
	if got := ts.send(t, "POST", signedFor(v, v.ID, v.Body), respaced.String()); got != 401 || ts.handled.Load() != 0 {
		t.Fatalf("got %d", got)
	}
}

func TestUnsignedTamperedStale401(t *testing.T) {
	v := loadVector(t)
	ts := serve(t, v.Timestamp, nil, requestTimeout)
	unsigned := http.Header{}
	unsigned.Set("webhook-id", v.ID)
	if got := ts.send(t, "POST", unsigned, v.Body); got != 401 {
		t.Fatalf("unsigned: got %d", got)
	}
	if got := ts.send(t, "POST", signedFor(v, v.ID, v.Body), strings.Replace(v.Body, "Any%", "Any!", 1)); got != 401 {
		t.Fatalf("tampered: got %d", got)
	}
	if ts.handled.Load() != 0 {
		t.Fatal("a refused delivery was handled")
	}
	for _, now := range []int64{v.Timestamp + 301, v.Timestamp - 301} {
		stale := serve(t, now, nil, requestTimeout)
		if got := stale.send(t, "POST", signedFor(v, v.ID, v.Body), v.Body); got != 401 || stale.handled.Load() != 0 {
			t.Fatalf("stale: got %d", got)
		}
	}
	edge := serve(t, v.Timestamp+300, nil, requestTimeout)
	if got := edge.send(t, "POST", signedFor(v, v.ID, v.Body), v.Body); got != 204 {
		t.Fatalf("300 s: got %d", got)
	}
}

func TestNonJSONBodyGets400(t *testing.T) {
	v := loadVector(t)
	ts := serve(t, v.Timestamp, nil, requestTimeout)
	if got := ts.send(t, "POST", signedFor(v, v.ID, "not json"), "not json"); got != 400 || ts.handled.Load() != 0 {
		t.Fatalf("got %d", got)
	}
}

func TestMethodOtherThanPostGets405(t *testing.T) {
	ts := serve(t, 0, nil, requestTimeout)
	for _, method := range []string{"GET", "OPTIONS", "TRACE", "PROPFIND"} {
		if got := ts.send(t, method, http.Header{}, ""); got != 405 {
			t.Fatalf("%s: got %d", method, got)
		}
	}
	conn, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 405 {
		t.Fatalf("OPTIONS *: got %d", res.StatusCode)
	}
}

func TestBodyCapIs64KiB(t *testing.T) {
	if maxBodyBytes != 64*1024 {
		t.Fatal("the cap is not 64 KiB")
	}
	v := loadVector(t)
	ts := serve(t, v.Timestamp, nil, requestTimeout)
	fits := v.Body + strings.Repeat(" ", maxBodyBytes-len(v.Body))
	if got := ts.send(t, "POST", signedFor(v, "evt_fits", fits), fits); got != 204 {
		t.Fatalf("64 KiB: got %d", got)
	}
	over := fits + " "
	if got := ts.send(t, "POST", signedFor(v, "evt_over", over), over); got != 413 {
		t.Fatalf("64 KiB + 1: got %d", got)
	}
	if ts.handled.Load() != 1 {
		t.Fatalf("handled %d", ts.handled.Load())
	}
}

func TestFailedHandleIsRetried(t *testing.T) {
	v := loadVector(t)
	var calls atomic.Int32
	ts := serve(t, v.Timestamp, func(map[string]any) error {
		if calls.Add(1) == 1 {
			return errors.New("database down")
		}
		return nil
	}, requestTimeout)
	for i, want := range []int{500, 204, 204} {
		if got := ts.send(t, "POST", signedFor(v, v.ID, v.Body), v.Body); got != want {
			t.Fatalf("attempt %d: got %d, want %d", i+1, got, want)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("handled %d times", calls.Load())
	}
}

func TestPanickingHandleIsRetried(t *testing.T) {
	v := loadVector(t)
	var calls atomic.Int32
	ts := serve(t, v.Timestamp, func(event map[string]any) error {
		if calls.Add(1) == 1 {
			_ = event["missing"].(string)
		}
		return nil
	}, requestTimeout)
	for i, want := range []int{500, 204, 204} {
		if got := ts.send(t, "POST", signedFor(v, v.ID, v.Body), v.Body); got != want {
			t.Fatalf("attempt %d: got %d, want %d", i+1, got, want)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("handled %d times", calls.Load())
	}
}

func TestTwoCopiesHandledOnce(t *testing.T) {
	v := loadVector(t)
	var calls atomic.Int32
	ts := serve(t, v.Timestamp, func(map[string]any) error {
		calls.Add(1)
		time.Sleep(200 * time.Millisecond)
		return nil
	}, requestTimeout)
	h := signedFor(v, v.ID, v.Body)
	if got := ts.sendAll(t, v.Body, h, h); got[0] != 204 || got[1] != 204 || calls.Load() != 1 {
		t.Fatalf("got %v, handled %d times", got, calls.Load())
	}
}

func TestServedConcurrently(t *testing.T) {
	// Each handle waits until both have started, so a server that serves one at a time never answers 204.
	v := loadVector(t)
	var started sync.WaitGroup
	started.Add(2)
	both := make(chan struct{})
	go func() { started.Wait(); close(both) }()
	ts := serve(t, v.Timestamp, func(map[string]any) error {
		started.Done()
		select {
		case <-both:
			return nil
		case <-time.After(2 * time.Second):
			return errors.New("alone")
		}
	}, requestTimeout)
	if got := ts.sendAll(t, v.Body, signedFor(v, "evt_a", v.Body), signedFor(v, "evt_b", v.Body)); got[0] != 204 || got[1] != 204 {
		t.Fatalf("got %v", got)
	}
}

func TestLast1000IDsRemembered(t *testing.T) {
	if rememberedIDs != 1000 {
		t.Fatal("the bound is not 1000")
	}
	v := loadVector(t)
	calls := 0
	rc, _ := newReceiver(v.Secret, func(map[string]any) error { calls++; return nil })
	rc.now = func() int64 { return v.Timestamp }
	// The receiver is called directly: a thousand HTTP requests take seconds.
	deliver := func(n int) int {
		req, _ := http.NewRequest("POST", "/", strings.NewReader(v.Body))
		req.Header = signedFor(v, fmt.Sprintf("evt_%d", n), v.Body)
		return rc.receive(nil, req)
	}
	for n := 0; n < 1000; n++ {
		deliver(n)
	}
	for _, step := range []struct{ n, calls int }{{0, 1000}, {1000, 1001}, {1, 1001}, {0, 1002}} {
		if got := deliver(step.n); got != 204 || calls != step.calls {
			t.Fatalf("evt_%d: got %d, %d calls, want %d", step.n, got, calls, step.calls)
		}
	}
}

func TestDeadlineCutsOffRequest(t *testing.T) {
	if requestTimeout != 10*time.Second {
		t.Fatal("the deadline is not 10 seconds")
	}
	ts := serve(t, 0, nil, time.Second)
	conn, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	started := time.Now()
	// The headers promise 100 bytes; only 10 arrive.
	io.WriteString(conn, "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n0123456789")
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply, _ := io.ReadAll(conn)
	if time.Since(started) >= 4*time.Second {
		t.Fatal("held for 4 seconds or more")
	}
	if len(reply) > 0 && !bytes.HasPrefix(reply, []byte("HTTP/1.1 408")) {
		t.Fatalf("got %q", reply)
	}
	if ts.handled.Load() != 0 {
		t.Fatal("handled")
	}
}
