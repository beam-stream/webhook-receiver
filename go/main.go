package main

import (
	"log"
	"net"
	"os"
)

func main() {
	// The signing secret comes from the environment and is never logged.
	secret := os.Getenv("BEAM_WEBHOOK_SECRET")
	if secret == "" {
		log.Fatal("Set BEAM_WEBHOOK_SECRET.")
	}
	host, port := os.Getenv("HOST"), os.Getenv("PORT")
	if host == "" {
		host = "127.0.0.1"
	}
	if port == "" {
		port = "8080"
	}
	rc, err := newReceiver(secret, handle)
	if err != nil {
		log.Fatal(err)
	}
	addr := net.JoinHostPort(host, port)
	log.Printf("Listening on %s", addr)
	log.Fatal(newServer(addr, rc, requestTimeout).ListenAndServe())
}

// handle is where your work goes. BEAM waits 10 seconds for the answer, so hand anything slow to a queue.
func handle(event map[string]any) error {
	log.Printf("Received %v", event["type"])
	return nil
}
