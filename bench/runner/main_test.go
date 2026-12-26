package main

import (
	"context"
	"testing"
	"time"
)

// An interrupt has to end the wait for a proxy that does not get ready.
func TestInterruptEndsWait(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no docker, so no proxy gets ready
	var interrupt context.CancelFunc
	ctx, interrupt = context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, interrupt)
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		waitReady([]string{"suhaib"})
	}()
	select {
	case p := <-done:
		if _, ok := p.(fatalError); !ok {
			t.Errorf("got %v, want a fatal error", p)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting after the interrupt")
	}
}
