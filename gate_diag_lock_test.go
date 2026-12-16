package main

import (
	"sync"
	"testing"
	"time"
)

// diagMap must not take s.mu.RLock recursively: it used to call
// reachDiag() (which re-enters s.mu.RLock via currentForm /
// ingressCandidate / getEnv) while already holding the read lock.
// Go's RWMutex blocks a recursive RLock once a writer is queued, so
// diag deadlocked against the boot goroutines that take s.mu.Lock
// (refreshSubscription, serverIP, connector loop) -- and wedged every
// writer behind it. The CI gate runner hung that way right after
// create, on whichever arch lost the scheduling race.
func TestDiagMapNoRecursiveRLockDeadlock(t *testing.T) {
	s := &runtimeState{}
	done := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				s.mu.Lock()
				s.mu.Unlock()
			}
		}()
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i := 0; i < 300; i++ {
			_ = s.diagMap()
		}
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("diagMap deadlocked against queued writers (recursive RLock)")
	}
	close(done)
	wg.Wait()
}
