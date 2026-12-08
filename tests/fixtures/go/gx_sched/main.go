// gx_sched: goroutines, channels, a mutex, a timer and a sleep. The result line depends on every
// goroutine finishing and on timers firing (the scheduler parks Ms on events and waits on timers).
package main

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
)

func main() {
	jobs := make(chan int)
	results := make(chan int, 16)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range jobs {
				runtime.Gosched()
				results <- j * j
			}
		}(w)
	}
	for i := 1; i <= 10; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	close(results)
	sum := 0
	for r := range results {
		sum += r
	}

	var mu sync.Mutex
	count := 0
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			mu.Lock()
			count++
			mu.Unlock()
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}

	t0 := time.Now()
	timer := time.NewTimer(150 * time.Millisecond)
	fired := "no"
	select {
	case <-timer.C:
		fired = "yes"
	case <-time.After(10 * time.Second):
	}
	time.Sleep(50 * time.Millisecond)
	slept := time.Since(t0) >= 200*time.Millisecond

	tick := time.NewTicker(20 * time.Millisecond)
	ticks := 0
	for range tick.C {
		ticks++
		if ticks == 3 {
			break
		}
	}
	tick.Stop()

	msg := fmt.Sprintf("gx-sched: sum=%d count=%d timer=%s slept=%v ticks=%d", sum, count, fired, slept, ticks)
	if err := os.WriteFile(`C:\result_gosched.txt`, []byte(msg), 0o644); err != nil {
		os.Exit(2)
	}
	fmt.Println(msg)
}
