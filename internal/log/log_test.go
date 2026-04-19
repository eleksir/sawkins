package log

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReOpenLog_NoGoroutineLeak(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sawkins.log")

	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create log file: %v", err)
	}

	Init("info", f)

	baseline := runtime.NumGoroutine()

	for range 5 {
		ReOpenLog()
	}

	// Give any wrongly spawned worker a bounded window to appear before counting.
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseline+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if got := runtime.NumGoroutine(); got > baseline+2 {
		t.Fatalf("goroutines = %d, want <= %d after 5 reopens", got, baseline+2)
	}

	Infof("after reopen")

	Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}

	if !strings.Contains(string(data), "after reopen") {
		t.Fatalf("log line missing after reopen; file contents: %q", string(data))
	}
}

// TestReOpenLog_FailureKeepsWriter reproduces F-128: ReOpenLog closed the active file before opening
// the replacement, so a failed open left the logger writing to a closed descriptor.
func TestReOpenLog_FailureKeepsWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sawkins.log")

	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create log file: %v", err)
	}

	Init("info", f)

	// Removing the directory makes the reopen fail while the open descriptor stays valid.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("remove log directory: %v", err)
	}

	ReOpenLog()

	Infof("after failed reopen")

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek log file: %v", err)
	}

	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}

	if !strings.Contains(string(data), "after failed reopen") {
		t.Fatalf("log line missing after a failed reopen; file contents: %q", string(data))
	}

	Close()
}

// TestGetLevel_ConcurrentWithSetLevel covers F-155: GetLevel must read the handler under the same
// mutex Init/SetLevel use. Run with -race; the previous unlocked read raced a re-init.
func TestGetLevel_ConcurrentWithSetLevel(t *testing.T) {
	Init("info", os.Stderr)
	t.Cleanup(func() { Init("info", os.Stderr) })

	var wg sync.WaitGroup

	for range 4 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for range 2000 {
				_ = GetLevel()
			}
		}()
	}

	wg.Add(1)

	go func() {
		defer wg.Done()

		for i := range 500 {
			if i%2 == 0 {
				SetLevel("debug")
			} else {
				SetLevel("info")
			}
		}
	}()

	wg.Wait()

	if got := GetLevel(); got != "info" {
		t.Fatalf("final level = %q, want info", got)
	}
}
