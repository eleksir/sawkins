// Package log wraps log/slog for easier and convenient use.
package log

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"os"
	"sync"
	"time"
)

var (
	mu sync.Mutex
	// Handler is the active slog handler.
	Handler slog.Handler
	// Ctx is the background context passed to the handler.
	Ctx = context.Background()
	// Logger is a standard library logger backed by Handler at error level.
	Logger log.Logger
	// LogFileHandler is the destination the logger writes to.
	LogFileHandler = os.Stderr
	// LogLevel is the active log level.
	LogLevel    = slog.LevelInfo
	initialized bool
)

func initLocked(level string, fileDescriptor *os.File) {
	LogFileHandler = fileDescriptor

	switch level {
	case "debug":
		LogLevel = slog.LevelDebug
	case "info":
		LogLevel = slog.LevelInfo
	case "warn":
		LogLevel = slog.LevelWarn
	case "error":
		LogLevel = slog.LevelError
	default:
		LogLevel = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key != slog.TimeKey {
				return a
			}

			a.Value = slog.StringValue(a.Value.Time().Format(time.DateTime))

			return a
		},
		Level: LogLevel,
	}

	Handler = slog.NewTextHandler(fileDescriptor, opts)
	slog.SetDefault(slog.New(Handler))

	Logger = *slog.NewLogLogger(Handler, slog.LevelError)

	initialized = true
}

// Init sets up the logger. Level can be error, warn, info, debug; otherwise info level is selected.
func Init(level string, fileDescriptor *os.File) {
	mu.Lock()
	defer mu.Unlock()

	initLocked(level, fileDescriptor)
}

// SetLevel changes the active log level and keeps the current writer.
func SetLevel(level string) {
	mu.Lock()
	defer mu.Unlock()

	initLocked(level, LogFileHandler)
}

// GetLevel returns the active log level name, or "unknown" before Init.
func GetLevel() string {
	mu.Lock()
	defer mu.Unlock()

	return getLevelLocked()
}

// getLevelLocked returns the active level; the caller must hold mu.
func getLevelLocked() string {
	if Handler == nil {
		return "unknown"
	}

	switch {
	case Handler.Enabled(Ctx, slog.LevelDebug):
		return "debug"
	case Handler.Enabled(Ctx, slog.LevelInfo):
		return "info"
	case Handler.Enabled(Ctx, slog.LevelWarn):
		return "warn"
	case Handler.Enabled(Ctx, slog.LevelError):
		return "error"
	default:
		return "unknown"
	}
}

// Fatal logs message at error level and exits the process.
func Fatal(message string) {
	slog.Error(message)
	os.Exit(1)
}

// Fatalf logs a formatted message at error level and exits the process.
func Fatalf(format string, a ...any) {
	slog.Error(fmt.Sprintf(format, a...))
	os.Exit(1)
}

// Error logs message at error level.
func Error(message string) {
	slog.Error(message)
}

// Errorf logs a formatted message at error level.
func Errorf(format string, a ...any) {
	slog.Error(fmt.Sprintf(format, a...))
}

// Warn logs message at warning level.
func Warn(message string) {
	slog.Warn(message)
}

// Warnf logs a formatted message at warning level.
func Warnf(format string, a ...any) {
	slog.Warn(fmt.Sprintf(format, a...))
}

// Info logs message at info level.
func Info(message string) {
	slog.Info(message)
}

// Infof logs a formatted message at info level.
func Infof(format string, a ...any) {
	slog.Info(fmt.Sprintf(format, a...))
}

// Debug logs message at debug level.
func Debug(message string) {
	slog.Debug(message)
}

// Debugf logs a formatted message at debug level.
func Debugf(format string, a ...any) {
	slog.Debug(fmt.Sprintf(format, a...))
}

// Close flushes and closes the log file, leaving stderr open.
func Close() {
	mu.Lock()
	defer mu.Unlock()

	if LogFileHandler == nil || LogFileHandler == os.Stderr {
		initialized = false

		return
	}

	if err := LogFileHandler.Close(); err != nil {
		slog.Warn("failed to close log file", "error", err)
	}

	initialized = false
}

// ReOpenLog reopens the configured log file so external rotation is picked up.
func ReOpenLog() {
	mu.Lock()
	defer mu.Unlock()

	if !initialized {
		return
	}

	filename := LogFileHandler.Name()

	if filename == os.Stderr.Name() {
		return
	}

	loglevel := getLevelLocked()

	// Open the replacement before closing the old file: a failed open must leave the active writer
	// usable instead of pointing at a closed descriptor (F-128).
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "time=%q level=ERROR msg=%q\n", time.Now().Format(time.DateTime), err)

		return
	}

	if err := LogFileHandler.Close(); err != nil {
		slog.Warn("failed to close log file", "error", err)
	}

	initLocked(loglevel, file)
}
