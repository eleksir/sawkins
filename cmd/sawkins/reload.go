package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"sawkins/internal/dnsclient"
	"sawkins/internal/log"
	"sawkins/internal/sawkins"
)

// resolverTimeout returns the DNS per-attempt timeout for cfg. The startup and reload paths share it
// so a reload cannot silently change the DNS budget (F-76).
func resolverTimeout(cfg *sawkins.Config) time.Duration {
	return time.Duration(cfg.ResolveTimeout) * time.Second
}

// applyReload installs cfg and resolver on the running server. It reports nil only when the server
// accepted the new configuration, so the caller can keep the previous resolver alive on failure.
func applyReload(server *sawkins.Server, cfg *sawkins.Config, res *dnsclient.Resolver) error {
	if server == nil {
		return errors.New("server is not running")
	}

	rebindErr := server.Rebind(cfg, res)
	if rebindErr == nil {
		log.Infof("server configuration updated, listener rebind successful")

		return nil
	}

	log.Warnf("failed to rebind listener: %v; keeping old listener active", rebindErr)

	if updateErr := server.UpdateConfig(cfg, res); updateErr != nil {
		return fmt.Errorf("server rejected the new configuration: %w", updateErr)
	}

	log.Infof("server configuration updated without rebinding the listener")

	return nil
}

// closeLogFile releases a file returned by openLogFile without ever closing stderr.
func closeLogFile(file *os.File) {
	if file == nil || file == os.Stderr {
		return
	}

	if err := file.Close(); err != nil {
		log.Warnf("failed to close unused log file: %v", err)
	}
}
