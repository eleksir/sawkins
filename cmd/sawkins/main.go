// Sawkins is a SOCKS5 proxy server.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"sawkins/internal/dnsclient"
	"sawkins/internal/log"
	"sawkins/internal/sawkins"
)

var (
	// version is injected by the Makefile through -ldflags "-X main.version=...".
	// When empty, buildVersion derives the version from the git checkout.
	version         string
	configPath      string
	printVer        bool
	testConfig      bool
	showHelp        bool
	currentResolver *dnsclient.Resolver
	serverInstance  *sawkins.Server
	stopCh          chan struct{}
)

func main() {
	flag.StringVar(&configPath, "c", "", "Path to config file")
	flag.BoolVar(&printVer, "v", false, "Print version and exit")
	flag.BoolVar(&printVer, "version", false, "Print version and exit")
	flag.BoolVar(&testConfig, "t", false, "Test config file, don't start server")
	flag.BoolVar(&showHelp, "h", false, "Show help message")
	flag.BoolVar(&showHelp, "help", false, "Show help message")
	flag.Parse()

	if printVer {
		fmt.Printf("Sawkins version %s\n", buildVersion())
		os.Exit(0)
	}

	if showHelp {
		printHelp()
		os.Exit(0)
	}

	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printHelp() {
	defPath := defaultConfigPath()

	fmt.Println("Sawkins SOCKS5 Proxy Server")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  sawkins [options]")
	fmt.Println()
	fmt.Println("Options:")
	fmt.Printf("  -c <path>   Path to config file (default: %s)\n", defPath)
	fmt.Println("  -v          Print version and exit")
	fmt.Println("  -t          Test config file, don't start server")
	fmt.Println("  -h          Show this help message")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Printf("  sawkins -c %s\n", defPath)
	fmt.Printf("  sawkins -c %s -t\n", defPath)
}

func defaultConfigPath() string {
	if runtime.GOOS == "linux" {
		return "/etc/sawkins.json"
	}

	return "/usr/local/etc/sawkins.json"
}

func resolveConfigPath(path string) string {
	if path != "" {
		return path
	}

	return defaultConfigPath()
}

func run() error {
	cfgPath := resolveConfigPath(configPath)

	if testConfig {
		if err := sawkins.LoadConfig(cfgPath); err != nil {
			return fmt.Errorf("config validation failed: %w", err)
		}

		cfg := sawkins.GlobalConfig.Load()

		// A config that passes parsing but cannot build the resolver would fail in run();
		// -t must reject it too (F-143).
		resolver, err := dnsclient.New(resolverConfig(cfg, resolverTimeout(cfg)))
		if err != nil {
			return fmt.Errorf("config validation failed: %w", err)
		}

		if err := resolver.Close(); err != nil {
			return fmt.Errorf("config validation failed: %w", err)
		}

		fmt.Printf("Config file %s is valid\n", cfgPath)
		fmt.Printf("  Listen: %s:%d\n", cfg.Listen, cfg.Port)
		fmt.Printf("  Log: %s\n", cfg.Log)
		fmt.Printf("  Log level: %s\n", cfg.LogLevel)

		if cfg.Username != "" {
			fmt.Println("  Auth: username/password configured")
		} else {
			fmt.Println("  Auth: none")
		}

		if cfg.ACLDefault != "" {
			fmt.Printf("  ACL default: %s\n", cfg.ACLDefault)
		}

		if len(cfg.AllowIPs) > 0 {
			fmt.Printf("  Allow IPs: %v\n", cfg.AllowIPs)
		}

		if len(cfg.DenyIPs) > 0 {
			fmt.Printf("  Deny IPs: %v\n", cfg.DenyIPs)
		}

		fmt.Printf("  DNS servers: %v\n", cfg.DNSServers)
		fmt.Printf("  DoH servers: %v\n", cfg.DoHServers)
		fmt.Printf("  DoT servers: %v\n", cfg.DoTServers)
		fmt.Printf("  DoQ servers: %v\n", cfg.DoQServers)
		fmt.Printf("  Resolver order: %v\n", cfg.ResolverOrder)
		fmt.Printf("  IP resolve: %s\n", cfg.IPResolve)
		fmt.Printf("  IP DNS: %s\n", cfg.IPDNS)
		fmt.Printf("  IP mode: %s\n", cfg.IPMode)
		fmt.Printf("  Max connections: %d\n", cfg.MaxConnections)
		fmt.Printf("  Connect timeout: %ds\n", cfg.ConnectTimeout)
		fmt.Printf("  Idle timeout: %ds\n", cfg.IdleTimeout)

		return nil
	}

	if err := sawkins.LoadConfig(cfgPath); err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	cfg := sawkins.GlobalConfig.Load()

	logFile, err := openLogFile(cfg.Log)
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}

	log.Init(cfg.LogLevel, logFile)

	defer log.Close()

	log.Infof("Sawkins %s starting", buildVersion())

	var resolverErr error

	// Per-resolver timeout matches per-attempt timeout (ResolveTimeout).
	// Individual resolvers (doh/dot/doq/dns/system) each have their own
	// internal timeouts (DefaultTimeout=2s). The composite chain does not
	// wrap the context further — it relies on the per-attempt timeout as
	// the sole outer bound so that every resolver in the chain gets the
	// full ResolveTimeout budget.
	currentResolver, resolverErr = dnsclient.New(resolverConfig(cfg, resolverTimeout(cfg)))
	if resolverErr != nil {
		return fmt.Errorf("failed to create DNS resolver: %w", resolverErr)
	}

	// Close whatever resolver is live at exit, including one installed by a reload. A plain
	// defer currentResolver.Close() would bind the startup resolver's receiver (F-136).
	defer func() {
		if currentResolver != nil {
			_ = currentResolver.Close()
		}
	}()

	server, err := sawkins.NewServer(cfg, currentResolver)
	if err != nil {
		return fmt.Errorf("failed to create server: %w", err)
	}

	setServer(server)

	stopCh = make(chan struct{})

	setupSignalHandler()

	serveErr := make(chan error, 1)

	go func() {
		serveErr <- server.ListenAndServe()
	}()

	select {
	case <-stopCh:
		return nil

	case err := <-serveErr:
		return err
	}
}

func openLogFile(path string) (*os.File, error) {
	if path == "stderr" || path == "" {
		return os.Stderr, nil
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}

	return f, nil
}

func reloadConfig() error {
	cfgPath := resolveConfigPath(configPath)

	prevCfg := sawkins.GlobalConfig.Load()

	if err := sawkins.LoadConfig(cfgPath); err != nil {
		return fmt.Errorf("failed to reload config: %w", err)
	}

	cfg := sawkins.GlobalConfig.Load()

	log.Infof("reloading config: listening on %s:%d", cfg.Listen, cfg.Port)

	// Open the replacement destination before touching the active writer, and switch only after every
	// other step succeeds: a failed open must leave logging intact (F-75).
	var pendingLog *os.File

	if cfg.Log != prevCfg.Log {
		openedLog, logErr := openLogFile(cfg.Log)
		if logErr != nil {
			sawkins.GlobalConfig.Store(prevCfg)

			return fmt.Errorf("failed to open new log file: %w", logErr)
		}

		pendingLog = openedLog
	}

	oldResolver := currentResolver

	newResolver, dnsErr := dnsclient.New(resolverConfig(cfg, resolverTimeout(cfg)))
	if dnsErr != nil {
		// LoadConfig already installed cfg; the server never accepted it, so restore the previous one.
		closeLogFile(pendingLog)
		sawkins.GlobalConfig.Store(prevCfg)

		return fmt.Errorf("failed to create DNS resolver: %w", dnsErr)
	}

	if applyErr := applyReload(getServer(), cfg, newResolver); applyErr != nil {
		// The server still holds oldResolver: close the unused replacement and keep the live one.
		newResolver.Close()
		closeLogFile(pendingLog)
		sawkins.GlobalConfig.Store(prevCfg)

		return fmt.Errorf("failed to apply the new configuration: %w", applyErr)
	}

	currentResolver = newResolver

	if pendingLog != nil {
		log.Infof("log path changed from %s to %s, reopening", prevCfg.Log, cfg.Log)
		log.Close()
		log.Init(cfg.LogLevel, pendingLog)
		log.Infof("log file reopened: %s", cfg.Log)
	} else if cfg.LogLevel != prevCfg.LogLevel {
		log.SetLevel(cfg.LogLevel)
	}

	if oldResolver != nil {
		oldResolver.Close()
	}

	return nil
}

func setupSignalHandler() {
	sigChan := make(chan os.Signal, 1)

	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGHUP)

	go func() {
		for sig := range sigChan {
			switch sig {
			case os.Interrupt, syscall.SIGTERM:
				log.Infof("received %v, shutting down gracefully", sig)

				if server := getServer(); server != nil {
					if err := server.Shutdown(); err != nil {
						log.Errorf("shutdown error: %v", err)
					}
				}

				close(stopCh)

				return

			case syscall.SIGUSR1:
				log.Infof("received SIGUSR1, reopening logs")

				log.ReOpenLog()

				log.Infof("logs reopened")

			case syscall.SIGHUP:
				log.Infof("received SIGHUP, reloading config")

				if err := reloadConfig(); err != nil {
					log.Errorf("config reload error: %v", err)
				} else {
					log.Infof("config reloaded successfully")
				}
			}
		}
	}()
}

func getServer() *sawkins.Server {
	return serverInstance
}

func setServer(s *sawkins.Server) {
	serverInstance = s
}
