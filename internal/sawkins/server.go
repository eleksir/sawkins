package sawkins

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"sawkins/internal/dnsclient"
	"sawkins/internal/log"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var (
	errInvalidProtocolVersion     = errors.New("invalid protocol version")
	errInvalidAuthVersion         = errors.New("invalid auth version")
	errInvalidUsernameLength      = errors.New("invalid username length")
	errInvalidPasswordLength      = errors.New("invalid password length")
	errAuthenticationFailed       = errors.New("authentication failed")
	errUsernamePasswordNotOffered = errors.New("username/password required but not offered")
	errNoAcceptableMethod         = errors.New("no acceptable authentication method")
	errInvalidRSV                 = errors.New("invalid RSV field")
	errConnectionNotAllowed       = errors.New("connection not allowed by ACL")
)

const (
	relayBufferSize    = 128 * 1024       // 128KB buffer for relay.
	requestReadTimeout = 10 * time.Second // Max time to wait for client to send request after auth.
)

func getBufferSize(config *Config) int {
	if config != nil && config.RelayBufferSize > 0 {
		return config.RelayBufferSize * 1024
	}

	return relayBufferSize
}

// dnsRetryCount returns the configured DNS retry budget, defaulting an unset knob to the LoadConfig
// default so a hand-built Config cannot panic the request path (F-146).
func dnsRetryCount(config *Config) int {
	if config == nil || config.DNSMaxRetries == nil {
		return defaultDNSRetries
	}

	return max(*config.DNSMaxRetries, 1)
}

type (
	udpFragment struct {
		received time.Time
		data     []byte
	}

	rawUDPPacket struct {
		clientAddr *net.UDPAddr
		data       []byte
	}

	dnsResult struct {
		err    error
		ips    []net.IP
		closed bool
	}

	// bindAddress is the BND pair returned to a client for a server-bound socket.
	bindAddress struct {
		addr []byte
		atyp uint8
	}

	forwardRequest struct {
		clientAddr *net.UDPAddr
		dstHost    string
		payload    []byte
		reqHeader  []byte
		dstPort    int
		headerLen  int
		atyp       uint8
	}

	// Server is a SOCKS5 proxy server.
	Server struct {
		lnRef             atomic.Pointer[listenerRef]
		ln                net.Listener
		configPtr         atomic.Pointer[Config]
		acl               atomic.Pointer[ACL]
		resolverPtr       atomic.Pointer[dnsclient.Resolver]
		resolveCtxPtr     atomic.Pointer[context.Context]
		serverCtxPtr      atomic.Pointer[context.Context]
		allResolveCancels []context.CancelFunc
		activeConns       map[net.Conn]struct{}
		config            *Config
		allServerCancels  []context.CancelFunc
		mu                sync.Mutex
		connMu            sync.Mutex
		closed            bool
		connCount         atomic.Int32 // atomic connection counter.
	}

	// deadlineConn resets the read and write deadline on every operation, implementing an idle
	// timeout for a relayed connection. A zero timeout leaves the deadlines untouched.
	deadlineConn struct {
		net.Conn
		timeout time.Duration
	}
)

// Read resets the read deadline before reading so a peer that stays silent longer than the timeout
// causes the read to fail.
func (c *deadlineConn) Read(b []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetReadDeadline(time.Now().Add(c.timeout))
	}

	return c.Conn.Read(b)
}

// Write resets the write deadline before writing so a stalled peer cannot block the relay forever.
func (c *deadlineConn) Write(b []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(c.timeout))
	}

	return c.Conn.Write(b)
}

// CloseWrite forwards a half-close to the underlying TCP connection when one is present.
func (c *deadlineConn) CloseWrite() error {
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		return tcp.CloseWrite()
	}

	return nil
}

// NewServer creates a new SOCKS5 server with the given configuration and DNS resolver.
func NewServer(config *Config, resolver *dnsclient.Resolver) (*Server, error) {
	if config == nil {
		return nil, errors.New("config cannot be nil")
	}

	if resolver == nil {
		return nil, errors.New("resolver cannot be nil")
	}

	if config.RelayBufferSize > maxRelayBufferSizeKB {
		return nil, fmt.Errorf("relay_buffer_size must be at most %d KB, got %d",
			maxRelayBufferSizeKB, config.RelayBufferSize)
	}

	// Use context.Background() - DNS gets fresh timeout per request.
	// Don't use timeout here, it would limit all DNS requests.
	resolveCtx, resolveCancel := context.WithCancel(context.Background())
	serverCtx, serverCancel := context.WithCancel(context.Background())

	s := &Server{
		allResolveCancels: []context.CancelFunc{resolveCancel},
		allServerCancels:  []context.CancelFunc{serverCancel},
		activeConns:       make(map[net.Conn]struct{}),
		config:            config,
	}

	s.configPtr.Store(config)
	s.resolverPtr.Store(resolver)
	s.resolveCtxPtr.Store(&resolveCtx)
	s.serverCtxPtr.Store(&serverCtx)

	var err error

	acl, err := NewACL(config.AllowIPs, config.DenyIPs, aclDefaultAllows(config.ACLDefault))
	if err != nil {
		resolveCancel()
		serverCancel()

		return nil, fmt.Errorf("failed to initialize ACL: %w", err)
	}

	s.acl.Store(acl)

	return s, nil
}

func (s *Server) addConnection(conn net.Conn) {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	s.activeConns[conn] = struct{}{}
	s.connCount.Add(1)
}

func (s *Server) removeConnection(conn net.Conn) {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	delete(s.activeConns, conn)
	s.connCount.Add(-1)
}

// currentConfig returns the active configuration snapshot, falling back to the locked field for
// servers built directly in tests.
func (s *Server) currentConfig() *Config {
	if cfg := s.configPtr.Load(); cfg != nil {
		return cfg
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.config
}

// ListenAndServe starts the SOCKS5 server.
func (s *Server) ListenAndServe() error {
	snap := s.currentConfig()
	if snap == nil {
		return errors.New("server config is not set")
	}

	cfg := *snap

	if adjusted := listenAddressForMode(cfg.Listen, cfg.ServerMode); adjusted != cfg.Listen {
		log.Warnf("listen address %q is incompatible with ip_mode, switching to %q", cfg.Listen, adjusted)

		cfg.Listen = adjusted
	}

	addr := listenAddressForConfig(&cfg)

	lc := &net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), serverModeNetwork(cfg.ServerMode, "tcp"), addr)

	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	s.mu.Lock()

	s.publishListener(ln)

	s.config = &cfg
	s.configPtr.Store(&cfg)

	s.mu.Unlock()

	log.Infof("SOCKS5 server listening on %s (backlog: %d)", addr, cfg.ConnectionBacklog)

	for {
		ref := s.lnRef.Load()
		if ref == nil {
			return nil
		}

		conn, err := ref.ln.Accept()

		if err != nil {
			// A rebind publishes the replacement before closing the old listener, so a closed
			// listener with a different published ref is a rotation, not a fatal accept
			// failure (F-124).
			if current := s.lnRef.Load(); current != nil && current.ln != ref.ln {
				continue
			}

			if s.isClosed() {
				return nil
			}

			var netErr net.Error

			if errors.As(err, &netErr) && netErr.Timeout() {
				log.Warnf("accept timeout: %v, retrying", netErr)

				continue
			}

			log.Errorf("accept error: %v", err)

			return err
		}

		if cfg := s.currentConfig(); cfg != nil && cfg.MaxConnections > 0 {
			currentConns := int(s.connCount.Load())
			if currentConns >= cfg.MaxConnections {
				log.Warnf("max connections reached (%d), rejecting connection from %s",
					cfg.MaxConnections, conn.RemoteAddr())

				conn.Close()

				continue
			}
		}

		s.addConnection(conn)

		go s.handleClient(conn)
	}
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.closed
}

// Shutdown gracefully stops the server by closing the listener,
// notifying in-flight operations, and draining connections with a timeout.
func (s *Server) Shutdown() error {
	s.mu.Lock()

	if s.ln == nil || s.closed {
		s.mu.Unlock()

		return nil
	}

	s.closed = true

	ln := s.ln

	s.publishListener(nil)

	allServerCancels := make([]context.CancelFunc, len(s.allServerCancels))
	copy(allServerCancels, s.allServerCancels)

	allResolveCancels := make([]context.CancelFunc, len(s.allResolveCancels))
	copy(allResolveCancels, s.allResolveCancels)

	s.mu.Unlock()

	log.Infof("shutting down listener")

	if err := ln.Close(); err != nil {
		return fmt.Errorf("failed to close listener: %w", err)
	}

	log.Infof("listener closed")

	drainTimeout := time.Duration(0)
	if cfg := s.currentConfig(); cfg != nil {
		drainTimeout = time.Duration(cfg.DrainTimeout) * time.Second
	}

	remaining := s.drainConnections(drainTimeout)
	if len(remaining) > 0 {
		log.Warnf("drain timeout reached (%s), force closing %d remaining connections",
			drainTimeout, len(remaining))

		s.forceCloseConnections(remaining)
	} else {
		log.Debugf("all connections drained gracefully")
	}

	// Cancel only after the drain window so established relays can finish inside it (F-138).
	for _, cancel := range allServerCancels {
		if cancel != nil {
			cancel()
		}
	}

	for _, cancel := range allResolveCancels {
		if cancel != nil {
			cancel()
		}
	}

	return nil
}

// Rebind applies a new configuration and resolver, moving the listener when the address changes.
// A reload that keeps the address still installs the new config and resolver.
func (s *Server) Rebind(newConfig *Config, newResolver *dnsclient.Resolver) error {
	if newConfig == nil {
		return errors.New("config cannot be nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.ln == nil {
		return errors.New("cannot rebind: server not listening")
	}

	if newResolver == nil {
		return errors.New("resolver cannot be nil")
	}

	newACL, err := NewACL(newConfig.AllowIPs, newConfig.DenyIPs, aclDefaultAllows(newConfig.ACLDefault))
	if err != nil {
		return fmt.Errorf("failed to initialize new ACL: %w", err)
	}

	newAddr := listenAddressForConfig(newConfig)
	oldAddr := s.ln.Addr().String()
	addressChanged := !sameListenEndpoint(serverModeNetwork(newConfig.ServerMode, "tcp"), newAddr, s.ln.Addr())

	var newLn net.Listener

	if addressChanged {
		log.Infof("attempting to rebind listener from %s to %s", oldAddr, newAddr)

		lc := &net.ListenConfig{}

		newLn, err = lc.Listen(context.Background(), serverModeNetwork(newConfig.ServerMode, "tcp"), newAddr)
		if err != nil {
			return fmt.Errorf("failed to bind to new address %s: %w", newAddr, err)
		}
	}

	// Snapshot the live state so a failed listener rotation can roll back the config, resolver, and
	// ACL committed below.
	prevConfig := s.config
	prevConfigPtr := s.configPtr.Load()
	prevResolver := s.resolverPtr.Load()
	prevACL := s.acl.Load()

	s.config = newConfig
	s.configPtr.Store(newConfig)
	s.resolverPtr.Store(newResolver)
	s.acl.Store(newACL)

	var (
		oldResolveCancels  []context.CancelFunc
		oldServerCancels   []context.CancelFunc
		freshResolveCancel context.CancelFunc
		freshServerCancel  context.CancelFunc
	)

	if addressChanged {
		oldLn := s.ln

		// Publish the replacement before closing the old listener so the accept loop observes a
		// rotation rather than a fatal accept error (F-124).
		s.publishListener(newLn)

		if err := oldLn.Close(); err != nil {
			s.publishListener(oldLn)
			newLn.Close()

			// The rotation failed, so the state committed above must not outlive it: a caller that
			// sees an error still owns the previous config, resolver, and ACL (F-161).
			s.config = prevConfig
			s.configPtr.Store(prevConfigPtr)
			s.resolverPtr.Store(prevResolver)
			s.acl.Store(prevACL)

			return fmt.Errorf("failed to close old listener on %s: %w", oldAddr, err)
		}

		// Install fresh contexts before the drain so connections accepted on the replacement listener
		// get live ones. In-flight handlers keep the contexts they captured and are canceled only
		// after the drain window (F-137, F-138).
		oldResolveCancels = s.allResolveCancels
		oldServerCancels = s.allServerCancels

		resolveCtx, resolveCancel := context.WithCancel(context.Background())
		serverCtx, serverCancel := context.WithCancel(context.Background())

		s.resolveCtxPtr.Store(&resolveCtx)
		s.serverCtxPtr.Store(&serverCtx)

		freshResolveCancel = resolveCancel
		freshServerCancel = serverCancel

		drainTimeout := time.Duration(newConfig.DrainTimeout) * time.Second

		remaining := s.drainConnections(drainTimeout)
		if len(remaining) > 0 {
			log.Warnf("graceful drain timeout reached (%s), closing %d remaining connections",
				drainTimeout, len(remaining))

			s.forceCloseConnections(remaining)
		} else {
			log.Debugf("all connections drained gracefully")
		}

		for _, cancel := range oldResolveCancels {
			if cancel != nil {
				cancel()
			}
		}

		for _, cancel := range oldServerCancels {
			if cancel != nil {
				cancel()
			}
		}

		s.allResolveCancels = []context.CancelFunc{freshResolveCancel}
		s.allServerCancels = []context.CancelFunc{freshServerCancel}

		log.Infof("listener rebind successful: now listening on %s", newAddr)
	}

	return nil
}

// drainConnections waits up to timeout for the connections active when it was called to finish on
// their own. It returns the ones still active so the caller force-closes exactly those and never a
// connection accepted after the drain started.
func (s *Server) drainConnections(timeout time.Duration) []net.Conn {
	conns := s.snapshotConnections()
	if len(conns) == 0 {
		return nil
	}

	log.Infof("draining %d active connections (timeout: %s)", len(conns), timeout)

	if timeout <= 0 {
		return conns
	}

	deadline := time.Now().Add(timeout)
	for _, conn := range conns {
		_ = conn.SetReadDeadline(deadline)
		_ = conn.SetWriteDeadline(deadline)
	}

	ticker := time.NewTicker(drainPollInterval)
	defer ticker.Stop()

	for {
		remaining := s.activeConnections(conns)
		if len(remaining) == 0 {
			return nil
		}

		if !time.Now().Before(deadline) {
			return remaining
		}

		<-ticker.C
	}
}

// snapshotConnections returns the connections active at call time.
func (s *Server) snapshotConnections() []net.Conn {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	conns := make([]net.Conn, 0, len(s.activeConns))
	for conn := range s.activeConns {
		conns = append(conns, conn)
	}

	return conns
}

// activeConnections filters conns down to the ones still present in the active set.
func (s *Server) activeConnections(conns []net.Conn) []net.Conn {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	active := conns[:0]
	for _, conn := range conns {
		if _, ok := s.activeConns[conn]; ok {
			active = append(active, conn)
		}
	}

	return active
}

// forceCloseConnections closes the given connections and forgets them, so a later drain or
// shutdown does not wait on connections that were hard-stopped.
func (s *Server) forceCloseConnections(conns []net.Conn) {
	for _, conn := range conns {
		conn.Close()
	}

	s.connMu.Lock()
	defer s.connMu.Unlock()

	for _, conn := range conns {
		delete(s.activeConns, conn)
	}
}

// UpdateConfig updates the server configuration and DNS resolver.
func (s *Server) UpdateConfig(cfg *Config, resolver *dnsclient.Resolver) error {
	if cfg == nil {
		return errors.New("config cannot be nil")
	}

	if resolver == nil {
		return errors.New("resolver cannot be nil")
	}

	newACL, err := NewACL(cfg.AllowIPs, cfg.DenyIPs, aclDefaultAllows(cfg.ACLDefault))
	if err != nil {
		return fmt.Errorf("failed to initialize new ACL: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.config = cfg
	s.configPtr.Store(cfg)
	s.resolverPtr.Store(resolver)
	s.acl.Store(newACL)

	// The contexts are lifetime scopes, not configuration: a same-address update must not cancel
	// in-flight relays (F-137). They are canceled by a rebind or by Shutdown.
	return nil
}

func (s *Server) handleClient(conn net.Conn) {
	defer s.removeConnection(conn)

	snapConfig := s.configPtr.Load()

	clientAddr := conn.RemoteAddr().String()

	log.Infof("client connected from %s", clientAddr)

	connTimeout := time.Duration(snapConfig.ConnectTimeout) * time.Second

	if connTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(connTimeout))
	}

	if err := s.handleNegotiation(snapConfig, conn); err != nil {
		log.Warnf("negotiation failed for %s: %v", clientAddr, err)
		log.Infof("client disconnected from %s", clientAddr)
		conn.Close()

		return
	}

	_ = conn.SetReadDeadline(time.Time{})

	if err := s.handleRequest(snapConfig, conn); err != nil {
		log.Warnf("request failed for %s: %v", clientAddr, err)
	}

	log.Infof("client disconnected from %s", clientAddr)
	conn.Close()
}

// peerIP extracts the peer address without re-parsing the host string on the common TCP path.
func peerIP(conn net.Conn) net.IP {
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return tcpAddr.IP
	}

	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return nil
	}

	return net.ParseIP(host)
}

func (s *Server) handleNegotiation(snapConfig *Config, conn net.Conn) error {
	buf := make([]byte, 512)

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return fmt.Errorf("failed to read greeting: %w", err)
	}

	if buf[0] != ProtocolVersion {
		log.Warnf("invalid protocol version from %s: expected %d, got %d",
			conn.RemoteAddr(), ProtocolVersion, buf[0])

		return fmt.Errorf("invalid protocol version: expected %d, got %d",
			ProtocolVersion, buf[0])
	}

	clientIP := peerIP(conn)
	if clientIP == nil {
		return fmt.Errorf("failed to parse client address: %v", conn.RemoteAddr())
	}

	acl := s.acl.Load()
	if acl != nil && !acl.AllowIP(clientIP) {
		_, _ = conn.Write([]byte{ProtocolVersion, MethodNoAcceptable})
		_ = conn.SetWriteDeadline(time.Now().Add(time.Duration(replyCloseTimeout) * time.Second))

		return errConnectionNotAllowed
	}

	nmethods := int(buf[1])

	if nmethods < 1 || nmethods > 255 {
		return fmt.Errorf("invalid number of methods: %d", nmethods)
	}

	if _, err := io.ReadFull(conn, buf[2:2+nmethods]); err != nil {
		return fmt.Errorf("failed to read methods: %w", err)
	}

	methods := buf[2 : 2+nmethods]

	hasNoAuth := false
	hasUname := false

	for _, m := range methods {
		if m == MethodNoAuth {
			hasNoAuth = true
		}

		if m == MethodUsernamePassword {
			hasUname = true
		}
	}

	var method uint8

	switch {
	case snapConfig.Username != "" || snapConfig.Password != "":
		if !hasUname {
			log.Warnf("client %s requires username/password but did not offer (expected user: %q)",
				conn.RemoteAddr(), snapConfig.Username)

			_, _ = conn.Write([]byte{ProtocolVersion, MethodNoAcceptable})

			return errUsernamePasswordNotOffered
		}

		method = MethodUsernamePassword

	case hasNoAuth:
		method = MethodNoAuth
	default:
		log.Warnf("no acceptable method for %s (offered: %v)", conn.RemoteAddr(), methods)

		_, _ = conn.Write([]byte{ProtocolVersion, MethodNoAcceptable})

		return errNoAcceptableMethod
	}

	_, _ = conn.Write([]byte{ProtocolVersion, method})

	if method == MethodUsernamePassword {
		return s.authenticate(snapConfig, conn)
	}

	return nil
}

func (s *Server) authenticate(snapConfig *Config, conn net.Conn) error {
	buf := make([]byte, 512)

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return fmt.Errorf("failed to read auth header: %w", err)
	}

	if buf[0] != 0x01 {
		return errInvalidAuthVersion
	}

	ulen := int(buf[1])

	if ulen < 1 || ulen > 255 {
		return errInvalidUsernameLength
	}

	if _, err := io.ReadFull(conn, buf[:ulen]); err != nil {
		return fmt.Errorf("failed to read username: %w", err)
	}

	username := string(buf[:ulen])

	if _, err := io.ReadFull(conn, buf[:1]); err != nil {
		return fmt.Errorf("failed to read password length: %w", err)
	}

	plen := int(buf[0])

	if plen < 1 || plen > 255 {
		return errInvalidPasswordLength
	}

	if _, err := io.ReadFull(conn, buf[:plen]); err != nil {
		return fmt.Errorf("failed to read password: %w", err)
	}

	password := string(buf[:plen])

	usernameMatch := subtle.ConstantTimeCompare([]byte(username), []byte(snapConfig.Username)) == 1
	passwordMatch := subtle.ConstantTimeCompare([]byte(password), []byte(snapConfig.Password)) == 1

	if !usernameMatch || !passwordMatch {
		log.Warnf("authentication failed for user %q from %s", username, conn.RemoteAddr())

		_, _ = conn.Write([]byte{0x01, 0xFF})

		return errAuthenticationFailed
	}

	log.Infof("user %q authenticated from %s", username, conn.RemoteAddr())

	_, _ = conn.Write([]byte{0x01, 0x00})

	return nil
}

func (s *Server) handleRequest(snapConfig *Config, conn net.Conn) error {
	buf := make([]byte, 512)

	_ = conn.SetReadDeadline(time.Now().Add(requestReadTimeout))

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return fmt.Errorf("failed to read request header: %w", err)
	}

	if buf[0] != ProtocolVersion {
		log.Warnf("invalid protocol version from %s: expected %d, got %d",
			conn.RemoteAddr(), ProtocolVersion, buf[0])

		return errInvalidProtocolVersion
	}

	if buf[2] != 0 {
		log.Warnf("invalid RSV field from %s: expected 0x00, got 0x%02X",
			conn.RemoteAddr(), buf[2])

		return errInvalidRSV
	}

	cmd := buf[1]

	atyp := buf[3]

	// Reject an unsupported command before the address is parsed: a domain target must not trigger
	// a DNS lookup for a request the server can never serve.
	switch cmd {
	case CmdConnect, CmdBind, CmdUDPAssociate:
	default:
		log.Warnf("unsupported command 0x%02X from %s", cmd, conn.RemoteAddr())

		s.sendReplyWithClose(conn, ReplyCommandNotSupported, AddrTypeIPv4, nil, 0)

		return nil
	}

	switch snapConfig.ServerMode {
	case dnsclient.ServerIPv4:
		if atyp == AddrTypeIPv6 {
			log.Warnf("IPv6 address type rejected by ip_mode=ipv4 from %s", conn.RemoteAddr())

			s.sendReplyWithClose(conn, ReplyAddressTypeNotSupported, AddrTypeIPv4, nil, 0)

			return nil
		}

	case dnsclient.ServerIPv6:
		if atyp == AddrTypeIPv4 {
			log.Warnf("IPv4 address type rejected by ip_mode=ipv6 from %s", conn.RemoteAddr())

			s.sendReplyWithClose(conn, ReplyAddressTypeNotSupported, AddrTypeIPv4, nil, 0)

			return nil
		}

	case dnsclient.ServerIPv4First, dnsclient.ServerIPv6First, dnsclient.ServerMixed:
		// Both address families are accepted.
	}

	var host, port string

	var addr net.Addr

	switch atyp {
	case AddrTypeIPv4:
		if _, err := io.ReadFull(conn, buf[4:10]); err != nil {
			return fmt.Errorf("failed to read IPv4: %w", err)
		}

	case AddrTypeDomain:
		if _, err := io.ReadFull(conn, buf[4:5]); err != nil {
			return fmt.Errorf("failed to read domain length: %w", err)
		}

		domainLen := int(buf[4])

		if domainLen < 1 || domainLen > 255 {
			return fmt.Errorf("invalid domain length: %d", domainLen)
		}

		if _, err := io.ReadFull(conn, buf[5:5+domainLen+2]); err != nil {
			return fmt.Errorf("failed to read domain: %w", err)
		}

	case AddrTypeIPv6:
		if _, err := io.ReadFull(conn, buf[4:22]); err != nil {
			return fmt.Errorf("failed to read IPv6: %w", err)
		}

	default:
		log.Warnf("unsupported address type 0x%02X from %s", atyp, conn.RemoteAddr())

		s.sendReplyWithClose(conn, ReplyAddressTypeNotSupported, AddrTypeIPv4, nil, 0)

		return nil
	}

	reqAddr, parseErr := parseRequestAddress(atyp, buf)
	if parseErr != nil {
		log.Warnf("invalid request address from %s: %v", conn.RemoteAddr(), parseErr)

		// Always answer with an IPv4 BND.ADDR so the failure reply is well-formed.
		s.sendReplyWithClose(conn, ReplyAddressTypeNotSupported, AddrTypeIPv4, nil, 0)

		return nil
	}

	host, portNum, addr := reqAddr.host, reqAddr.port, reqAddr.addr

	port = strconv.Itoa(portNum)

	// Read the contexts here, not at accept time: a reload cancels the previous contexts, and a
	// connection that negotiated before the reload must still be able to resolve and dial (F-67).
	resolveCtx := *s.resolveCtxPtr.Load()
	serverCtx := *s.serverCtxPtr.Load()

	// Only CONNECT and BIND consume the resolved address. A UDP ASSOCIATE target is the client's
	// expected source endpoint: S5-025 makes filtering by it optional, so resolving it adds a DNS
	// round trip and lets an unresolvable hint reject a valid association (F-149).
	if atyp == AddrTypeDomain && (cmd == CmdConnect || cmd == CmdBind) {
		dnsTimeout := time.Duration(snapConfig.ResolveTimeout) * time.Second
		if dnsTimeout < 1*time.Second {
			dnsTimeout = 2 * time.Second
		}

		// Async DNS resolution: spawn goroutine with backoff retries.
		var lastErr error

		var ips []net.IP

		maxRetries := dnsRetryCount(snapConfig)

		// The outer bound must admit the whole retry budget: resolve_timeout per attempt times
		// the configured number of attempts.
		dnsResolveCtx, dnsResolveCancel := context.WithTimeout(resolveCtx, dnsTimeout*time.Duration(maxRetries))
		defer dnsResolveCancel()

		dnsResultCh := make(chan dnsResult, 1)

		// Spawn DNS resolver goroutine with exponential backoff retries.
		go func() {
			for attempt := range maxRetries {
				select {
				case <-dnsResolveCtx.Done():
					select {
					case dnsResultCh <- dnsResult{err: dnsResolveCtx.Err(), closed: true}:
					default:
					}

					return

				case <-serverCtx.Done():
					select {
					case dnsResultCh <- dnsResult{err: serverCtx.Err(), closed: true}:
					default:
					}

					return

				default:
				}

				if attempt > 0 {
					log.Debugf("DNS retry %d/%d for %s", attempt+1, maxRetries, host)

					// Exponential backoff between retries: 250ms -> 500ms -> 1s.
					backoff := time.Duration(1<<uint(attempt-1)) * 250 * time.Millisecond
					timer := time.NewTimer(backoff)

					select {
					case <-timer.C:
					case <-dnsResolveCtx.Done():
						timer.Stop()

						select {
						case dnsResultCh <- dnsResult{err: dnsResolveCtx.Err(), closed: true}:
						default:
						}

						return

					case <-serverCtx.Done():
						timer.Stop()

						select {
						case dnsResultCh <- dnsResult{err: serverCtx.Err(), closed: true}:
						default:
						}

						return
					}
				}

				attemptCtx, attemptCancel := context.WithTimeout(dnsResolveCtx, dnsTimeout)

				ips, lastErr = s.resolverPtr.Load().Resolve(attemptCtx, host)

				attemptCancel()

				if lastErr == nil && len(ips) > 0 {
					select {
					case dnsResultCh <- dnsResult{ips: ips}:
					default:
					}

					return
				}
			}

			// All retries exhausted.
			select {
			case dnsResultCh <- dnsResult{err: lastErr}:
			default:
			}
		}()

		// Wait for DNS result.
		res := <-dnsResultCh

		if res.closed {
			log.Warnf("DNS resolution cancelled for %s: %v", host, res.err)
			s.sendReplyWithClose(conn, ReplyHostUnreachable, AddrTypeIPv4, nil, 0)

			return nil
		}

		if res.err != nil {
			log.Warnf("DNS resolution failed for %s: %v", host, res.err)
			s.sendReplyWithClose(conn, ReplyHostUnreachable, AddrTypeIPv4, nil, 0)

			return nil
		}

		ips = res.ips

		if len(ips) == 0 {
			log.Warnf("DNS resolution returned no IPs for %s", host)

			s.sendReplyWithClose(conn, ReplyHostUnreachable, AddrTypeIPv4, nil, 0)

			return nil
		}

		addr = &net.TCPAddr{IP: ips[0], Port: portNum}
	}

	_ = conn.SetReadDeadline(time.Time{})

	switch cmd {
	case CmdConnect:
		log.Infof("CONNECT request from %s to %s", conn.RemoteAddr(), addr)

		return s.handleConnect(resolveCtx, serverCtx, snapConfig, conn, host, addr)

	case CmdBind:
		log.Infof("BIND request from %s to %s", conn.RemoteAddr(), addr)

		return s.handleBind(serverCtx, snapConfig, conn, addr)

	case CmdUDPAssociate:
		log.Infof("UDP ASSOCIATE request from %s", conn.RemoteAddr())

		return s.handleUDPAssociate(serverCtx, snapConfig, conn, host, port)
	}

	// The command gate at the top of handleRequest accepts only the three commands above, so this is
	// unreachable; it keeps an unknown command from silently becoming UDP ASSOCIATE.
	return nil
}

func (s *Server) handleConnect(_ context.Context, serverCtx context.Context, snapConfig *Config, conn net.Conn, _ string, addr net.Addr) error {
	dialer := net.Dialer{Timeout: time.Duration(snapConfig.ConnectTimeout) * time.Second}
	serverConn, err := dialer.DialContext(serverCtx, serverModeNetwork(snapConfig.ServerMode, "tcp"), addr.String())

	if err != nil {
		log.Warnf("connection to %s failed: %v", addr, err)

		replyATYP := atypFromAddr(addr)
		s.sendReplyWithClose(conn, replyCodeForDialError(err), replyATYP, nil, 0)

		return nil
	}

	defer serverConn.Close()

	tcpAddr := serverConn.LocalAddr().(*net.TCPAddr)

	var atyp uint8

	var bindAddr []byte

	switch {
	case tcpAddr.IP.To4() != nil:
		atyp = AddrTypeIPv4
		bindAddr = tcpAddr.IP.To4()

	case tcpAddr.IP.IsUnspecified():
		if tcpAddr.IP.To4() != nil {
			atyp = AddrTypeIPv4
			bindAddr = []byte{0, 0, 0, 0}
		} else {
			atyp = AddrTypeIPv6
			bindAddr = net.IPv6zero.To16()
		}

	case tcpAddr.IP.To16() != nil:
		atyp = AddrTypeIPv6
		bindAddr = tcpAddr.IP

	default:
		atyp = AddrTypeIPv4
		bindAddr = []byte{0, 0, 0, 0}
	}

	if err := s.sendReply(conn, ReplySuccess, atyp, bindAddr, uint16(tcpAddr.Port&0xFFFF)); err != nil {
		log.Warnf("failed to send reply to %s: %v", conn.RemoteAddr(), err)

		return err
	}

	log.Infof("connected %s -> %s", conn.RemoteAddr(), addr)
	log.Infof("relaying data from %s to %s", conn.RemoteAddr(), addr)

	s.relay(serverCtx, snapConfig, conn, serverConn)

	return nil
}

func (s *Server) handleBind(serverCtx context.Context, snapConfig *Config, conn net.Conn, addr net.Addr) error {
	clientAddr := conn.RemoteAddr().(*net.TCPAddr)

	var dstAddr *net.TCPAddr

	if addr != nil {
		dstAddr, _ = addr.(*net.TCPAddr)
	}

	bindLC := &net.ListenConfig{}
	ln, err := bindLC.Listen(serverCtx, serverModeNetwork(snapConfig.ServerMode, "tcp"), ":0")

	if err != nil {
		log.Warnf("BIND listen failed for %s: %v", clientAddr, err)

		s.sendReplyWithClose(conn, ReplyGeneralFailure, AddrTypeIPv4, nil, 0)

		return nil
	}

	defer ln.Close()

	bndAddr := ln.Addr().(*net.TCPAddr)

	// RFC 1928 Section 6: BND must be an address the client can use, not the wildcard we bound.
	bind := replyBindAddress(conn)

	if err := s.sendReply(conn, ReplySuccess, bind.atyp, bind.addr, uint16(bndAddr.Port&0xFFFF)); err != nil {
		log.Warnf("failed to send reply to %s: %v", clientAddr, err)

		return fmt.Errorf("failed to send reply: %w", err)
	}

	bindTimeout := time.Duration(snapConfig.BindTimeout) * time.Second

	if bindTimeout < 1*time.Second {
		bindTimeout = defaultBindTimeout * time.Second
	}

	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		s.sendReplyWithClose(conn, ReplyGeneralFailure, AddrTypeIPv4, nil, 0)

		return nil
	}

	type acceptResult struct {
		err  error
		conn net.Conn
	}

	acceptDone := make(chan acceptResult, 1)

	go func() {
		_ = tcpLn.SetDeadline(time.Now().Add(bindTimeout))

		serverConn, err := tcpLn.Accept()

		_ = tcpLn.SetDeadline(time.Time{})

		acceptDone <- acceptResult{err: err, conn: serverConn}
	}()

	var serverConn net.Conn

	select {
	case r := <-acceptDone:
		serverConn = r.conn
		err = r.err

	case <-serverCtx.Done():
		log.Debugf("BIND cancelled by server shutdown for %s", clientAddr)

		_ = tcpLn.Close()

		// Accept unblocks when the listener closes. If a peer connected concurrently, the result
		// carries its connection; closing it here prevents the accepted socket from leaking (F-135).
		if r := <-acceptDone; r.conn != nil {
			r.conn.Close()
		}

		s.sendReplyWithClose(conn, ReplyGeneralFailure, AddrTypeIPv4, nil, 0)

		return nil
	}

	if err != nil {
		log.Warnf("BIND accept failed for %s: %v", clientAddr, err)

		s.sendReplyWithClose(conn, ReplyGeneralFailure, AddrTypeIPv4, nil, 0)

		return nil
	}

	defer serverConn.Close()

	remoteAddr := serverConn.RemoteAddr().(*net.TCPAddr)

	// RFC 1928 §6: Validate incoming connection source against DST.ADDR,
	// not against the SOCKS client IP. If DST.ADDR is unspecified, accept any.
	if dstAddr != nil && !dstAddr.IP.IsUnspecified() {
		if !remoteAddr.IP.Equal(dstAddr.IP) {
			log.Warnf("BIND connection from unexpected source: got %s, expected %s (DST.ADDR)",
				remoteAddr.IP, dstAddr.IP)

			s.sendReplyWithClose(conn, ReplyConnectionNotAllowed, AddrTypeIPv4, nil, 0)

			return fmt.Errorf("BIND connection from unexpected source: got %s, expected %s",
				remoteAddr.IP, dstAddr.IP)
		}
	}

	var remoteBindAddr []byte

	var remoteATyp uint8

	switch {
	case remoteAddr.IP.To4() != nil:
		remoteATyp = AddrTypeIPv4
		remoteBindAddr = remoteAddr.IP.To4()

	case remoteAddr.IP.To16() != nil:
		remoteATyp = AddrTypeIPv6
		remoteBindAddr = remoteAddr.IP

	default:
		remoteATyp = AddrTypeIPv4
		remoteBindAddr = []byte{0, 0, 0, 0}
	}

	if err := s.sendReply(conn, ReplySuccess, remoteATyp, remoteBindAddr, uint16(remoteAddr.Port&0xFFFF)); err != nil {
		log.Warnf("failed to send second reply to %s: %v", clientAddr, err)

		return fmt.Errorf("failed to send second reply: %w", err)
	}

	log.Infof("BIND accepted from %s (client %s)", remoteAddr.IP, clientAddr.IP)

	s.relay(serverCtx, snapConfig, conn, serverConn)

	log.Infof("relay completed for %s", clientAddr)

	return nil
}

func (s *Server) handleUDPAssociate(serverCtx context.Context, snapConfig *Config, conn net.Conn, host string, port string) error {
	if host != "" && port != "" {
		_, err := strconv.Atoi(port)
		if err != nil {
			log.Warnf("UDP ASSOCIATE invalid port from %s: %q", conn.RemoteAddr(), port)

			s.sendReplyWithClose(conn, ReplyGeneralFailure, AddrTypeIPv4, nil, 0)

			return nil
		}
	}

	ln, err := net.ListenUDP(serverModeNetwork(snapConfig.ServerMode, "udp"), nil)
	if err != nil {
		log.Warnf("UDP listen failed for %s: %v", conn.RemoteAddr(), err)

		s.sendReplyWithClose(conn, ReplyGeneralFailure, AddrTypeIPv4, nil, 0)

		return nil
	}

	defer ln.Close()

	bndAddr := ln.LocalAddr().(*net.UDPAddr)

	// RFC 1928 Section 6: the reply BND must be an address the client can send datagrams to, not the
	// wildcard the relay socket is bound to.
	bind := replyBindAddress(conn)

	if err := s.sendReply(conn, ReplySuccess, bind.atyp, bind.addr, uint16(bndAddr.Port&0xFFFF)); err != nil {
		log.Warnf("failed to send reply to %s: %v", conn.RemoteAddr(), err)

		return fmt.Errorf("failed to send reply: %w", err)
	}

	log.Infof("UDP ASSOCIATE established for %s on %s:%d", conn.RemoteAddr(), bndAddr.IP, bndAddr.Port)

	if snapConfig.IdleTimeout > 0 {
		idleDeadline := time.Now().Add(time.Duration(snapConfig.IdleTimeout) * time.Second)

		_ = conn.SetReadDeadline(idleDeadline)
		_ = conn.SetWriteDeadline(idleDeadline)
	}

	clientAddr := conn.RemoteAddr().(*net.TCPAddr)
	expectedClientIP := clientAddr.IP

	assocCtx, assocCancel := context.WithCancel(serverCtx)
	defer assocCancel()

	reassemblyQueue := make(map[uint8][]udpFragment)

	var (
		reassemblyMu sync.Mutex
		maxFragSeen  uint8
	)

	fragmentCh := make(chan rawUDPPacket, getFragmentQueueDepth(snapConfig))
	forwardCh := make(chan forwardRequest, getForwardQueueDepth(snapConfig))

	var fragmentWg sync.WaitGroup

	var forwardWg sync.WaitGroup

	readerDone := make(chan struct{})

	// --- UDP Reader ---
	// Minimal work: reads from socket, validates RSV, enqueues raw packet.
	go func() {
		defer close(readerDone)
		defer close(fragmentCh)

		buf := make([]byte, 65507)

		for {
			select {
			case <-assocCtx.Done():
				return
			default:
			}

			n, addr, err := ln.ReadFromUDP(buf)
			if err != nil {
				return
			}

			if n < 4 {
				continue
			}

			if buf[0] != 0 || buf[1] != 0 {
				log.Warnf("invalid UDP RSV: got 0x%02X%02X, expected 0x0000, dropping packet",
					buf[0], buf[1])

				continue
			}

			pkt := make([]byte, n)
			copy(pkt, buf[:n])

			select {
			case fragmentCh <- rawUDPPacket{data: pkt, clientAddr: addr}:
			case <-assocCtx.Done():
				return
			}
		}
	}()

	// --- Fragment Worker Pool ---
	// Parses packets, handles reassembly, pushes forward requests.
	// Leader worker runs periodic expiry cleanup; all workers do lazy
	// cleanup before each job. Eliminates dedicated cleanup goroutine.
	numFragmentWorkers := getFragmentWorkerCount(snapConfig)

	var leaderElected atomic.Bool

	for range numFragmentWorkers {
		fragmentWg.Go(func() {
			isLeader := leaderElected.CompareAndSwap(false, true)

			var ticker *time.Ticker

			if isLeader {
				ticker = time.NewTicker(2 * time.Second)
				defer ticker.Stop()
			}

			for {
				select {
				case <-assocCtx.Done():
					return
				default:
				}

				if isLeader {
					select {
					case <-ticker.C:
						cleanupExpiredFragments(reassemblyQueue, &reassemblyMu)
					default:
					}
				}

				select {
				case <-assocCtx.Done():
					return
				case pkt, ok := <-fragmentCh:
					if !ok {
						return
					}

					cleanupExpiredFragments(reassemblyQueue, &reassemblyMu)

					n := len(pkt.data)

					// The fixed part of a UDP request header is RSV (2) + FRAG (1) + ATYP (1); the
					// address and port follow and are bounded per ATYP below (F-150).
					if n < 4 {
						continue
					}

					frag := pkt.data[2]
					isLastFragment := (frag & 0x80) != 0
					fragNum := frag & 0x7F
					pktATYP := pkt.data[3]

					var dataOffset int

					switch pktATYP {
					case AddrTypeIPv4:
						dataOffset = 10
					case AddrTypeDomain:
						if n < 5 {
							continue
						}

						domainLen := int(pkt.data[4])

						dataOffset = 5 + domainLen + 2

					case AddrTypeIPv6:
						dataOffset = 22
					default:
						log.Warnf("unsupported ATYP in UDP packet: %d", pktATYP)

						continue
					}

					if n < dataOffset {
						continue
					}

					// RFC 1928 Section 7: drop datagrams from any other source IP before fragment
					// reassembly, so a spoofed source cannot inject fragments.
					if !clientIPAllowed(pkt.clientAddr, expectedClientIP) {
						log.Warnf("dropping packet from unexpected client address %v, expected %s",
							pkt.clientAddr, expectedClientIP)

						continue
					}

					if frag != 0 {
						payload := make([]byte, n-dataOffset)
						copy(payload, pkt.data[dataOffset:n])

						req := s.handleFragment(fragNum, isLastFragment, payload,
							pkt.data, dataOffset, pkt.clientAddr,
							reassemblyQueue, &reassemblyMu, &maxFragSeen)

						if req != nil {
							select {
							case forwardCh <- *req:
							case <-assocCtx.Done():
								return
							}
						}

						continue
					}

					req := buildForwardRequest(pkt.data, dataOffset, pkt.clientAddr)

					if req != nil {
						select {
						case forwardCh <- *req:
						case <-assocCtx.Done():
							return
						}
					}
				}
			}
		})
	}

	go func() {
		fragmentWg.Wait()
		close(forwardCh)
	}()

	numForwardWorkers := getForwardWorkerCount(snapConfig)

	for range numForwardWorkers {
		forwardWg.Go(func() {
			for {
				select {
				case <-assocCtx.Done():
					return
				case req, ok := <-forwardCh:
					if !ok {
						return
					}

					s.processForwardRequest(assocCtx, snapConfig, &req, ln)
				}
			}
		})
	}

	go func() {
		oneByte := make([]byte, 1)

		for {
			if snapConfig.IdleTimeout > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(time.Duration(snapConfig.IdleTimeout) * time.Second))
			} else {
				// A zero IdleTimeout means "disabled": wait for the control connection to close instead
				// of treating a probe timeout as a close (F-154).
				_ = conn.SetReadDeadline(time.Time{})
			}

			_, err := conn.Read(oneByte)

			if err != nil {
				ln.Close()

				return
			}
		}
	}()

	// Wait for reader to finish (triggered by TCP monitor closing ln, or assocCtx cancel).
	<-readerDone

	// Cancel the association context — signals all workers to exit.
	assocCancel()

	// Drain remaining items and wait for workers.
	fragmentWg.Wait()
	// forwardCh is now closed by the closer goroutine.
	forwardWg.Wait()

	return nil
}

// cleanupExpiredFragments removes fragments that have exceeded the reassembly timeout.
func cleanupExpiredFragments(reassemblyQueue map[uint8][]udpFragment, mu *sync.Mutex) {
	mu.Lock()
	defer mu.Unlock()

	expired := time.Now().Add(-fragReassemblyTimeout * time.Second)

	for fragNum, frags := range reassemblyQueue {
		if len(frags) > 0 && frags[0].received.Before(expired) {
			log.Debugf("fragment %d expired, removing", fragNum)

			delete(reassemblyQueue, fragNum)
		}
	}
}

// handleFragment processes a fragmented UDP packet.
// Returns a forwardRequest and the reassembled payload if reassembly is complete.
// When reassembly is not complete, returns (nil, nil).
// When reassembly is complete, the returned forwardRequest has the last
// fragment's payload; the caller must use the returned reassembled payload instead.
func (s *Server) handleFragment(
	fragNum uint8,
	isLastFragment bool,
	payload []byte,
	pktData []byte,
	dataOffset int,
	clientAddr *net.UDPAddr,
	reassemblyQueue map[uint8][]udpFragment,
	reassemblyMu *sync.Mutex,
	maxFragSeen *uint8,
) *forwardRequest {
	reassemblyMu.Lock()
	defer reassemblyMu.Unlock()

	// RFC 1928 Section 7: flush the queue only when a FRAG lower than the highest arrives.
	if *maxFragSeen > 0 && fragNum < *maxFragSeen {
		log.Debugf("reassembly: flushing queue (frag %d <= maxFragSeen %d)",
			fragNum, *maxFragSeen)

		for i := uint8(0); i <= *maxFragSeen; i++ {
			delete(reassemblyQueue, i)
		}

		*maxFragSeen = 0
	}

	existingFrags := reassemblyQueue[fragNum]
	isDuplicate := false

	for _, ef := range existingFrags {
		if bytes.Equal(ef.data, payload) {
			isDuplicate = true

			log.Debugf("duplicate fragment %d received, ignoring", fragNum)

			break
		}
	}

	if fragNum > *maxFragSeen {
		*maxFragSeen = fragNum
	}

	// Only the first payload for a fragment number is used during reassembly, so keeping more than
	// one has no effect and lets a burst of distinct payloads grow memory (F-58).
	if !isDuplicate && len(reassemblyQueue[fragNum]) == 0 {
		reassemblyQueue[fragNum] = append(reassemblyQueue[fragNum], udpFragment{
			data:     payload,
			received: time.Now(),
		})
	}

	if !isLastFragment {
		log.Debugf("reassembly: received frag %d, waiting for more", fragNum)

		return nil
	}

	// Check if all fragments are present.
	expectedFrags := fragNum

	for i := uint8(1); i <= expectedFrags; i++ {
		if reassemblyQueue[i] == nil {
			log.Debugf("reassembly: waiting for more fragments (have %d, expect %d)",
				len(reassemblyQueue), expectedFrags)

			return nil
		}
	}

	// Reassemble.
	var reassembledData []byte

	for i := uint8(1); ; i++ {
		if reassemblyQueue[i] == nil {
			break
		}

		fragment := reassemblyQueue[i][0].data

		if len(reassembledData)+len(fragment) > maxReassemblySize {
			log.Warnf("reassembly: size %d exceeds max %d, dropping datagram",
				len(reassembledData)+len(fragment), maxReassemblySize)

			// A partial datagram must never be forwarded: release every queued fragment and
			// forget the highest seen number (F-142).
			for n := uint8(1); n <= expectedFrags; n++ {
				delete(reassemblyQueue, n)
			}

			*maxFragSeen = 0

			return nil
		}

		reassembledData = append(reassembledData, fragment...)

		delete(reassemblyQueue, i)
	}

	*maxFragSeen = 0

	log.Debugf("reassembly: complete, total %d bytes", len(reassembledData))

	// Build forward request with header from the last fragment and the reassembled payload.
	req := buildForwardRequest(pktData, dataOffset, clientAddr)
	if req != nil {
		req.payload = reassembledData
	}

	return req
}

// buildForwardRequest creates a forwardRequest from a parsed UDP packet header.
func buildForwardRequest(pktData []byte, dataOffset int, clientAddr *net.UDPAddr) *forwardRequest {
	// The header is at least four bytes (RSV, FRAG, ATYP), so reject anything shorter before
	// reading the address type. The caller normally supplies dataOffset >= 10, but the guard keeps
	// the helper safe when it is called directly.
	if len(pktData) < 4 || dataOffset < 0 || dataOffset > len(pktData) {
		return nil
	}

	pktATYP := pktData[3]

	var dstHost string

	var dstPort int

	switch pktATYP {
	case AddrTypeIPv4:
		if len(pktData) < 10 {
			return nil
		}

		dstHost = net.IP(pktData[4:8]).String()
		dstPort = int(pktData[8])<<8 | int(pktData[9])

	case AddrTypeDomain:
		if len(pktData) < 5 {
			return nil
		}

		domainLen := int(pktData[4])

		if len(pktData) < 5+domainLen+2 {
			return nil
		}

		dstHost = string(pktData[5 : 5+domainLen])
		dstPort = int(pktData[5+domainLen])<<8 | int(pktData[5+domainLen+1])

	case AddrTypeIPv6:
		if len(pktData) < 22 {
			return nil
		}

		dstHost = net.IP(pktData[4:20]).String()
		dstPort = int(pktData[20])<<8 | int(pktData[21])

	default:
		return nil
	}

	header := make([]byte, dataOffset)
	copy(header, pktData[:dataOffset])

	return &forwardRequest{
		dstHost:    dstHost,
		dstPort:    dstPort,
		atyp:       pktATYP,
		payload:    pktData[dataOffset:],
		reqHeader:  header,
		headerLen:  dataOffset,
		clientAddr: clientAddr,
	}
}

// processForwardRequest handles DNS resolution, UDP forwarding, and response relay.
func (s *Server) processForwardRequest(assocCtx context.Context, snapConfig *Config, req *forwardRequest, relayConn *net.UDPConn) {
	dstAddr := &net.UDPAddr{IP: net.ParseIP(req.dstHost), Port: req.dstPort}

	if dstAddr.IP == nil {
		udpTimeout := time.Duration(snapConfig.ResolveTimeout) * time.Second

		if udpTimeout < 1*time.Second {
			udpTimeout = 2 * time.Second
		}

		maxRetries := dnsRetryCount(snapConfig)

		var lastErr error

		for attempt := range maxRetries {
			select {
			case <-assocCtx.Done():
				return
			case <-(*s.resolveCtxPtr.Load()).Done():
				log.Debugf("UDP DNS retry cancelled for %s: %v", req.dstHost, (*s.resolveCtxPtr.Load()).Err())

				return

			default:
			}

			// Exponential backoff between retries: 250ms -> 500ms -> 1s.
			if attempt > 0 {
				backoff := time.Duration(1<<uint(attempt-1)) * 250 * time.Millisecond

				timer := time.NewTimer(backoff)

				select {
				case <-timer.C:
				case <-assocCtx.Done():
					timer.Stop()

					return

				case <-(*s.resolveCtxPtr.Load()).Done():
					timer.Stop()

					return
				}
			}

			dnsCtx, dnsCancel := context.WithTimeout(assocCtx, udpTimeout)

			ips, err := s.resolverPtr.Load().Resolve(dnsCtx, req.dstHost)

			dnsCancel()

			if err == nil && len(ips) > 0 {
				dstAddr.IP = ips[0]

				break
			}

			lastErr = err
		}

		if dstAddr.IP == nil {
			log.Warnf("UDP DNS resolution failed for %s: %v", req.dstHost, lastErr)

			return
		}
	}

	dialer := net.Dialer{Timeout: time.Duration(snapConfig.ResolveTimeout) * time.Second}
	conn, err := dialer.DialContext(assocCtx, serverModeNetwork(snapConfig.ServerMode, "udp"), dstAddr.String())

	if err != nil {
		return
	}

	defer conn.Close()

	_, err = conn.Write(req.payload)

	if err != nil {
		return
	}

	select {
	case <-assocCtx.Done():
		return
	default:
	}

	respTimeout := time.Duration(snapConfig.ResolveTimeout) * time.Second

	if respTimeout < 1*time.Second {
		respTimeout = 2 * time.Second
	}

	_ = conn.SetReadDeadline(time.Now().Add(respTimeout))

	respBuf := acquireUDPResponseBuffer()
	defer releaseUDPResponseBuffer(respBuf)

	nr, err := conn.Read(respBuf.data[:])

	if err != nil {
		return
	}

	respPacket := make([]byte, req.headerLen+nr)

	respPacket[0] = 0
	respPacket[1] = 0
	respPacket[2] = 0
	respPacket[3] = req.atyp
	copy(respPacket[4:req.headerLen], req.reqHeader[4:req.headerLen])
	copy(respPacket[req.headerLen:], respBuf.data[:nr])

	_, err = relayConn.WriteToUDP(respPacket, req.clientAddr)

	if err != nil {
		return
	}
}

func (s *Server) relay(serverCtx context.Context, snapConfig *Config, clientConn, serverConn net.Conn) {
	// Configure TCP options before wrapping so the type assertions still see the concrete type.
	for _, conn := range []net.Conn{clientConn, serverConn} {
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetNoDelay(true)

			if snapConfig.EnableKeepAlive {
				_ = tcpConn.SetKeepAlive(true)
				_ = tcpConn.SetKeepAlivePeriod(keepAlivePeriod(snapConfig.KeepAliveInterval))
			}
		}
	}

	if snapConfig.IdleTimeout > 0 {
		idleTimeout := time.Duration(snapConfig.IdleTimeout) * time.Second

		clientConn = &deadlineConn{Conn: clientConn, timeout: idleTimeout}

		serverConn = &deadlineConn{Conn: serverConn, timeout: idleTimeout}
	}

	relayBufSize := getBufferSize(snapConfig)
	clientBuf, clientPooled := acquireRelayBuffer(relayBufSize)
	serverBuf, serverPooled := acquireRelayBuffer(relayBufSize)

	// The buffers are released only after both copy goroutines have stopped; defers run at return,
	// after wg.Wait().
	defer releaseRelayBuffer(clientPooled)
	defer releaseRelayBuffer(serverPooled)

	var wg sync.WaitGroup

	wg.Add(2)

	stop := context.AfterFunc(serverCtx, func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	defer stop()

	go func() {
		defer wg.Done()

		_, err := io.CopyBuffer(serverConn, clientConn, clientBuf)
		if err == nil {
			if cw, ok := serverConn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
	}()

	go func() {
		defer wg.Done()

		_, err := io.CopyBuffer(clientConn, serverConn, serverBuf)
		if err == nil {
			if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
	}()

	wg.Wait()
}

// atypFromAddr determines the SOCKS5 address type from a [net.Addr].
func atypFromAddr(addr net.Addr) uint8 {
	if addr == nil {
		return AddrTypeIPv4
	}

	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		if tcpAddr.IP.To4() != nil {
			return AddrTypeIPv4
		}

		return AddrTypeIPv6
	}

	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if udpAddr.IP.To4() != nil {
			return AddrTypeIPv4
		}

		return AddrTypeIPv6
	}

	return AddrTypeIPv4
}

// replyBindAddress returns the address a client should use for a server-bound socket: the local IP of
// the control connection. A wildcard listen address is never advertised because the client cannot send
// to 0.0.0.0 or [::].
func replyBindAddress(control net.Conn) bindAddress {
	if control != nil {
		if tcpAddr, ok := control.LocalAddr().(*net.TCPAddr); ok && !tcpAddr.IP.IsUnspecified() {
			if ip4 := tcpAddr.IP.To4(); ip4 != nil {
				return bindAddress{atyp: AddrTypeIPv4, addr: ip4}
			}

			if ip16 := tcpAddr.IP.To16(); ip16 != nil {
				return bindAddress{atyp: AddrTypeIPv6, addr: ip16}
			}
		}
	}

	return bindAddress{atyp: AddrTypeIPv4, addr: []byte{0, 0, 0, 0}}
}

func (s *Server) sendReply(conn net.Conn, rep uint8, atyp uint8, addr []byte, port uint16) error {
	if conn == nil {
		return errors.New("connection is nil")
	}

	var replyLen int

	switch atyp {
	case AddrTypeIPv4:
		replyLen = 10
	case AddrTypeDomain:
		replyLen = 5 + len(addr) + 2
	case AddrTypeIPv6:
		replyLen = 22
	default:
		replyLen = 10
	}

	reply := make([]byte, replyLen)

	reply[0] = ProtocolVersion
	reply[1] = rep
	reply[2] = 0
	reply[3] = atyp

	switch atyp {
	case AddrTypeIPv4:
		copy(reply[4:8], addr)

		reply[8] = byte(port >> 8)
		reply[9] = byte(port & 0xFF)

	case AddrTypeDomain:
		reply[4] = byte(len(addr) & 0xFF)

		copy(reply[5:], addr)

		portLen := 5 + len(addr)

		reply[portLen] = byte(port >> 8)
		reply[portLen+1] = byte(port & 0xFF)

	case AddrTypeIPv6:
		copy(reply[4:20], addr)

		reply[20] = byte(port >> 8)
		reply[21] = byte(port & 0xFF)
	}

	if _, err := conn.Write(reply); err != nil {
		return fmt.Errorf("failed to send reply: %w", err)
	}

	return nil
}

// sendReplyWithClose sends reply on failure per RFC 1928 Section 6.
// The connection is closed by handleClient after a short delay to ensure the client receives the reply.
func (s *Server) sendReplyWithClose(conn net.Conn, rep uint8, atyp uint8, addr []byte, port uint16) {
	_ = conn.SetWriteDeadline(time.Now().Add(replyCloseTimeout * time.Second))

	if err := s.sendReply(conn, rep, atyp, addr, port); err != nil {
		log.Warnf("send reply with close (REP=0x%02X) to %s: %v", rep, conn.RemoteAddr(), err)
	}
}

// serverModeNetwork returns the network string for outbound connections based on ServerMode.
func serverModeNetwork(mode dnsclient.ServerMode, proto string) string {
	switch mode {
	case dnsclient.ServerIPv4:
		return proto + "4"

	case dnsclient.ServerIPv6:
		return proto + "6"

	case dnsclient.ServerIPv4First, dnsclient.ServerIPv6First, dnsclient.ServerMixed:
		return proto
	}

	return proto
}
