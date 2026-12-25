package connection

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bisskar/arktis-agent/internal/config"
	"github.com/bisskar/arktis-agent/internal/executor"
	"github.com/bisskar/arktis-agent/internal/protocol"
	"github.com/bisskar/arktis-agent/internal/session"
	"github.com/gorilla/websocket"
)

const (
	heartbeatInterval = 15 * time.Second
	maxBackoff        = 60 * time.Second
	writeWait         = 10 * time.Second

	// sendBufSize bounds how many messages can be queued for the
	// writer goroutine before Send starts returning ErrSendBufferFull.
	// A misbehaving / chatty PTY then visibly drops frames instead of
	// silently starving every other session sharing the connection.
	sendBufSize = 64

	// maxFrameBytes is the per-frame cap we apply to inbound WebSocket
	// messages (#4). A multi-GB frame can no longer OOM the agent; the
	// connection is closed and the reconnect loop takes over.
	maxFrameBytes = 4 * 1024 * 1024 // 4 MiB

	// readTimeout is the application-level read deadline we keep
	// refreshed via pongs and successful frames. A blackholed network
	// (NAT idle, route flap) trips this and forces a reconnect rather
	// than letting the read loop block indefinitely on a half-open
	// TCP connection.
	readTimeout = 2 * heartbeatInterval
)

// ErrSendBufferFull is returned by Send when the writer goroutine cannot
// keep up with producers. Callers (PTY readloop, exec result) should log
// the back-pressure and continue rather than retry in a tight loop.
var ErrSendBufferFull = errors.New("send buffer full")

// errNotConnected indicates Send was called before the WebSocket and its
// writer goroutine were ready, or after they wound down.
var errNotConnected = errors.New("not connected")

// errStaleConnection indicates a handler from a previous connection
// generation tried to write after the agent had reconnected. The send
// is dropped to avoid leaking a stale exec_result / pty_output onto the
// new connection where the backend may have already given up on it.
var errStaleConnection = errors.New("stale connection")

// Client manages the WebSocket connection to the backend.
type Client struct {
	config  *config.Config
	state   *config.State
	manager *session.Manager

	// gen is bumped on every connect() entry and again on closeConn so
	// that any handler still holding a connSender from a previous
	// connection observes the change and drops its writes.
	gen atomic.Uint64

	mu   sync.Mutex
	conn *websocket.Conn  // active connection or nil
	out  chan interface{} // active send queue or nil; drained by writer goroutine
}

// connSender is the per-connection Sender handed to handler goroutines.
// It carries the generation number captured at the moment connect()
// installed the queue, so a write from an outdated handler can be
// rejected before it reaches the (possibly reused) write channel.
type connSender struct {
	c   *Client
	gen uint64
}

// Send routes through the Client's gen-checked send path. Implements
// session.Sender.
func (s connSender) Send(msg interface{}) error {
	return s.c.sendForGen(s.gen, msg)
}

// NewClient creates a new WebSocket client.
func NewClient(cfg *config.Config, state *config.State, mgr *session.Manager) *Client {
	return &Client{
		config:  cfg,
		state:   state,
		manager: mgr,
	}
}

// Run starts the main loop with automatic reconnection.
// It blocks until the context is cancelled.
func (c *Client) Run(ctx context.Context) error {
	backoff := time.Second

	for {
		select {
		case <-ctx.Done():
			c.closeConn()
			return nil
		default:
		}

		err := c.connect(ctx)
		if err != nil {
			log.Printf("Connection failed: %v", err)
		} else {
			// Connection was successful at some point — reset backoff.
			backoff = time.Second
		}

		// Check if we should exit.
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		log.Printf("Reconnecting in %s...", backoff)

		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return nil
		}

		// Exponential backoff: 1s, 2s, 4s, 8s, ..., 60s max.
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// connect performs a single connection attempt: dial, register, read loop.
func (c *Client) connect(ctx context.Context) error {
	// Prove protected state is writable before claiming proof support. This also
	// persists a proof retained after a failed acknowledgement save before we
	// echo it: the backend may discard its recovery copy upon receiving that echo.
	if err := config.SaveState(c.config.StateDir, c.state); err != nil {
		return fmt.Errorf("persist state before registration: %w", err)
	}
	header := http.Header{}
	header.Set("Authorization", "Bearer "+c.config.Key)

	log.Printf("Connecting to %s...", c.config.BackendURL)

	tlsCfg, err := c.buildTLSConfig()
	if err != nil {
		return fmt.Errorf("build tls config: %w", err)
	}

	// TCP keepalive defense for half-open connections. Windows defaults
	// `KeepAliveTime` to 2 hours, so a silently-dropped session (NIC
	// power-down, hypervisor pause, route flap) can leave WriteControl
	// pings landing in the kernel send buffer with no TCP-level error
	// for a very long time. A 30s keepalive idle gets the OS probing
	// shortly after the application read deadline (`readTimeout`) would
	// have triggered, providing belt-and-suspenders liveness.
	netDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig:  tlsCfg,
		NetDialContext:   netDialer.DialContext,
	}
	conn, _, err := dialer.DialContext(ctx, c.config.BackendURL, header)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}

	// DNS-rebinding mitigation: compare the freshly-resolved peer IP
	// against what we recorded the first time we connected. Mismatches
	// always log a warning; --strict-endpoint additionally refuses the
	// connection so an operator must explicitly clear the pin before the
	// agent will follow the hostname to a new IP.
	if peerIP := remoteIP(conn); peerIP != "" {
		if c.state.LastBackendIP != "" && c.state.LastBackendIP != peerIP {
			if c.config.StrictEndpoint {
				_ = conn.Close()
				return fmt.Errorf("backend IP changed (was %s, now %s); refusing under --strict-endpoint",
					c.state.LastBackendIP, peerIP)
			}
			log.Printf("Warning: backend IP changed (was %s, now %s); --strict-endpoint not set",
				c.state.LastBackendIP, peerIP)
		}
		if c.state.LastBackendIP != peerIP {
			c.state.LastBackendIP = peerIP
			if err := config.SaveState(c.config.StateDir, c.state); err != nil {
				log.Printf("Warning: failed to persist backend IP: %v", err)
			}
		}
	}

	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()

	log.Println("WebSocket connected, sending registration...")

	// Pre-handshake (register + ack) is done synchronously on the
	// connection: the writer goroutine isn't running yet, so we don't
	// need to coordinate with it. After the ack we install the queue
	// and switch all Send calls to non-blocking enqueue.
	hostname, _ := os.Hostname()
	reg := protocol.RegisterMessage{
		Type:             "register",
		HostID:           c.state.HostID,
		HostProof:        c.state.HostProof,
		HostProofCapable: true,
		Hostname:         hostname,
		Platform:         executor.DetectPlatform(),
		OsFamily:         executor.DetectOsFamily(),
		OsVersion:        executor.DetectOsVersion(),
		AgentVersion:     getVersion(),
		Capabilities:     []string{protocol.CapabilityExecV2},
	}
	if err := writeJSON(conn, reg); err != nil {
		c.closeConn()
		return fmt.Errorf("send register: %w", err)
	}

	// Wait for ack.
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		c.closeConn()
		return fmt.Errorf("set ack read deadline: %w", err)
	}
	_, raw, err := conn.ReadMessage()
	if err != nil {
		c.closeConn()
		return fmt.Errorf("read ack: %w", err)
	}
	// Clear deadline; failure here is benign — we'd just time out earlier
	// on the next read — and the connection is healthy at this point.
	_ = conn.SetReadDeadline(time.Time{})

	var base protocol.BaseMessage
	if err := json.Unmarshal(raw, &base); err != nil {
		c.closeConn()
		return fmt.Errorf("parse ack: %w", err)
	}

	if base.Type != "ack" {
		c.closeConn()
		return fmt.Errorf("expected ack, got %q", base.Type)
	}

	var ack protocol.AckMessage
	if err := json.Unmarshal(raw, &ack); err != nil {
		c.closeConn()
		return fmt.Errorf("parse ack payload: %w", err)
	}

	// Persist host_id. The backend MUST return one — without it we have no
	// stable identity for subsequent messages, so reject the ack and let
	// the reconnect loop try again.
	if ack.HostID == "" {
		c.closeConn()
		return fmt.Errorf("ack missing host_id")
	}

	switch {
	case c.state.HostID == "":
		c.state.HostID = ack.HostID
		c.state.HostProof = ack.HostProof
		c.state.RegisteredAt = time.Now().UTC().Format(time.RFC3339)
	case ack.HostID != c.state.HostID:
		// Backend reassigned us — surface this prominently so an operator
		// can spot a rename / re-enrollment instead of silently rotating.
		log.Printf("Warning: backend changed host_id from %s to %s; updating state",
			c.state.HostID, ack.HostID)
		c.state.HostID = ack.HostID
		// A proof is scoped to exactly one host. Never carry the old
		// host's proof across a backend reassignment.
		c.state.HostProof = ack.HostProof
		c.state.RegisteredAt = time.Now().UTC().Format(time.RFC3339)
	case ack.HostProof != "" && ack.HostProof != c.state.HostProof:
		// This supports the backend adding a proof to an existing host
		// during rollout without changing its stable host_id. Empty proof
		// fields remain backward-compatible and do not erase a stored proof.
		c.state.HostProof = ack.HostProof
	}
	if err := config.SaveState(c.config.StateDir, c.state); err != nil {
		// Retain the acknowledged identity in memory for the preflight save on
		// retry, but do not accept commands until that identity is durable.
		c.closeConn()
		return fmt.Errorf("persist registration state: %w", err)
	}
	log.Printf("Registered with host_id=%s", c.state.HostID)

	// Cap inbound frame size and install pong-driven read deadlines (#4).
	// SetReadLimit must come before the post-ack message stream; otherwise
	// a multi-GB frame can OOM-kill the agent before we react.
	conn.SetReadLimit(maxFrameBytes)
	if err := conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		c.closeConn()
		return fmt.Errorf("set initial read deadline: %w", err)
	}
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(readTimeout))
	})

	// Install the per-connection send queue and start the writer goroutine.
	// All post-handshake Send() calls go through this queue so a chatty PTY
	// can no longer hold a single mutex and starve heartbeats / other sessions.
	out := make(chan interface{}, sendBufSize)
	myGen := c.gen.Add(1)
	c.mu.Lock()
	c.out = out
	c.mu.Unlock()
	defer func() {
		// Bump gen so any in-flight handler holding a connSender for myGen
		// observes a stale connection and drops its writes. This must
		// happen before we tear the queue down so writes already past
		// the gen check still see a live channel.
		c.gen.Add(1)
		c.mu.Lock()
		if c.out == out {
			c.out = nil
		}
		c.mu.Unlock()
		close(out)
	}()

	sender := connSender{c: c, gen: myGen}

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		c.writeLoop(ctx, conn, out)
	}()
	defer func() { <-writerDone }()

	// Start heartbeat goroutine. Both the per-connection done channel and
	// the cancel func are scoped to this call frame: deferred close/cancel
	// guarantees the heartbeat goroutine winds down before connect()
	// returns, so a stale goroutine from a previous connection can never
	// leak into the next one.
	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	hbDone := make(chan struct{})
	defer close(hbDone)
	go c.heartbeatLoop(hbCtx, hbDone, conn, sender)

	// Close the websocket when the context is cancelled. This unblocks
	// conn.ReadMessage() in the read loop so graceful shutdown doesn't
	// have to wait up to ~15s for the next heartbeat frame.
	closeOnCancelDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			c.closeConn()
		case <-closeOnCancelDone:
		}
	}()
	defer close(closeOnCancelDone)

	// Read loop blocks until error or context cancellation.
	c.readLoop(ctx, conn, sender)

	return nil
}

// writeLoop drains the send queue, serializing all post-handshake writes
// to the WebSocket. Exits when the queue is closed (connect() returning)
// or when WriteJSON fails (which also tears down the connection).
func (c *Client) writeLoop(ctx context.Context, conn *websocket.Conn, out <-chan interface{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-out:
			if !ok {
				return
			}
			if err := writeJSON(conn, msg); err != nil {
				log.Printf("WebSocket write error: %v", err)
				// Tear the connection down so readLoop returns and we
				// trigger a reconnect rather than silently losing more
				// messages.
				c.closeConn()
				return
			}
		}
	}
}

// readLoop reads and dispatches messages from the backend.
//
// sender is the connSender stamped with this connection's generation;
// handlers spawned here use it for their replies, so any write that
// outlives this connection harmlessly errors out instead of landing on
// the next one.
func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn, sender connSender) {
	defer c.closeConn()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		_, raw, err := conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseNormalClosure) {
				log.Printf("WebSocket read error: %v", err)
			} else {
				log.Printf("WebSocket closed: %v", err)
			}
			return
		}
		// Refresh the application read deadline on every successful frame.
		// pongs already do this via SetPongHandler, but a steady stream of
		// real messages should also count as liveness without waiting for
		// the next heartbeat tick.
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))

		var base protocol.BaseMessage
		if err := json.Unmarshal(raw, &base); err != nil {
			log.Printf("Failed to parse message type: %v", err)
			continue
		}

		switch base.Type {
		case "exec":
			var msg protocol.ExecMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				log.Printf("Failed to parse exec message: %v", err)
				continue
			}
			go c.manager.HandleExec(ctx, &msg, sender)

		case "pty_open":
			var msg protocol.PtyOpenMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				log.Printf("Failed to parse pty_open message: %v", err)
				continue
			}
			go c.manager.HandlePtyOpen(&msg, sender)

		case "pty_input":
			var msg protocol.PtyInputMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				log.Printf("Failed to parse pty_input message: %v", err)
				continue
			}
			c.manager.HandlePtyInput(&msg)

		case "pty_resize":
			var msg protocol.PtyResizeMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				log.Printf("Failed to parse pty_resize message: %v", err)
				continue
			}
			c.manager.HandlePtyResize(&msg)

		case "pty_close":
			var msg protocol.PtyCloseMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				log.Printf("Failed to parse pty_close message: %v", err)
				continue
			}
			c.manager.HandlePtyClose(&msg)

		case "heartbeat_ack":
			// No-op; connection is healthy.
			log.Println("Heartbeat acknowledged")

		default:
			log.Printf("Unknown message type: %q", base.Type)
		}
	}
}

// heartbeatLoop sends a WebSocket-level ping every heartbeatInterval and
// also enqueues an application-level "heartbeat" message for backends
// that count it. The ping path bypasses the writer-goroutine queue
// (gorilla's WriteControl is concurrent-safe) so a chatty PTY that has
// filled the queue cannot stop the ping from going out — and the
// resulting pong refreshes the read deadline so half-open connections
// are detected within readTimeout. done is closed by the connect() call
// frame to terminate the loop on disconnect; ctx covers root-shutdown.
func (c *Client) heartbeatLoop(ctx context.Context, done <-chan struct{}, conn *websocket.Conn, sender connSender) {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			// WS-level ping: liveness check + drives the pong handler.
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
				log.Printf("Failed to send ping: %v", err)
				return
			}
			// App-level heartbeat: enqueued, may be dropped under load.
			if err := sender.Send(protocol.HeartbeatMessage{Type: "heartbeat"}); err != nil {
				if !errors.Is(err, ErrSendBufferFull) {
					log.Printf("Failed to enqueue heartbeat: %v", err)
					return
				}
			}
		}
	}
}

// sendForGen enqueues msg onto the writer goroutine's queue, but only
// if gen still matches the current connection generation. A handler
// holding a sender from a previous connection will see ErrStaleConnection
// and drop the write rather than land it on the new connection.
//
// Like Send before it, this is non-blocking: when the queue is full it
// returns ErrSendBufferFull immediately so a misbehaving producer (e.g.
// a chatty PTY) can never starve other senders.
func (c *Client) sendForGen(gen uint64, msg interface{}) error {
	if c.gen.Load() != gen {
		return errStaleConnection
	}
	c.mu.Lock()
	out := c.out
	c.mu.Unlock()
	if out == nil {
		return errNotConnected
	}
	select {
	case out <- msg:
		return nil
	default:
		return ErrSendBufferFull
	}
}

// closeConn safely closes the WebSocket connection. The per-connection
// heartbeat / writer goroutines are wound down by connect()'s deferred
// close(hbDone) and queue close — closeConn may be called multiple times
// (read-loop exit, ctx-cancel goroutine) and must remain idempotent.
func (c *Client) closeConn() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn != nil {
		// Close errors here are unactionable: the connection is being torn
		// down, and any error means it was already broken from the other
		// side. The reconnect loop handles the recovery path.
		_ = c.conn.Close()
		c.conn = nil
	}
}

// writeJSON is the single point where we set the write deadline + marshal.
// Used both by the synchronous register path and by the post-handshake
// writer goroutine.
func writeJSON(conn *websocket.Conn, msg interface{}) error {
	if err := conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	return conn.WriteJSON(msg)
}

// buildTLSConfig builds the *tls.Config the WebSocket dialer will use.
//
// Thin wrapper that defers to BuildTLSConfig so the same config can be
// constructed from --diagnose (which doesn't have a *Client).
func (c *Client) buildTLSConfig() (*tls.Config, error) {
	return BuildTLSConfig(c.config.CACertPath, c.config.PinSPKI)
}

// BuildTLSConfig builds the *tls.Config the WebSocket dialer will use.
//
// Two operator-controlled defences-in-depth on top of system-CA trust:
//   - caCertPath: replaces the system root pool with a single PEM file,
//     so a malicious CA in /etc/ssl/certs cannot mint an impersonating
//     cert for the backend.
//   - pinSPKI: a hex SHA-256 of the leaf cert's SubjectPublicKeyInfo.
//     Any cert with a different public key is rejected even if it
//     chains to a trusted root.
//
// Both are independent and may be combined. Returns (nil, nil) if neither
// is set, in which case gorilla/websocket falls back to its default TLS
// behaviour (system CAs, hostname verification).
func BuildTLSConfig(caCertPath, pinSPKI string) (*tls.Config, error) {
	if caCertPath == "" && pinSPKI == "" {
		return nil, nil
	}

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if caCertPath != "" {
		// #nosec G304 -- path is the operator-supplied --ca-cert flag value.
		pem, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read --ca-cert %s: %w", caCertPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--ca-cert %s contained no usable PEM certificates", caCertPath)
		}
		cfg.RootCAs = pool
	}

	if pinSPKI != "" {
		want := strings.ToLower(strings.TrimSpace(pinSPKI))
		want = strings.TrimPrefix(want, "sha256:")
		if _, err := hex.DecodeString(want); err != nil || len(want) != 64 {
			return nil, fmt.Errorf("--pin-spki must be a 64-character hex SHA-256, got %q", pinSPKI)
		}
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("tls: no peer certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("tls: parse leaf cert: %w", err)
			}
			got := spkiHash(leaf)
			if got != want {
				return fmt.Errorf("tls: SPKI pin mismatch (got %s, want %s)", got, want)
			}
			return nil
		}
		// VerifyPeerCertificate is only invoked on a fresh handshake;
		// resumed sessions skip it and could land us on a cert with the
		// wrong public key. VerifyConnection runs on every handshake
		// (initial and resumed), so we mirror the pin check there as a
		// belt-and-suspenders gate. We also disable session resumption
		// outright so that pinning is enforced via the primary path,
		// not relying on TLS-stack-internal nuance.
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("tls: no peer certificate on resumed connection")
			}
			got := spkiHash(cs.PeerCertificates[0])
			if got != want {
				return fmt.Errorf("tls: SPKI pin mismatch on resumed connection (got %s, want %s)", got, want)
			}
			return nil
		}
		cfg.SessionTicketsDisabled = true
		cfg.ClientSessionCache = nil
	}

	return cfg, nil
}

// spkiHash returns the lowercase hex SHA-256 of cert's
// SubjectPublicKeyInfo. Useful both for cosign-style pinning and for
// surfacing the value in operator logs.
func spkiHash(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// remoteIP extracts the host part of the WebSocket peer address, dropping
// the port. Returns "" if the address can't be parsed (e.g. unix socket).
func remoteIP(conn *websocket.Conn) string {
	addr := conn.RemoteAddr()
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	return host
}

// getVersion returns the agent version (set via ldflags in main).
// We access it through a package-level variable that main sets.
var agentVersion = "dev"

func getVersion() string {
	return agentVersion
}

// SetVersion allows main to inject the version from ldflags.
func SetVersion(v string) {
	agentVersion = v
}
