package mitmproxy

import (
	"context"
	"log/slog"
	"net"
	"time"

	"github.com/josexy/mitmproxy-go/v2/internal/cert"
	http "github.com/josexy/xhttp"
)

const (
	defaultHandshakeTimeout          = 10 * time.Second
	defaultIdleConnTimeout           = 90 * time.Second
	defaultMaxHTTPHeaderBytes        = http.DefaultMaxHeaderBytes
	defaultHTTP1PipelineDepth        = 8
	defaultMaxWebsocketMessageBytes  = int64(16 << 20)
	defaultMaxWebsocketBufferedBytes = int64(64 << 20)
)

type ClientCert struct {
	CertPath string
	KeyPath  string
}

type Option interface {
	apply(*options)
}

type OptionFunc func(*options)

func (f OptionFunc) apply(o *options) { f(o) }

// options holds all configuration parameters for the MITM proxy handler.
type options struct {
	streamBaseCtx context.Context // Stream Base Context for h2 connection

	proxy         string // Upstream proxy URL (e.g., "http://127.0.0.1:8080")
	caCertPath    string // Path to the CA certificate file for TLS interception
	caKeyPath     string // Path to the CA private key file for TLS interception
	skipVerifySSL bool   // Skip SSL certificate verification when connecting to servers
	disableHTTP2  bool   // Disable HTTP/2 support, use HTTP/1.1 only
	disableProxy  bool   // Disable upstream proxy usage
	// upstreamHTTPTrace enables origin-facing HTTP lifecycle timing for ordinary
	// HTTP exchanges and WebSocket upgrade handshakes.
	upstreamHTTPTrace bool
	includeHosts      []string    // Whitelist of hosts to intercept (supports wildcards)
	excludeHosts      []string    // Blacklist of hosts to exclude from interception (supports wildcards)
	rootCAs           []string    // Paths to additional root CA certificate files
	dialer            *net.Dialer // Custom dialer for outbound connections
	ipResolver        IPResolver
	contextDialer     ContextDialer
	logger            *slog.Logger

	idleConnTimeout    time.Duration // Idle timeout for connections
	handshakeTimeout   time.Duration
	maxHTTPHeaderBytes int
	http1PipelineDepth int
	http2ConnWindow    int
	http2StreamWindow  int

	wsMaxFramesPerForward int // Max frames channel size per single websocket forward
	wsMaxMessageBytes     int64
	wsMaxBufferedBytes    int64

	clientCerts map[string]ClientCert // Client certificate configuration

	// Certificate cache pool configuration
	certCachePool struct {
		Capacity       int // Maximum number of cached certificates
		IntervalSecond int // Cache cleanup interval in seconds
		ExpireSecond   int // Certificate cache expiration time in seconds
	}

	caCert *cert.Cert // Loaded CA certificate for TLS interception

	errHandler    ErrorHandler
	httpInt       HTTPInterceptor
	wsInt         WebsocketInterceptor
	rawTCPInt     RawTCPInterceptor
	chainHttpInts []HTTPInterceptor
}

// newOptions creates a new options instance with default values.
// Default dialer timeout is 15 seconds.
func newOptions(opt ...Option) *options {
	options := &options{
		dialer:                &net.Dialer{Timeout: 15 * time.Second},
		wsMaxFramesPerForward: 2048,
		wsMaxMessageBytes:     defaultMaxWebsocketMessageBytes,
		wsMaxBufferedBytes:    defaultMaxWebsocketBufferedBytes,
		handshakeTimeout:      defaultHandshakeTimeout,
		idleConnTimeout:       defaultIdleConnTimeout,
		maxHTTPHeaderBytes:    defaultMaxHTTPHeaderBytes,
		http1PipelineDepth:    defaultHTTP1PipelineDepth,
		streamBaseCtx:         context.Background(),
	}
	for _, o := range opt {
		o.apply(options)
	}
	return options
}

// WithStreamBaseContext configures h2 connection stream base context.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithStreamBaseContext(context.Background()),
//	)
func WithStreamBaseContext(baseCtx context.Context) Option {
	return OptionFunc(func(o *options) {
		o.streamBaseCtx = baseCtx
	})
}

// WithLogger sets the logger used by the proxy internals.
// If logger is nil or this option is not specified, proxy logging is disabled.
//
// Example:
//
//	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
//	handler, err := NewMitmProxyHandler(
//	    WithLogger(logger),
//	)
func WithLogger(logger *slog.Logger) Option {
	return OptionFunc(func(o *options) {
		o.logger = logger
	})
}

// WithProxy configures an upstream proxy server for outbound connections.
//
// The proxy parameter should be a URL in one of these formats:
//   - HTTP proxy: "http://proxy.example.com:8080"
//   - HTTPS proxy: "https://proxy.example.com:8080"
//   - SOCKS5 proxy: "socks5://proxy.example.com:1080"
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithProxy("http://127.0.0.1:8080"),
//	)
func WithProxy(proxy string) Option {
	return OptionFunc(func(o *options) {
		o.proxy = proxy
	})
}

// WithDisableProxy disables the use of any upstream proxy server.
// All connections will be made directly to the destination server.
// This option takes precedence over WithProxy if both are specified.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithDisableProxy(),
//	)
func WithDisableProxy() Option {
	return OptionFunc(func(o *options) {
		o.disableProxy = true
	})
}

// WithCACertPath specifies the path to the CA certificate file.
// This certificate is used to sign dynamically generated certificates for TLS interception.
//
// Required for TLS interception to work properly.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithCACertPath("certs/ca.crt"),
//	    WithCAKeyPath("certs/ca.key"),
//	)
func WithCACertPath(caCertPath string) Option {
	return OptionFunc(func(o *options) {
		o.caCertPath = caCertPath
	})
}

// WithCAKeyPath specifies the path to the CA private key file.
// This private key is used together with the CA certificate to sign dynamically generated
// certificates for intercepted HTTPS connections.
//
// Required for TLS interception to work properly.
// The key file must match the CA certificate specified with WithCACertPath.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithCACertPath("certs/ca.crt"),
//	    WithCAKeyPath("certs/ca.key"),
//	)
func WithCAKeyPath(caKeyPath string) Option {
	return OptionFunc(func(o *options) {
		o.caKeyPath = caKeyPath
	})
}

// WithRootCAs adds additional trusted root CA certificates for verifying server certificates.
// This is useful when connecting to servers that use certificates signed by custom or internal CAs.
//
// The system's default root CA pool is used as the base, and these certificates are added to it.
// Multiple certificate file paths can be provided.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithRootCAs("certs/internal-ca.crt", "certs/partner-ca.crt"),
//	)
func WithRootCAs(rootCAPaths ...string) Option {
	return OptionFunc(func(o *options) {
		o.rootCAs = rootCAPaths
	})
}

// WithClientCert configures a client certificate for a specific hostname.
// This certificate will be used for mTLS connections to the specified hostname.
// See https://docs.mitmproxy.org/stable/concepts/certificates/#mutual-tls-mtls-and-client-certificates
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithClientCert("example.com", ClientCert{
//	        CertPath: "certs/client.crt",
//	        KeyPath:  "certs/client.key",
//	    }),
//	    WithClientCert("api.example.com", ClientCert{
//	        CertPath: "certs/api.crt",
//	        KeyPath:  "certs/api.key",
//	    }),
//	)
func WithClientCert(hostname string, clientCert ClientCert) Option {
	return OptionFunc(func(o *options) {
		if o.clientCerts == nil {
			o.clientCerts = make(map[string]ClientCert)
		}
		o.clientCerts[hostname] = clientCert
	})
}

// WithDialer sets a custom dialer for establishing outbound connections.
// This allows fine-grained control over connection behavior such as timeouts,
// keep-alive settings, and local address binding.
//
// If not specified, a default dialer with a 10-second timeout is used.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithDialer(&net.Dialer{
//	        Timeout:   30 * time.Second,
//	    }),
//	)
func WithDialer(dialer *net.Dialer) Option {
	return OptionFunc(func(o *options) {
		o.dialer = dialer
	})
}

// IPResolver resolves locally looked-up hosts, including the destination
// pre-resolution performed when forwarding through an upstream proxy.
// Implementations must be safe for concurrent use.
type IPResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

// ContextDialer establishes outbound connections. Implementations must support
// cancellation, concurrent use, and httptrace hooks to retain connection timing.
type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// WithIPResolver overrides local destination resolution for upstream proxies.
// Direct connections resolve through WithContextDialer or the configured net.Dialer.
// A nil resolver retains the configured net.Dialer's resolver.
func WithIPResolver(resolver IPResolver) Option {
	return OptionFunc(func(o *options) { o.ipResolver = resolver })
}

// WithContextDialer overrides direct and proxy-endpoint dialing. The configured
// net.Dialer still supplies the overall timeout/deadline/cancellation; the implementation
// owns socket options and emits httptrace DNS/connection hooks. A nil dialer
// retains WithDialer's behavior. Pair with WithIPResolver for shared resolution.
func WithContextDialer(dialer ContextDialer) Option {
	return OptionFunc(func(o *options) { o.contextDialer = dialer })
}

// WithIdleConnTimeout sets the idle timeout for connections.
// If a connection is idle (no data sent or received) for longer than this duration,
// it will be closed by the proxy.
//
// This helps to free up resources and prevent hanging connections.
//
// It also bounds how long an idle HTTP keep-alive connection, and the upstream
// connection pinned to it, are kept around, and how long a client may stay
// idle once the upstream side of a raw tunnel has shut down its sending side.
// Defaults to 90 seconds. Pass 0 to disable it, at the cost of idle clients
// holding a goroutine and an upstream connection indefinitely.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithIdleConnTimeout(60 * time.Second), // Close connections idle for 60 seconds
//	)
func WithIdleConnTimeout(timeout time.Duration) Option {
	return OptionFunc(func(o *options) {
		o.idleConnTimeout = timeout
	})
}

// WithHandshakeTimeout limits protocol sniffing, TLS and SOCKS handshakes, and
// each side of a WebSocket opening handshake.
func WithHandshakeTimeout(timeout time.Duration) Option {
	return OptionFunc(func(o *options) {
		o.handshakeTimeout = timeout
	})
}

// WithMaxHTTPHeaderBytes limits HTTP/1 request headers parsed inside tunnels.
func WithMaxHTTPHeaderBytes(maxBytes int) Option {
	return OptionFunc(func(o *options) {
		o.maxHTTPHeaderBytes = maxBytes
	})
}

// WithHTTP1PipelineDepth bounds the number of HTTP/1 requests that one client
// connection may have outstanding. The default is 8. A depth of 1 disables
// pipelining while retaining HTTP keep-alive.
func WithHTTP1PipelineDepth(depth int) Option {
	return OptionFunc(func(o *options) {
		o.http1PipelineDepth = depth
	})
}

// WithSkipVerifySSLFromServer disables SSL certificate verification when the proxy
// connects to upstream servers. This allows connecting to servers with self-signed
// certificates or invalid certificate chains.
//
// WARNING: This option should only be used for testing or development purposes.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithSkipVerifySSLFromServer(),
//	)
func WithSkipVerifySSLFromServer() Option {
	return OptionFunc(func(o *options) {
		o.skipVerifySSL = true
	})
}

// WithHTTP2ReceiveWindows sets downstream HTTP/2 connection and stream
// receive windows in bytes for TLS and h2c. Zero selects the xhttp default
// for that window. Leave connection credit for other concurrent uploads.
func WithHTTP2ReceiveWindows(connection, stream int) Option {
	return OptionFunc(func(o *options) {
		o.http2ConnWindow = connection
		o.http2StreamWindow = stream
	})
}

// WithDisableHTTP2 disables HTTP/2 support in the proxy.
// When enabled, all connections will use HTTP/1.1 even if both client and server support HTTP/2.
// This also disables h2c (HTTP/2 over cleartext) support.
//
// This can be useful for debugging or when working with applications that have
// issues with HTTP/2 implementations.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithDisableHTTP2(),
//	)
func WithDisableHTTP2() Option {
	return OptionFunc(func(o *options) {
		o.disableHTTP2 = true
	})
}

// WithUpstreamHTTPTrace enables origin-facing HTTP lifecycle timing. When
// enabled, the proxy composes an httptrace.ClientTrace immediately before the
// upstream transport invocation for ordinary HTTP requests and WebSocket
// upgrade handshakes. HTTP interceptors can subscribe with
// [ObserveHTTPExchangeTiming], and WebSocket interceptors can read the completed
// handshake with [WebsocketHandshakeTimingFromContext]. The option is disabled
// by default.
func WithUpstreamHTTPTrace() Option {
	return OptionFunc(func(o *options) {
		o.upstreamHTTPTrace = true
	})
}

// WithCertCachePool configures the certificate cache pool parameters.
// The cache stores dynamically generated certificates to avoid regenerating them
// for frequently accessed domains, which improves performance.
//
// Parameters:
//   - capacity: Maximum number of certificates to cache (e.g., 2048). capacity must be a multiple of 256
//   - intervalSecond: How often to run cache cleanup in seconds
//   - expireSecond: How long certificates stay in cache in seconds
//
// If not specified, default values are used.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithCertCachePool(
//	        2048,    // Cache up to 2048 certificates
//	        30,      // Background Check for expired entries every 30 seconds
//	        15,      // Expire cached certificates after 15 seconds
//	    ),
//	)
func WithCertCachePool(capacity, intervalSecond, expireSecond int) Option {
	return OptionFunc(func(o *options) {
		o.certCachePool.Capacity = capacity
		o.certCachePool.IntervalSecond = intervalSecond
		o.certCachePool.ExpireSecond = expireSecond
	})
}

// WithMaxWebsocketFramesPerForward specifies the maximum channel size of frames that can be buffered
// per single websocket forward.
//
// If not specified, default value(2048) is used.
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithMaxWebsocketFramesPerForward(2048),
//	)
func WithMaxWebsocketFramesPerForward(maxFrames int) Option {
	return OptionFunc(func(o *options) {
		o.wsMaxFramesPerForward = maxFrames
	})
}

// WithMaxWebsocketMessageBytes sets the maximum payload size, in bytes, of a
// single WebSocket message read from either the downstream client or the
// upstream server. The limit applies to the complete message, even when the
// message is split across multiple WebSocket frames. A message that exceeds
// the limit is rejected and terminates the WebSocket relay.
//
// maxBytes must be greater than zero and must not exceed the value configured
// by WithMaxWebsocketBufferedBytes. If not specified, the default is 16 MiB.
func WithMaxWebsocketMessageBytes(maxBytes int64) Option {
	return OptionFunc(func(o *options) {
		o.wsMaxMessageBytes = maxBytes
	})
}

// WithMaxWebsocketBufferedBytes sets the maximum combined payload size, in
// bytes, of WebSocket messages retained for a WebsocketInterceptor across both
// traffic directions. A message continues to count toward the limit after the
// interceptor receives it, until the interceptor calls WsFrame.Invoke or
// WsFrame.Release. When the budget is exhausted, WebSocket reading applies
// backpressure until the interceptor releases enough buffered data.
//
// maxBytes must be greater than or equal to the maximum single-message size
// configured by WithMaxWebsocketMessageBytes. This option only affects
// connections that use a WebsocketInterceptor. If not specified, the default
// is 64 MiB.
func WithMaxWebsocketBufferedBytes(maxBytes int64) Option {
	return OptionFunc(func(o *options) {
		o.wsMaxBufferedBytes = maxBytes
	})
}

// WithIncludeHosts specifies a whitelist of hosts that should be intercepted.
// Only traffic to these hosts will be intercepted; all other traffic will pass through
// without interception (passthrough mode).
//
// Supports wildcard patterns:
//   - "example.com" - exact match
//   - "*.example.com" - matches one or more non-empty labels, such as
//     api.example.com and v1.api.example.com; it does not match example.com
//   - "api.*.example.com" - matches api.staging.example.com and
//     api.eu.staging.example.com, but not api.example.com
//
// DNS names are matched case-insensitively and normalized with IDNA. IPv4 and
// IPv6 literals are supported, including bracketed IPv6 patterns. Invalid
// patterns cause handler construction to return ErrInvalidHostFilter.
//
// If this option is not used, all hosts are intercepted by default
// (unless excluded with WithExcludeHosts).
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithIncludeHosts(
//	        "api.example.com",
//	        "*.internal.example.com",
//	        "test.example.org",
//	    ),
//	)
func WithIncludeHosts(hosts ...string) Option {
	return OptionFunc(func(o *options) {
		o.includeHosts = hosts
	})
}

// WithExcludeHosts specifies a blacklist of hosts that should NOT be intercepted.
// Traffic to these hosts will pass through without interception (passthrough mode).
// Tunnels are relayed without terminating TLS. Requests on a plain proxy
// connection, which may address any origin, are still routed one by one and
// skip the HTTP and WebSocket interceptors. An upgrade to a protocol other than
// WebSocket is forwarded as sent, minus proxy credentials, and the connection
// is then relayed raw.
//
// Supports wildcard patterns:
//   - "cdn.example.com" - exact match
//   - "*.cdn.com" - matches one or more non-empty labels, such as images.cdn.com
//     and v2.images.cdn.com; it does not match cdn.com
//   - "static.*.example.com" - matches static.prod.example.com and
//     static.eu.prod.example.com, but not static.example.com
//
// DNS names are matched case-insensitively and normalized with IDNA. IPv4 and
// IPv6 literals are supported, including bracketed IPv6 patterns. Invalid
// patterns cause handler construction to return ErrInvalidHostFilter.
//
// This is useful for excluding CDN domains, static content servers, or domains
// that don't need inspection to improve performance.
//
// If both WithIncludeHosts and WithExcludeHosts are used:
//   - WithExcludeHosts takes precedence
//   - A host matching the exclude list will never be intercepted
//   - A host not in the include list will be passed through
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithExcludeHosts(
//	        "*.cdn.com",
//	        "static.example.com",
//	        "*.cloudfront.net",
//	    ),
//	)
func WithExcludeHosts(hosts ...string) Option {
	return OptionFunc(func(o *options) {
		o.excludeHosts = hosts
	})
}

// WithErrorHandler sets a custom error handler for the proxy.
// The error handler is called when errors occur during proxy operations.
//
// The ErrorHandler receives an ErrorContext containing:
//   - RemoteAddr: The client's remote address
//   - Hostport: The target host:port being accessed
//   - Error: The error that occurred
//
// If not specified, errors are silently ignored (no default handler).
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithErrorHandler(func(ec ErrorContext) {
//	        log.Printf("[%s -> %s] Error: %v", ec.RemoteAddr, ec.Hostport, ec.Error)
//	    }),
//	)
func WithErrorHandler(handler ErrorHandler) Option {
	return OptionFunc(func(o *options) {
		o.errHandler = handler
	})
}

// WithHTTPInterceptor sets a custom HTTP interceptor for the proxy.
// The interceptor allows you to inspect and modify HTTP requests and responses
// as they pass through the proxy.
//
// The HTTPInterceptor is called for each HTTP request with:
//   - context.Context: Request context containing metadata (TLS state, timing, etc.)
//   - *http.Request: The HTTP request to be sent to the server
//   - HTTPDelegatedInvoker: Delegate to invoke the actual request (call to continue the chain)
//
// The interceptor can:
//   - Inspect/modify the request before forwarding
//   - Call the invoker to forward the request to the server
//   - Inspect/modify the response before returning to the client
//   - Short-circuit the request and return a custom response
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithHTTPInterceptor(func(ctx context.Context, req *http.Request, invoker HTTPDelegatedInvoker) (*http.Response, error) {
//	        log.Printf("Request: %s %s", req.Method, req.URL)
//	        // Forward request to server
//	        resp, err := invoker.Invoke(req)
//	        if err != nil {
//	            return nil, err
//	        }
//	        log.Printf("Response: %d", resp.StatusCode)
//	        return resp, nil
//	    }),
//	)
func WithHTTPInterceptor(interceptor HTTPInterceptor) Option {
	return OptionFunc(func(o *options) {
		o.httpInt = interceptor
	})
}

// WithRawTCPInterceptor observes tunnels that protocol detection has classified
// as non-HTTP raw TCP. The interceptor is called synchronously once immediately
// before relay, cannot control relay, and never receives the relayed connections
// or payload. Different tunnels may invoke it concurrently. A nil interceptor
// disables observation.
func WithRawTCPInterceptor(interceptor RawTCPInterceptor) Option {
	return OptionFunc(func(o *options) {
		o.rawTCPInt = interceptor
	})
}

// WithWebsocketInterceptor sets a custom WebSocket interceptor for the proxy.
// The interceptor allows you to inspect and modify WebSocket messages
// in both directions (client-to-server and server-to-client) as they pass through the proxy.
//
// The WebsocketInterceptor is called for each WebSocket message with:
//   - context.Context: Request context containing metadata
//   - metadata.WSDirection: Message direction
//   - int: WebSocket message type
//   - *buf.Buffer: Message data buffer (can be read and modified)
//   - *http.Request: The original HTTP upgrade request
//   - WebsocketDelegatedInvoker: Delegate to invoke message forwarding (call to continue)
//
// The interceptor can:
//   - Inspect/modify message data before forwarding
//   - Call the invoker to forward the message
//   - Drop messages by not calling the invoker
//   - Inject custom messages by calling the invoker multiple times
//
// Example:
//
//	handler, err := NewMitmProxyHandler(
//	    WithWebsocketInterceptor(func(ctx context.Context, dir metadata.WSDirection, msgType int, data *buf.Buffer, req *http.Request, invoker WebsocketDelegatedInvoker) error {
//	        log.Printf("[%s] WebSocket message: type=%d, size=%d", dir, msgType, data.Len())
//	        // Forward message
//	        return invoker.Invoke(msgType, data)
//	    }),
//	)
func WithWebsocketInterceptor(interceptor WebsocketInterceptor) Option {
	return OptionFunc(func(o *options) {
		o.wsInt = interceptor
	})
}

// WithChainHTTPInterceptor chains multiple HTTP interceptors together.
// Interceptors are executed in the order they are provided, forming a middleware chain.
// Each interceptor can modify the request, call the next interceptor in the chain,
// and modify the response. And The final interceptor will forwards the request to the server.
//
// Example:
//
//	loggingInterceptor := func(ctx context.Context, req *http.Request, invoker HTTPDelegatedInvoker) (*http.Response, error) {
//	    log.Printf("→ %s %s", req.Method, req.URL)
//	    resp, err := invoker.Invoke(req)
//	    if resp != nil {
//	        log.Printf("← %d", resp.StatusCode)
//	    }
//	    return resp, err
//	}
//
//	modifyInterceptor := func(ctx context.Context, req *http.Request, invoker HTTPDelegatedInvoker) (*http.Response, error) {
//	    req.Header.Set("X-Custom-Header", "value")
//	    return invoker.Invoke(req)
//	}
//
//	handler, err := NewMitmProxyHandler(
//	    WithChainHTTPInterceptor(loggingInterceptor, modifyInterceptor),
//	)
func WithChainHTTPInterceptor(interceptors ...HTTPInterceptor) Option {
	return OptionFunc(func(o *options) {
		o.chainHttpInts = append(o.chainHttpInts, interceptors...)
	})
}
