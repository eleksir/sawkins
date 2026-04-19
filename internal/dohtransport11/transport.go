// Package dohtransport11 implements the HTTP/1.1 DoH transport plugin.
package dohtransport11

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/valyala/fasthttp"

	"sawkins/internal/dohtransport"
)

const (
	// maxResponseBodySize bounds a buffered DoH response to one DNS message plus the
	// octet that makes an oversized response detectable.
	maxResponseBodySize = 65536
	// defaultRequestTimeout bounds a request whose context carries no deadline.
	defaultRequestTimeout = 5 * time.Second
	// defaultIdleConnTimeout matches the HTTP/2 plugin's idle connection lifetime.
	defaultIdleConnTimeout = 30 * time.Second
)

type (
	// Transport sends DoH requests over HTTP/1.1 using fasthttp.
	Transport struct {
		client *fasthttp.Client
		config *tls.Config
	}

	// Options configures the HTTP/1.1 transport.
	Options struct {
		TLSConfig       *tls.Config
		IdleConnTimeout time.Duration
	}

	// responseBody keeps the fasthttp response alive until the resolver closes the body.
	responseBody struct {
		reader   *bytes.Reader
		response *fasthttp.Response
	}
)

// New builds an HTTP/1.1-only transport. HTTP/2 is not attempted because fasthttp does
// not speak it; the resolver only selects this plugin after the HTTP/3 and HTTP/2 probes
// have failed.
func New(opts Options) *Transport {
	idleTimeout := opts.IdleConnTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleConnTimeout
	}

	tlsConfig := dohtransport.CloneTLS(opts.TLSConfig)

	tlsConfig.NextProtos = []string{dohtransport.ALPNHTTP11}

	return &Transport{
		config: tlsConfig,
		client: &fasthttp.Client{
			TLSConfig:           tlsConfig,
			MaxIdleConnDuration: idleTimeout,
			MaxResponseBodySize: maxResponseBodySize,
		},
	}
}

// RoundTrip sends req over HTTP/1.1.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	fasthttpReq := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(fasthttpReq)

	if err := copyRequest(req, fasthttpReq); err != nil {
		return nil, err
	}

	fasthttpResp := &fasthttp.Response{}

	deadline, ok := req.Context().Deadline()
	if !ok {
		deadline = time.Now().Add(defaultRequestTimeout)
	}

	err := t.client.DoDeadline(fasthttpReq, fasthttpResp, deadline)
	if err != nil {
		if ctxErr := req.Context().Err(); ctxErr != nil {
			return nil, ctxErr
		}

		return nil, fmt.Errorf("fasthttp: %w", err)
	}

	return toHTTPResponse(req, fasthttpResp), nil
}

// Probe reports whether server negotiates HTTP/1.1.
func (t *Transport) Probe(ctx context.Context, server string) error {
	return dohtransport.ProbeTLS(ctx, server, t.config, dohtransport.ALPNHTTP11)
}

// Close releases idle HTTP/1.1 connections.
func (t *Transport) Close() error {
	t.client.CloseIdleConnections()

	return nil
}

// copyRequest translates the parts of a DoH request that fasthttp needs.
func copyRequest(req *http.Request, dst *fasthttp.Request) error {
	dst.Header.SetMethod(req.Method)
	dst.SetRequestURI(req.URL.String())

	for key, values := range req.Header {
		if strings.EqualFold(key, "Host") || strings.EqualFold(key, "Content-Length") {
			continue
		}

		for _, value := range values {
			dst.Header.Add(key, value)
		}
	}

	// fasthttp does not transparently decode a compressed response, and the DoH media type
	// is a binary DNS message, so ask the upstream not to compress it.
	dst.Header.Set("Accept-Encoding", "identity")

	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}

	body, err := io.ReadAll(req.Body)
	if err != nil {
		return fmt.Errorf("read request body: %w", errors.Join(err, req.Body.Close()))
	}

	if err := req.Body.Close(); err != nil {
		return fmt.Errorf("close request body: %w", err)
	}

	dst.SetBody(body)

	return nil
}

// toHTTPResponse translates a buffered fasthttp response into the net/http shape the
// resolver expects. The response body stays backed by the fasthttp response until the
// caller closes it.
func toHTTPResponse(req *http.Request, src *fasthttp.Response) *http.Response {
	header := make(http.Header, src.Header.Len())

	for key, value := range src.Header.All() {
		header.Add(string(key), string(value))
	}

	contentLength := int64(src.Header.ContentLength())

	return &http.Response{
		Status:        fasthttp.StatusMessage(src.StatusCode()),
		StatusCode:    src.StatusCode(),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          &responseBody{reader: bytes.NewReader(src.Body()), response: src},
		ContentLength: contentLength,
		Request:       req,
	}
}

// Read reads from the buffered fasthttp response body.
func (b *responseBody) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

// Close releases the buffered fasthttp response.
func (b *responseBody) Close() error {
	b.response.Reset()

	return nil
}
