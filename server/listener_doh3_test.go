package server

import (
	"crypto/tls"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// GHSA-mx7p-r4hr-m2jx: the DoH3 listener holds at most the plan's
// connections. One past the bound is closed with H3_EXCESSIVE_LOAD, and
// a connection that closes gives its place back.
func TestDoH3ConnectionCap(t *testing.T) {
	certs := &fakeCerts{cfg: minimalTLSConfig(t)}
	httpOK := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	addr := serveListener(t, newDOH3Listener([]string{"127.0.0.1:0"}, httpOK, certs, resourcePlan{doh3Conns: 1}))[0]

	insecure := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // loopback test server
	get := func(rt *http3.Transport) error {
		c := &http.Client{Transport: rt, Timeout: 3 * time.Second}
		resp, err := c.Get("https://" + addr + "/")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		return nil
	}

	first := &http3.Transport{TLSClientConfig: insecure}
	if err := get(first); err != nil {
		t.Fatalf("first connection: %v", err)
	}

	second := &http3.Transport{TLSClientConfig: insecure}
	defer second.Close()
	// Closed before the handshake is confirmed, the code travels as the
	// transport's APPLICATION_ERROR (RFC 9000 §10.2.3); after, as itself.
	err := get(second)
	var appErr *quic.ApplicationError
	var transportErr *quic.TransportError
	switch {
	case errors.As(err, &appErr) && appErr.ErrorCode == quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad):
	case errors.As(err, &transportErr) && transportErr.ErrorCode == quic.ApplicationErrorErrorCode:
	default:
		t.Fatalf("second connection: got %v, want it closed with H3_EXCESSIVE_LOAD", err)
	}

	_ = first.Close()
	for deadline := time.Now().Add(3 * time.Second); ; {
		third := &http3.Transport{TLSClientConfig: insecure}
		err := get(third)
		_ = third.Close()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a closed connection did not give its place back: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
