package config

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestBuildServerTLSConfig_HandshakeOverPipe(t *testing.T) {
	srvTLS, err := BuildServerTLSConfig("", "")
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}
	if srvTLS.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected MinVersion >= TLS 1.2, got %d", srvTLS.MinVersion)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	errCh := make(chan error, 2)
	go func() {
		sc := tls.Server(c1, srvTLS)
		errCh <- sc.Handshake()
	}()
	go func() {
		cc := tls.Client(c2, &tls.Config{
			InsecureSkipVerify: true, // self-signed ephemeral cert test
			MinVersion:         tls.VersionTLS12,
		})
		errCh <- cc.Handshake()
	}()

	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("TLS handshake failed: %v", err)
		}
	}
}
