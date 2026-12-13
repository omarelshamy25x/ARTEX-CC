package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// A host certificate for an IP address carries it as an IP SAN and has no DNS
// name; one for a host name carries that name as its only DNS SAN, as written.
func TestHostCertSANs(t *testing.T) {
	ca, err := loadCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.GetRootCA())
	for _, tc := range []struct {
		host string
		ips  []net.IP
		dns  []string
	}{
		{host: "10.0.0.5", ips: []net.IP{net.ParseIP("10.0.0.5")}},
		{host: "127.0.0.1", ips: []net.IP{net.ParseIP("127.0.0.1")}},
		{host: "::1", ips: []net.IP{net.IPv6loopback}},
		{host: "Target.Example", dns: []string{"Target.Example"}},
	} {
		t.Run(tc.host, func(t *testing.T) {
			c, err := ca.GetCert(tc.host)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(c.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(leaf.DNSNames, tc.dns) {
				t.Errorf("DNS SANs = %q, want %q", leaf.DNSNames, tc.dns)
			}
			if !slices.EqualFunc(leaf.IPAddresses, tc.ips, net.IP.Equal) {
				t.Errorf("IP SANs = %v, want %v", leaf.IPAddresses, tc.ips)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: tc.host, Roots: roots}); err != nil {
				t.Errorf("verify against the CA: %v", err)
			}
		})
	}
}

// tlsTarget serves "ok" over HTTPS on addr and returns its port, or "" when
// addr cannot be listened on.
func tlsTarget(t *testing.T, addr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return ""
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	s.Listener.Close()
	s.Listener = ln
	s.StartTLS()
	t.Cleanup(s.Close)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// proxyLeaf returns the leaf the proxy serves for host, connected the way a
// client reaching an IP literal does: it CONNECTs to host:port and starts TLS
// with the address as the server name, which Go leaves out of SNI. That missing
// SNI is what gave the leaf an empty DNS SAN and no IP SAN (#553).
func proxyLeaf(t *testing.T, proxyAddr, host, port string) *x509.Certificate {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// One deadline covers the CONNECT answer and the handshake, so a proxy that
	// accepts the connection and then stops talking fails the test instead of
	// hanging until the test timeout.
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort(host, port)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read the CONNECT answer for %s: %v", target, err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT %s answered %d, want 200", target, res.StatusCode)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake for %s: %v", target, err)
	}
	leaf := tc.ConnectionState().PeerCertificates[0]
	tc.Close()
	return leaf
}

// Clients that trust only the ARTEX CA reach an HTTPS target through the
// proxy by IP literal, for which a TLS client sends no SNI, as well as by name.
// The certificate the proxy serves is inspected before the client requests, so
// a regression shows what the leaf contains instead of only a TLS error.
func TestProxyInterceptsIPLiteralTargets(t *testing.T) {
	v4 := tlsTarget(t, "127.0.0.1:0")
	if v4 == "" {
		t.Fatal("cannot listen on 127.0.0.1")
	}
	targets := []string{"127.0.0.1:" + v4, "localhost:" + v4}
	if v6 := tlsTarget(t, "[::1]:0"); v6 != "" {
		targets = append(targets, "[::1]:"+v6)
	} else {
		t.Log("no IPv6 loopback: [::1] not tested")
	}

	tr := startProxy(t)
	caPEM, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("no certificate in the CA file")
	}
	proxyURL := &url.URL{Scheme: "http", Host: tr.Addr()}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		DisableKeepAlives: true,
	}}
	curl, _ := exec.LookPath("curl")

	for _, hostPort := range targets {
		target := "https://" + hostPort + "/"
		t.Run(hostPort+"/go", func(t *testing.T) {
			host, port, err := net.SplitHostPort(hostPort)
			if err != nil {
				t.Fatal(err)
			}
			if ip := net.ParseIP(host); ip != nil {
				leaf := proxyLeaf(t, tr.Addr(), host, port)
				if len(leaf.DNSNames) != 0 {
					t.Errorf("DNS SANs = %q, want none", leaf.DNSNames)
				}
				if !slices.EqualFunc(leaf.IPAddresses, []net.IP{ip}, net.IP.Equal) {
					t.Errorf("IP SANs = %v, want [%v]", leaf.IPAddresses, ip)
				}
			}
			res, err := client.Get(target)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != http.StatusOK || string(body) != "ok" {
				t.Fatalf("status %d, body %q", res.StatusCode, body)
			}
		})
		t.Run(hostPort+"/curl", func(t *testing.T) {
			if curl == "" {
				t.Skip("curl not installed")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, curl, "-q", "--silent", "--show-error", "--fail", "--globoff",
				"--proxy", proxyURL.String(), "--noproxy", "", "--cacert", tr.CACertPath(), target)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != "ok" {
				t.Fatalf("curl: %v: %s", err, out)
			}
		})
	}
}
