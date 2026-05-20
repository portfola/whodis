package whodis

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// TLSInfo describes the certificate served on port 443.
type TLSInfo struct {
	Served      bool
	Issuer      string
	Subject     string
	NotBefore   time.Time
	NotAfter    time.Time
	DNSNames    []string
	VerifyError string // set if the cert failed normal verification
}

func gatherTLS(r *Report) {
	dialer := &net.Dialer{Timeout: 12 * time.Second}

	// First attempt: a verified handshake.
	conn, err := tls.DialWithDialer(dialer, "tcp", r.Host+":443",
		&tls.Config{ServerName: r.Host})
	verifyErr := ""
	if err != nil {
		verifyErr = err.Error()
		// Retry without verification so we can still report cert metadata.
		conn, err = tls.DialWithDialer(dialer, "tcp", r.Host+":443",
			&tls.Config{ServerName: r.Host, InsecureSkipVerify: true})
		if err != nil {
			r.fail("TLS", fmt.Errorf("connecting to :443: %w", err))
			return
		}
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		r.fail("TLS", fmt.Errorf("no certificate presented"))
		return
	}
	leaf := certs[0]
	r.TLS = TLSInfo{
		Served:      true,
		Issuer:      leaf.Issuer.String(),
		Subject:     leaf.Subject.String(),
		NotBefore:   leaf.NotBefore,
		NotAfter:    leaf.NotAfter,
		DNSNames:    leaf.DNSNames,
		VerifyError: strings.TrimSpace(verifyErr),
	}
}
