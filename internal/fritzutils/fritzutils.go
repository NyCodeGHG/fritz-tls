package fritzutils

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/howeyc/gopass"
	"github.com/mattn/go-shellwords"
)

func GetPasswdFromStdin() string {
	pass, err := gopass.GetPasswdMasked()

	if err != nil {
		log.Fatal(err)
	}

	return string(pass)
}

func GetPasswdFromFile(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)

	if err != nil {
		log.Fatal(err)
	}
	pass := strings.TrimSpace(string(data))

	return pass
}

func GetPasswdFromCommand(command string) string {
	if command == "" {
		return ""
	}

	args, err := shellwords.Parse(command)
	if err != nil {
		log.Fatal(err)
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stderr = os.Stderr

	output, err := cmd.Output()
	if err != nil {
		log.Fatal(err)
	}

	return strings.TrimSpace(string(output))
}

func ReaderFromFile(path string) io.Reader {
	reader, err := os.OpenFile(path, os.O_RDONLY, 0600)
	if err != nil {
		log.Fatal(err)
	}

	return reader
}

type Served struct {
	Leaf        *x509.Certificate
	Chain       []*x509.Certificate
	VerifyError error
}

func (s *Served) Expiry() time.Time {
	if s.Chain == nil {
		return s.Leaf.NotAfter
	}

	expiry := s.Chain[0].NotAfter
	for _, c := range s.Chain[1:] {
		if c.NotAfter.Before(expiry) {
			expiry = c.NotAfter
		}
	}
	return expiry
}

func FetchServedCert(ctx context.Context, addr, domain string, timeout time.Duration, pool *x509.CertPool) (*Served, error) {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    &tls.Config{ServerName: domain, RootCAs: pool},
	}
	conn, err := d.DialContext(ctx, "tcp", addr)

	if e, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return &Served{Leaf: e.UnverifiedCertificates[0], VerifyError: e}, nil
	}

	if err != nil {
		return nil, err
	}

	defer conn.Close() // nolint: errcheck

	chain := conn.(*tls.Conn).ConnectionState().VerifiedChains[0]
	return &Served{Leaf: chain[0], Chain: chain}, nil
}
