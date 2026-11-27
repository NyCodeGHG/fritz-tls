package bundle

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"slices"

	"github.com/go-acme/lego/v5/certcrypto"
)

type Bundle struct {
	Leaf *x509.Certificate
	PEM  []byte
}

func Parse(pemData []byte) (*Bundle, error) {
	pair, err := tls.X509KeyPair(pemData, pemData)
	if err != nil {
		return nil, err
	}

	if _, ok := pair.PrivateKey.(*rsa.PrivateKey); !ok {
		return nil, fmt.Errorf("FRITZ!Box only supports RSA keys, got %T", pair.PrivateKey)
	}

	out := certcrypto.PEMEncode(pair.PrivateKey)
	for _, der := range pair.Certificate {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}

	return &Bundle{Leaf: pair.Leaf, PEM: out}, nil
}

func Load(fullchain, key, bundlePath string) (*Bundle, error) {
	if bundlePath != "" {
		data, err := os.ReadFile(bundlePath)
		if err != nil {
			return nil, fmt.Errorf("reading bundle: %w", err)
		}
		return Parse(data)
	}

	keyData, err := os.ReadFile(key)
	if err != nil {
		return nil, fmt.Errorf("reading private key: %w", err)
	}
	chainData, err := os.ReadFile(fullchain)
	if err != nil {
		return nil, fmt.Errorf("reading fullchain: %w", err)
	}

	return Parse(slices.Concat(keyData, []byte("\n"), chainData))
}
