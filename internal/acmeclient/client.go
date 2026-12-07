package acmeclient

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/providers/dns/manual"
	"github.com/go-acme/lego/v5/registration"
	"github.com/tisba/fritz-tls/internal/bundle"
	"github.com/tisba/fritz-tls/internal/fileutil"
)

type Options struct {
	DirURL, Email, AccountStoragePath string
	DNSProvider, DNSResolver          string
	ACMEProfile                       string
	DisableANS, DisableRNS            bool
}

type Client struct {
	user     *acmeUser
	client   *lego.Client
	freshKey bool
	options  Options
}

type acmeUser struct {
	Email        string
	Registration *acme.ExtendedAccount
	key          crypto.Signer
}

func (u acmeUser) GetEmail() string {
	return u.Email
}

func (u acmeUser) GetRegistration() *acme.ExtendedAccount {
	return u.Registration
}

func (u acmeUser) GetPrivateKey() crypto.Signer {
	return u.key
}

func calculateAccountFilePath(caDirURL, storagePath string) string {
	hash := crypto.SHA256.New()
	hash.Write([]byte(caDirURL))
	result := hash.Sum(nil)
	return filepath.Join(storagePath, fmt.Sprintf("%x.key", result))
}

func loadAccountKey(caDirURL, storagePath string) (crypto.Signer, error) {
	data, err := os.ReadFile(calculateAccountFilePath(caDirURL, storagePath))
	if err != nil {
		return nil, err
	}
	return certcrypto.ParsePEMPrivateKey(data)
}

func generateAccountKey() (crypto.Signer, error) {
	return certcrypto.GeneratePrivateKey(certcrypto.EC256)
}

func New(ctx context.Context, options Options) (*Client, error) {
	var accountKey crypto.Signer
	var err error
	freshKey := false
	if options.AccountStoragePath != "" {
		accountKey, err = loadAccountKey(options.DirURL, options.AccountStoragePath)
		if errors.Is(err, fs.ErrNotExist) {
			freshKey = true
			accountKey, err = generateAccountKey()
		}
	} else {
		freshKey = true
		accountKey, err = generateAccountKey()
	}
	if err != nil {
		return nil, err
	}

	user := &acmeUser{
		Email: options.Email,
		key:   accountKey,
	}

	config := lego.NewConfig(user)
	config.CADirURL = options.DirURL

	client, err := lego.NewClient(config)
	if err != nil {
		return nil, err
	}

	return &Client{
		user,
		client,
		freshKey,
		options,
	}, nil
}

func (c *Client) RenewalInfo(ctx context.Context, leaf *x509.Certificate) (*certificate.RenewalInfo, error) {
	return c.client.Certificate.GetRenewalInfo(ctx, leaf)
}

func (c *Client) ensureAccount(ctx context.Context) error {
	if c.user.Registration != nil {
		return nil
	}

	if !c.freshKey {
		account, err := c.client.Registration.ResolveAccountByKey(ctx)
		if err == nil {
			c.user.Registration = account
			return nil
		}
		if pd, ok := errors.AsType[*acme.ProblemDetails](err); !ok || pd.Type != acme.AccountDoesNotExistErrorType {
			return err
		}
	}
	account, err := c.client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return err
	}
	c.user.Registration = account
	if c.freshKey && c.options.AccountStoragePath != "" {
		if err := os.MkdirAll(c.options.AccountStoragePath, 0o700); err != nil {
			return err
		}
		if err := fileutil.WriteAtomic(calculateAccountFilePath(c.options.DirURL, c.options.AccountStoragePath), certcrypto.PEMEncode(c.user.key), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) Obtain(ctx context.Context, domain, replaces string) (*bundle.Bundle, error) {
	if err := c.ensureAccount(ctx); err != nil {
		return nil, err
	}

	request := certificate.ObtainRequest{
		Domains:        []string{domain},
		Bundle:         true,
		KeyType:        "RSA3072",
		ReplacesCertID: replaces,
		Profile:        c.options.ACMEProfile,
	}

	var provider challenge.Provider
	var err error
	switch c.options.DNSProvider {
	case "manual":
		provider, err = manual.NewDNSProvider()
	default:
		provider, err = dns.NewDNSChallengeProviderByName(c.options.DNSProvider)
	}

	if err != nil {
		return nil, err
	}

	if c.options.DNSResolver != "" {
		opts := &dns01.Options{
			RecursiveNameservers: []string{c.options.DNSResolver},
		}
		dns01.SetDefaultClient(dns01.NewClient(opts))
	}

	err = c.client.Challenge.SetDNS01Provider(
		detachedCleanup{provider},
		dns01.CondOptions(c.options.DisableANS, dns01.DisableAuthoritativeNssPropagationRequirement()),
		dns01.CondOptions(c.options.DisableRNS, dns01.DisableRecursiveNSsPropagationRequirement()),
	)
	if err != nil {
		return nil, err
	}

	res, err := c.client.Certificate.Obtain(ctx, request)
	if err != nil {
		return nil, err
	}

	return bundle.Parse(slices.Concat(res.PrivateKey, res.Certificate))
}
