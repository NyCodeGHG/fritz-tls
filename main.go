package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/tisba/fritz-tls/internal/acmeclient"
	"github.com/tisba/fritz-tls/internal/bundle"
	"github.com/tisba/fritz-tls/internal/fileutil"
	"github.com/tisba/fritz-tls/internal/fritzbox"
	"github.com/tisba/fritz-tls/internal/fritzutils"
)

var (
	version string
	date    string
	commit  string
)

type configOptions struct {
	authcheck bool

	host              string
	user              string
	adminPassword     string
	adminPasswordFile string
	adminPasswordCmd  string
	insecure          bool
	verificationURL   *url.URL
	caRoots           *x509.CertPool

	fullchain  string
	privatekey string
	bundle     string

	useAcme            bool
	acmeServer         string
	acmeProfile        string
	saveCert           bool
	domain             string
	email              string
	dnsProviderName    string
	dnsResolver        string
	forceRenew         bool
	timeout            time.Duration
	accountStoragePath string

	dnsDisableRNS, dnsDisableANS bool

	version bool
}

func main() {
	config := setupConfiguration()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	finished := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			// Restore default signal handling so a second Ctrl+C kills immediately,
			// lego's DNS propagation wait does not react to context cancellation.
			stop()
			log.Print("Interrupted, cleaning up; press Ctrl+C again to abort")
		case <-finished:
		}
	}()

	err := run(ctx, config)
	close(finished)
	stop()
	if err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, config configOptions) error {
	if config.authcheck {
		return checkAuth(config)
	}

	b, err := certificateToDeploy(ctx, config)
	if err != nil || b == nil {
		return err
	}

	return deploy(ctx, config, b)
}

func checkAuth(config configOptions) error {
	setupAdminPassword(&config)
	fritz := &fritzbox.FritzBox{
		Host:            config.host,
		User:            config.user,
		Insecure:        config.insecure,
		Domain:          config.domain,
		VerificationURL: config.verificationURL,
	}

	// Login into FRITZ!box
	err := fritz.PerformLogin(config.adminPassword)
	if err != nil {
		return err
	}

	log.Println("Login successful!")

	sessionOk, err := fritz.CheckSession()
	if err != nil {
		return err
	}
	if !sessionOk {
		return errors.New("login did work, but could not verify session")
	}
	return nil
}

func certificateToDeploy(ctx context.Context, config configOptions) (*bundle.Bundle, error) {
	if !config.useAcme {
		return bundle.Load(config.fullchain, config.privatekey, config.bundle)
	}

	served, err := fritzutils.FetchServedCert(ctx, dialAddr(config.verificationURL), config.domain, config.timeout, config.caRoots)
	if err != nil {
		return nil, err
	}

	client, err := acmeclient.New(ctx, acmeclient.Options{
		DirURL:             config.acmeServer,
		Email:              config.email,
		AccountStoragePath: config.accountStoragePath,
		DNSProvider:        config.dnsProviderName,
		DNSResolver:        config.dnsResolver,
		ACMEProfile:        config.acmeProfile,
		DisableRNS:         config.dnsDisableRNS,
		DisableANS:         config.dnsDisableANS,
	})
	if err != nil {
		return nil, err
	}

	d := decideRenewal(ctx, client, served, config.forceRenew)

	log.Print(d.Reason)

	if !d.Renew {
		return nil, nil
	}

	b, err := client.Obtain(ctx, config.domain, d.Replaces)
	if e, ok := errors.AsType[*acme.AlreadyReplacedError](err); ok && d.Replaces != "" {
		log.Printf("CA reports the previous certificate as already replaced (%v), retrying without replaces", e)
		b, err = client.Obtain(ctx, config.domain, "")
	}
	if err != nil {
		return nil, err
	}

	if err := b.Leaf.VerifyHostname(config.domain); err != nil {
		return nil, fmt.Errorf("new certificate does not match %s: %w", config.domain, err)
	}
	log.Printf("New certificate expires at %s", b.Leaf.NotAfter)

	if config.saveCert {
		if err := fileutil.WriteAtomic(fmt.Sprintf("%s.pem", config.domain), b.PEM, 0o600); err != nil {
			return nil, err
		}
	}

	return b, nil
}

func dialAddr(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), "443")
}

type decision struct {
	Renew    bool
	Reason   string
	Replaces string
}

func decideRenewal(ctx context.Context, client *acmeclient.Client, served *fritzutils.Served, forceRenew bool) decision {
	if forceRenew {
		return decision{
			Renew:    true,
			Reason:   "Renewing because --force-renew was used",
			Replaces: "",
		}
	}

	if served.VerifyError != nil {
		return decision{
			Renew:    true,
			Reason:   fmt.Sprintf("Renewing because certificate couldn't be verified: %v", served.VerifyError),
			Replaces: "",
		}
	}

	leaf := served.Leaf
	info, err := client.RenewalInfo(ctx, leaf)
	if err != nil {

		lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
		remaining := time.Until(leaf.NotAfter)
		renew := remaining < lifetime/3
		reason := ""

		if renew {
			reason = fmt.Sprintf("ACME renewal information couldn't be retrieved: %v; Renewing because certificate expires in less than a third of its lifetime.", err)
		} else {
			reason = fmt.Sprintf("ACME renewal information couldn't be retrieved: %v; Certificate is still valid for more than a third of its lifetime.", err)
		}

		return decision{
			Renew:    renew,
			Reason:   reason,
			Replaces: "",
		}
	}
	replaces, _ := api.MakeARICertID(served.Leaf)
	if info.ShouldRenewAt(time.Now(), 0) != nil {
		reason := "ACME renewal information advised renewing."
		if info.ExplanationURL != "" {
			reason = fmt.Sprintf("%s; The CA provided the following explanation URL: %s", reason, info.ExplanationURL)
		}
		return decision{
			Renew:    true,
			Reason:   reason,
			Replaces: replaces,
		}
	} else {
		reason := fmt.Sprintf("Certificate is still valid until %s. ARI window starts at %s.", served.Expiry(), info.SuggestedWindow.Start)
		return decision{
			Renew:    false,
			Reason:   reason,
			Replaces: replaces,
		}
	}
}

func deploy(ctx context.Context, config configOptions, b *bundle.Bundle) error {
	setupAdminPassword(&config)

	fritz := &fritzbox.FritzBox{
		Host:            config.host,
		User:            config.user,
		Insecure:        config.insecure,
		Domain:          config.domain,
		VerificationURL: config.verificationURL,
	}

	// Login into FRITZ!box
	err := fritz.PerformLogin(config.adminPassword)
	if err != nil {
		return err
	}
	log.Println("Login successful!")

	ok, response, err := fritz.UploadCertificate(bytes.NewReader(b.PEM))
	if err != nil {
		return err
	}

	if !ok {
		return fmt.Errorf("FRITZ!Box rejected the certificate: %s", response)
	}

	log.Println("TLS certificate upload successful!")

	err = verifyCertificate(ctx, config, b.Leaf)
	if err != nil {
		return err
	}
	log.Println("TLS certificate successfully verified!")
	return nil
}

func verifyCertificate(ctx context.Context, config configOptions, cert *x509.Certificate) error {
	var lastErr error
	for attempt := range 5 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
		}
		served, err := fritzutils.FetchServedCert(ctx, dialAddr(config.verificationURL), config.domain, config.timeout, config.caRoots)
		switch {
		case err != nil:
			lastErr = err
		case served.VerifyError != nil:
			lastErr = fmt.Errorf("served certificate does not verify: %w", served.VerifyError)
		case !served.Leaf.Equal(cert):
			lastErr = fmt.Errorf("FRITZ!Box serves serial %s (expires %s), expected %s",
				served.Leaf.SerialNumber, served.Leaf.NotAfter, cert.SerialNumber)
		default:
			return nil
		}
	}
	return lastErr
}

func setupConfiguration() (config configOptions) {
	var manualCert bool
	var verificationHost string
	var caRootsPath string

	flag.StringVar(&config.host, "host", "http://fritz.box", "FRITZ!Box host")
	flag.StringVar(&config.adminPassword, "password", "", "FRITZ!Box admin password")
	flag.StringVar(&config.adminPasswordFile, "password-file", "", "File containing FRITZ!Box admin password")
	flag.StringVar(&config.adminPasswordCmd, "password-command", "", "Command to obtain FRITZ!Box admin password")
	flag.BoolVar(&config.insecure, "insecure", false, "If host is https:// allow insecure/invalid TLS certificates")
	flag.DurationVar(&config.timeout, "timeout", 10*time.Second, "Timeout for fetching the certificate from the FRITZ!Box")
	flag.StringVar(&caRootsPath, "ca-roots", "", "Custom CA Roots bundle, e.g. when using Let's Encrypt staging")

	flag.BoolVar(&manualCert, "manual", false, "Provide certificate manually")

	flag.BoolVar(&config.authcheck, "authcheck", false, "Only check if credentials are valid")

	// ACME-mode
	flag.StringVar(&config.acmeServer, "acme-server", "https://acme-v02.api.letsencrypt.org/directory", "Server URL of ACME")
	flag.StringVar(&config.acmeProfile, "acme-profile", "", "ACME Profile to use")
	flag.StringVar(&config.dnsProviderName, "dns-provider", "manual", "name of DNS provider to use")
	flag.BoolVar(&config.saveCert, "save", false, "Save requested certificate and private key to disk")
	flag.StringVar(&config.domain, "domain", "", "Desired FQDN of your FRITZ!Box")
	flag.StringVar(&config.email, "email", "", "Mail address to use for registration at Let's Encrypt")
	flag.StringVar(&config.dnsResolver, "dns-resolver", "", "Resolver to use for recursive DNS queries, supported format: host:port; defaults to system resolver")
	flag.StringVar(&verificationHost, "verification-url", "", "URL to use for certificate validation (defaults to 'host')")
	flag.BoolVar(&config.forceRenew, "force-renew", false, "Forces renewal even if current certificate is still valid for more than a third of its lifetime")
	flag.StringVar(&config.accountStoragePath, "account-storage-path", "", "Path to store persistent account keys")
	flag.BoolVar(&config.dnsDisableANS, "dns-propagation-disable-ans", false, "Skip the TXT record check against the zone's authoritative nameservers")
	flag.BoolVar(&config.dnsDisableRNS, "dns-propagation-disable-rns", false, "Skip the TXT record check against recursive nameservers (system resolver or --dns-resolver)")

	// manual mode
	flag.StringVar(&config.fullchain, "fullchain", "", "path to full certificate chain")
	flag.StringVar(&config.privatekey, "key", "", "path to private key")
	flag.StringVar(&config.bundle, "bundle", "", "path to certificate-private bundle")

	flag.BoolVar(&config.version, "version", false, "Print version and exit")

	flag.Parse()

	config.useAcme = !manualCert

	url, err := url.Parse(config.host)
	if err != nil {
		log.Fatal(err)
	}

	if config.version {
		if version != "" {
			fmt.Printf("fritz-tls %s (%s, %s)\n", version, date, commit)
		} else {
			fmt.Println("fritz-tls 0.0.0-dev")
		}

		os.Exit(0)
	}

	if config.useAcme {
		if config.acmeServer == "" {
			log.Fatal("--acme-server is required without --manual!")
		}

		if config.domain == "" {
			if url.Hostname() != "fritz.box" {
				config.domain = url.Hostname()
			} else {
				log.Fatal("--domain is required without --manual!")
			}
		}

		if config.bundle != "" {
			log.Fatal("--bundle, --fullchain and --key only work with --manual!")
		}
	} else {
		if config.bundle == "" && (config.fullchain == "" || config.privatekey == "") {
			log.Fatal("--fullchain and --key are both required, unless --bundle is used!")
		}
	}

	config.user = url.User.Username()
	url.User = nil
	config.host = url.String()

	if verificationHost == "" {
		verificationHost = config.host

		config.verificationURL, err = url.Parse(config.host)
		if err != nil {
			log.Fatal(err)
		}

		if config.verificationURL.Scheme == "http" {
			config.verificationURL.Scheme = "https"
		}
	} else {
		config.verificationURL, err = url.Parse(verificationHost)
		if err != nil {
			log.Fatal(err)
		}

		if config.verificationURL.Scheme == "http" {
			config.verificationURL.Scheme = "https"
		}
	}

	config.caRoots, err = rootPool(caRootsPath)
	if err != nil {
		log.Fatal(err)
	}

	return config
}

func rootPool(path string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if path == "" {
		return pool, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading CA roots: %w", err)
	}
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no certificates found in %s", path)
	}
	return pool, nil
}

func setupAdminPassword(config *configOptions) {
	if config.adminPassword == "" {
		config.adminPassword = os.Getenv("FRITZTLS_ADMIN_PASS")
	}

	// password from file?
	if config.adminPassword == "" {
		if config.adminPasswordFile == "" {
			config.adminPasswordFile = os.Getenv("FRITZTLS_ADMIN_PASS_FILE")
		}

		config.adminPassword = fritzutils.GetPasswdFromFile(config.adminPasswordFile)
	}

	// password from command?
	if config.adminPassword == "" {
		if config.adminPasswordCmd == "" {
			config.adminPasswordCmd = os.Getenv("FRITZTLS_ADMIN_PASS_COMMAND")
		}

		config.adminPassword = fritzutils.GetPasswdFromCommand(config.adminPasswordCmd)
	}

	// ask for password
	if config.adminPassword == "" {
		if config.user != "" {
			fmt.Printf("FRITZ!Box Admin Password for %s as %s (will be masked): ", config.host, config.user)
		} else {
			fmt.Printf("FRITZ!Box Admin Password for %s (will be masked): ", config.host)
		}

		config.adminPassword = fritzutils.GetPasswdFromStdin()
	}

	// now we must have a password set, or we have to give up
	if config.adminPassword == "" {
		log.Fatal("FRITZ!Box admin password required!")
	}
}
