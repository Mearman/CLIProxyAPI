package claudeintercept

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// CAFile is the certificate an intercepted client must trust, for example through NODE_EXTRA_CA_CERTS.
	CAFile    = "ca.pem"
	caKeyFile = "ca.key"
	caLife    = 2 * 365 * 24 * time.Hour
	leafLife  = 90 * 24 * time.Hour
)

// everyAddress excludes all IP names, which the DNS constraint does not cover.
var everyAddress = []*net.IPNet{
	{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
	{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
}

// loadCA reads the certificate authority in dir, creating it when absent. The key is readable by its owner only.
func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPath, keyPath := filepath.Join(dir, CAFile), filepath.Join(dir, caKeyFile)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if errors.Is(err, fs.ErrNotExist) {
		if err = createCA(dir, certPath, keyPath); err != nil {
			return nil, nil, err
		}
		pair, err = tls.LoadX509KeyPair(certPath, keyPath)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("load interception CA: %w", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load interception CA key: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, nil, fmt.Errorf("interception CA key %s is readable by others", keyPath)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parse interception CA: %w", err)
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("interception CA key is not ECDSA")
	}
	// Only a CA confined as createCA confines it is used, so pointing the directory at some other root cannot turn it
	// into the interception CA.
	if !cert.IsCA || !cert.MaxPathLenZero || len(cert.ExcludedIPRanges) != len(everyAddress) || len(cert.PermittedDNSDomains) != 1 || cert.PermittedDNSDomains[0] != interceptHost {
		return nil, nil, fmt.Errorf("the certificate in %s is not an interception CA; remove it and its key to create one", dir)
	}
	if time.Now().After(cert.NotAfter) {
		return nil, nil, fmt.Errorf("the interception CA in %s has expired; remove it and its key to create one", dir)
	}
	return cert, key, nil
}

func createCA(dir, certPath, keyPath string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create interception CA directory: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	// The name constraint limits what a stolen key can impersonate to the intercepted host.
	template := &x509.Certificate{
		Subject:                     pkix.Name{CommonName: "CLIProxyAPI interception CA"},
		NotAfter:                    time.Now().Add(caLife),
		IsCA:                        true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomains:         []string{interceptHost},
		PermittedDNSDomainsCritical: true,
		ExcludedIPRanges:            everyAddress,
		BasicConstraintsValid:       true,
	}
	der, err := sign(template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return fmt.Errorf("write interception CA key: %w", err)
	}
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return fmt.Errorf("write interception CA: %w", err)
	}
	return nil
}

func sign(template, parent *x509.Certificate, public *ecdsa.PublicKey, key *ecdsa.PrivateKey) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	template.SerialNumber = serial
	template.NotBefore = time.Now().Add(-time.Hour)
	return x509.CreateCertificate(rand.Reader, template, parent, public, key)
}

// leafSource mints the certificate for the intercepted host and renews it before it expires, so a long-running
// server never presents a stale one. No leaf outlives its CA.
type leafSource struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	mu    sync.Mutex
	leaf  *tls.Certificate
	until time.Time
}

func (s *leafSource) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.leaf != nil && time.Until(s.until) > leafLife/4 {
		return s.leaf, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	until := time.Now().Add(leafLife)
	if until.After(s.ca.NotAfter) {
		until = s.ca.NotAfter
	}
	der, err := sign(&x509.Certificate{
		Subject:     pkix.Name{CommonName: interceptHost},
		DNSNames:    []string{interceptHost},
		NotAfter:    until,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, s.ca, &key.PublicKey, s.caKey)
	if err != nil {
		return nil, err
	}
	s.leaf, s.until = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, until
	return s.leaf, nil
}
