package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSyntheticOpenSSLCrossCheck(t *testing.T) {
	openssl := os.Getenv("CRL_CHECK_OPENSSL")
	config := os.Getenv("CRL_CHECK_OPENSSL_CONF")
	if openssl == "" && config == "" {
		t.Skip("requires an independently authenticated OpenSSL executable and config")
	}
	if !filepath.IsAbs(openssl) || !filepath.IsAbs(config) {
		t.Fatal("cross-check requires absolute executable and config paths")
	}
	fixture := syntheticFixture(t)
	revoked := syntheticList(t, fixture, func(list *x509.RevocationList) {
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber: fixture.cert.SerialNumber, RevocationTime: fixture.at.Add(-48 * time.Hour),
		}}
	})
	dir := t.TempDir()
	cert := writeSyntheticPEM(t, dir, "target.pem", "CERTIFICATE", fixture.cert.Raw)
	issuer := writeSyntheticPEM(t, dir, "issuer.pem", "CERTIFICATE", fixture.issuer.Raw)
	for _, candidate := range []struct {
		name string
		list *x509.RevocationList
	}{
		{"good", fixture.crl}, {"revoked", revoked},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			list := writeSyntheticPEM(t, dir, candidate.name+".pem", "X509 CRL", candidate.list.Raw)
			status, _ := check(fixture.cert, fixture.issuer, candidate.list, fixture.at)
			if status != candidate.name {
				t.Fatal("checker result differs from the synthetic expectation")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, openssl, "verify", "-trusted", issuer,
				"-no-CAfile", "-no-CApath", "-no-CAstore", "-CRLfile", list,
				"-crl_check", "-attime", strconv.FormatInt(fixture.at.Unix(), 10), cert)
			command.Dir = dir
			command.Env = []string{"LC_ALL=C", "OPENSSL_CONF=" + config}
			command.WaitDelay = time.Second
			var output crossCheckOutput
			command.Stdout, command.Stderr = &output, &output
			err := command.Run()
			if ctx.Err() != nil {
				t.Fatal("OpenSSL cross-check deadline")
			}
			if candidate.name == "good" {
				if err != nil || strings.TrimSpace(output.buffer.String()) != cert+": OK" {
					t.Fatal("OpenSSL did not confirm the synthetic positive case")
				}
				return
			}
			var exit *exec.ExitError
			if output.overflow || !errors.As(err, &exit) || exit.ExitCode() != 2 ||
				!strings.Contains(output.buffer.String(), "error 23 at 0 depth lookup: certificate revoked") {
				t.Fatal("OpenSSL did not return the expected synthetic revocation verdict")
			}
		})
	}
}

type crossCheckOutput struct {
	buffer   bytes.Buffer
	overflow bool
}

func (output *crossCheckOutput) Write(p []byte) (int, error) {
	if len(p) > 16384-output.buffer.Len() {
		output.overflow = true
		return 0, errors.New("synthetic cross-check output limit")
	}
	return output.buffer.Write(p)
}

func writeSyntheticPEM(t *testing.T, dir, name, kind string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	contents := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal("could not write synthetic test input")
	}
	return path
}
