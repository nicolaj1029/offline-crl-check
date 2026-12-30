package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"time"
)

const (
	maxCertificatePEM = 1 << 20
	maxCRLPEM         = 16 << 20
)

type receipt struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}

func main() {
	result := evaluate(os.Args[1:])
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(3)
	}
	switch result.Status {
	case "good":
		return
	case "revoked":
		os.Exit(2)
	default:
		os.Exit(3)
	}
}

func evaluate(args []string) receipt {
	flags := flag.NewFlagSet("offline-crl-check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	certPath := flags.String("certificate", "", "one target certificate in PEM")
	issuerPath := flags.String("issuer", "", "one explicitly trusted issuer certificate in PEM")
	issuerHash := flags.String("issuer-sha256", "", "authenticated issuer DER SHA-256")
	crlPath := flags.String("crl", "", "one complete issuer CRL in PEM")
	atText := flags.String("at", "", "evaluation time in UTC RFC 3339")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		*certPath == "" || *issuerPath == "" || *crlPath == "" {
		return receipt{"unknown", "usage"}
	}
	at, err := time.Parse(time.RFC3339, *atText)
	trustedDigest, digestErr := hex.DecodeString(*issuerHash)
	if err != nil || at.UTC().Format(time.RFC3339) != *atText || digestErr != nil || len(trustedDigest) != sha256.Size {
		return receipt{"unknown", "usage"}
	}
	certDER, err := readPEM(*certPath, "CERTIFICATE", maxCertificatePEM)
	if err != nil {
		return receipt{"unknown", "certificate_input"}
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return receipt{"unknown", "certificate_input"}
	}
	issuerDER, err := readPEM(*issuerPath, "CERTIFICATE", maxCertificatePEM)
	if err != nil {
		return receipt{"unknown", "issuer_input"}
	}
	observedDigest := sha256.Sum256(issuerDER)
	if !bytes.Equal(observedDigest[:], trustedDigest) {
		return receipt{"unknown", "issuer_pin"}
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return receipt{"unknown", "issuer_input"}
	}
	crlDER, err := readPEM(*crlPath, "X509 CRL", maxCRLPEM)
	if err != nil {
		return receipt{"unknown", "crl_input"}
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		return receipt{"unknown", "crl_input"}
	}
	status, reason := check(cert, issuer, crl, at)
	return receipt{status, reason}
}

func readPEM(path, kind string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, errors.New("input is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		return nil, errors.New("input changed while opening")
	}
	contents, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(contents)) != before.Size() || int64(len(contents)) > limit {
		return nil, errors.New("input changed or could not be read")
	}
	if !bytes.HasPrefix(contents, []byte("-----BEGIN "+kind+"-----")) ||
		bytes.Count(contents, []byte("-----BEGIN ")) != 1 || bytes.Count(contents, []byte("-----END ")) != 1 {
		return nil, errors.New("expected one PEM block")
	}
	block, rest := pem.Decode(contents)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid PEM block")
	}
	if _, ok := exactElement(block.Bytes, asn1.ClassUniversal, asn1.TagSequence, true); !ok {
		return nil, errors.New("expected one DER sequence")
	}
	return block.Bytes, nil
}
