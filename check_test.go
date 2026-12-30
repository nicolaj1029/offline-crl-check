package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// These seeds, names, serials and dates describe test data only. No external
// certificate, CRL, trust store, clock, file, network endpoint or process is used.
// Fixture signatures are deterministic Ed25519; the reader deliberately fails
// if a future API attempts to obtain randomness while constructing a fixture.
type syntheticNoRandomness struct{}

func (syntheticNoRandomness) Read([]byte) (int, error) {
	panic("synthetic fixture unexpectedly requested randomness")
}

type syntheticCRLFixture struct {
	at     time.Time
	issuer *x509.Certificate
	key    ed25519.PrivateKey
	cert   *x509.Certificate
	crl    *x509.RevocationList
}

var (
	testOIDAuthorityKeyID    = asn1.ObjectIdentifier{2, 5, 29, 35}
	testOIDCRLPoints         = asn1.ObjectIdentifier{2, 5, 29, 31}
	testOIDDeltaCRL          = asn1.ObjectIdentifier{2, 5, 29, 27}
	testOIDIssuingPoint      = asn1.ObjectIdentifier{2, 5, 29, 28}
	testOIDCertificateIssuer = asn1.ObjectIdentifier{2, 5, 29, 29}
	testOIDUnknownCritical   = asn1.ObjectIdentifier{1, 2, 3, 4, 99}
)

func syntheticKey(marker byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = marker + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func syntheticFixture(t *testing.T) syntheticCRLFixture {
	t.Helper()
	at := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	key := syntheticKey(17)
	issuer := syntheticIssuer(t, key, "offline-crl-check synthetic root", nil)
	cert := syntheticLeaf(t, issuer, key, nil)
	f := syntheticCRLFixture{at: at, issuer: issuer, key: key, cert: cert}
	f.crl = syntheticList(t, f, nil)
	return f
}

func syntheticIssuer(t *testing.T, key ed25519.PrivateKey, name string, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"synthetic fixtures only"}},
		NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm:    x509.PureEd25519,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{0x53, 0x59, 0x4e, 0x54, 0x48, 0x45, 0x54, 0x49, 0x43, 0x01},
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateCertificate(syntheticNoRandomness{}, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("construct synthetic issuer: %v", err)
	}
	return syntheticParseCert(t, der)
}

func syntheticLeaf(t *testing.T, issuer *x509.Certificate, key ed25519.PrivateKey, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "offline-crl-check synthetic leaf"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm:    x509.PureEd25519,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateCertificate(syntheticNoRandomness{}, template, issuer, syntheticKey(73).Public(), key)
	if err != nil {
		t.Fatalf("construct synthetic leaf: %v", err)
	}
	return syntheticParseCert(t, der)
}

func syntheticList(t *testing.T, f syntheticCRLFixture, edit func(*x509.RevocationList)) *x509.RevocationList {
	t.Helper()
	template := &x509.RevocationList{
		SignatureAlgorithm: x509.PureEd25519,
		Number:             big.NewInt(7),
		ThisUpdate:         f.at.Add(-24 * time.Hour),
		NextUpdate:         f.at.Add(24 * time.Hour),
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateRevocationList(syntheticNoRandomness{}, template, f.issuer, f.key)
	if err != nil {
		t.Fatalf("construct synthetic CRL: %v", err)
	}
	return syntheticParseList(t, der)
}

func syntheticParseCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse synthetic certificate: %v", err)
	}
	return cert
}

func syntheticParseList(t *testing.T, der []byte) *x509.RevocationList {
	t.Helper()
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("parse synthetic CRL: %v", err)
	}
	return list
}

func syntheticDER(t *testing.T, value interface{}) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatalf("encode synthetic ASN.1: %v", err)
	}
	return der
}

func syntheticSequence(t *testing.T, contents []byte) []byte {
	t.Helper()
	return syntheticDER(t, asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: contents})
}

func syntheticAKI(t *testing.T, keyID []byte) []byte {
	t.Helper()
	key := syntheticDER(t, asn1.RawValue{Class: 2, Tag: 0, Bytes: keyID})
	return syntheticSequence(t, key)
}

// DistributionPoint with a fullName URI and an optional reason partition or
// cRLIssuer. These are signed into a real synthetic certificate, not added by
// changing the fields of an already-parsed certificate.
func syntheticPoint(t *testing.T, withReasons, withIssuer bool) []byte {
	t.Helper()
	uri := syntheticDER(t, asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte("https://crl.synthetic.invalid/full.crl")})
	fullName := syntheticDER(t, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: uri})
	point := syntheticDER(t, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: fullName})
	if withReasons {
		// IMPLICIT BIT STRING: six unused bits, keyCompromise bit set.
		point = append(point, syntheticDER(t, asn1.RawValue{Class: 2, Tag: 1, Bytes: []byte{6, 0x40}})...)
	}
	if withIssuer {
		point = append(point, syntheticDER(t, asn1.RawValue{Class: 2, Tag: 2, IsCompound: true, Bytes: uri})...)
	}
	return syntheticSequence(t, syntheticSequence(t, point))
}

// Remove the optional nextUpdate from the TBS encoding and sign the altered
// TBS again. This is a genuine correctly signed, parseable CRL lacking evidence
// required by the narrow checker. It is not a mismatched in-memory field edit.
func syntheticListWithoutNextUpdate(t *testing.T, f syntheticCRLFixture) *x509.RevocationList {
	t.Helper()
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(f.crl.Raw, &outer)
	if err != nil || len(rest) != 0 || outer.TBS.Tag != asn1.TagSequence {
		t.Fatal("decode synthetic outer CRL")
	}
	remaining := outer.TBS.Bytes
	var fields []asn1.RawValue
	for len(remaining) != 0 {
		var field asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &field)
		if err != nil {
			t.Fatal("decode synthetic CRL field")
		}
		fields = append(fields, field)
	}
	// v2 version, signature algorithm, issuer, thisUpdate, nextUpdate.
	if len(fields) < 5 || fields[0].Tag != asn1.TagInteger ||
		(fields[4].Tag != asn1.TagUTCTime && fields[4].Tag != asn1.TagGeneralizedTime) {
		t.Fatal("unexpected synthetic CRL field order")
	}
	var tbsContents []byte
	for i, field := range fields {
		if i != 4 {
			tbsContents = append(tbsContents, field.FullBytes...)
		}
	}
	tbs := syntheticSequence(t, tbsContents)
	outer.TBS = asn1.RawValue{FullBytes: tbs}
	outer.Signature = asn1.BitString{Bytes: ed25519.Sign(f.key, tbs), BitLength: ed25519.SignatureSize * 8}
	return syntheticParseList(t, syntheticDER(t, outer))
}

// Go's CreateRevocationList appends ExtraExtensions instead of overriding its
// generated authorityKeyIdentifier. Replace (or remove) that one extension in
// the actual TBS and sign it again, avoiding a duplicate-extension parse error.
func syntheticListWithAKI(t *testing.T, f syntheticCRLFixture, keyID []byte) *x509.RevocationList {
	t.Helper()
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(f.crl.Raw, &outer)
	if err != nil || len(rest) != 0 || outer.TBS.Tag != asn1.TagSequence {
		t.Fatal("decode synthetic outer CRL")
	}
	remaining := outer.TBS.Bytes
	var fields []asn1.RawValue
	for len(remaining) != 0 {
		var field asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &field)
		if err != nil {
			t.Fatal("decode synthetic CRL field")
		}
		fields = append(fields, field)
	}
	last := len(fields) - 1
	if last < 0 || fields[last].Class != 2 || fields[last].Tag != 0 || !fields[last].IsCompound {
		t.Fatal("missing synthetic CRL extension sequence")
	}
	var extensions []pkix.Extension
	rest, err = asn1.Unmarshal(fields[last].Bytes, &extensions)
	if err != nil || len(rest) != 0 {
		t.Fatal("decode synthetic CRL extensions")
	}
	var replaced []pkix.Extension
	found := false
	for _, extension := range extensions {
		if extension.Id.Equal(testOIDAuthorityKeyID) {
			found = true
			if len(keyID) != 0 {
				extension.Value = syntheticAKI(t, keyID)
				replaced = append(replaced, extension)
			}
		} else {
			replaced = append(replaced, extension)
		}
	}
	if !found {
		t.Fatal("synthetic CRL authority key identifier not found")
	}
	fields[last] = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: syntheticDER(t, replaced)}
	var contents []byte
	for _, field := range fields {
		contents = append(contents, syntheticDER(t, field)...)
	}
	tbs := syntheticSequence(t, contents)
	outer.TBS = asn1.RawValue{FullBytes: tbs}
	outer.Signature = asn1.BitString{Bytes: ed25519.Sign(f.key, tbs), BitLength: ed25519.SignatureSize * 8}
	return syntheticParseList(t, syntheticDER(t, outer))
}

func TestCheckDirectCompleteCRL(t *testing.T) {
	type testCase struct {
		name string
		want string
		edit func(*testing.T, *syntheticCRLFixture)
	}
	cases := []testCase{
		{name: "complete_direct_absence", want: "good"},
		{name: "simple_http_point", want: "good", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.cert = syntheticLeaf(t, f.issuer, f.key, func(c *x509.Certificate) {
				c.CRLDistributionPoints = []string{"http://crl.synthetic.invalid/full.crl"}
			})
		}},
		{name: "simple_https_point", want: "good", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.cert = syntheticLeaf(t, f.issuer, f.key, func(c *x509.Certificate) {
				c.CRLDistributionPoints = []string{"https://crl.synthetic.invalid/full.crl"}
			})
		}},
		{name: "unrelated_revoked_serial", want: "good", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: big.NewInt(2002), RevocationTime: f.at.Add(-25 * time.Hour)}}
			})
		}},
		{name: "matching_revoked_serial", want: "revoked", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: new(big.Int).Set(f.cert.SerialNumber), RevocationTime: f.at.Add(-25 * time.Hour)}}
			})
		}},
		{name: "nil_certificate", want: "unknown", edit: func(_ *testing.T, f *syntheticCRLFixture) { f.cert = nil }},
		{name: "nil_issuer", want: "unknown", edit: func(_ *testing.T, f *syntheticCRLFixture) { f.issuer = nil }},
		{name: "nil_crl", want: "unknown", edit: func(_ *testing.T, f *syntheticCRLFixture) { f.crl = nil }},
		{name: "wrong_crl_signature", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			der := append([]byte(nil), f.crl.Raw...)
			der[len(der)-1] ^= 1
			f.crl = syntheticParseList(t, der)
		}},
		{name: "wrong_certificate_signature", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			der := append([]byte(nil), f.cert.Raw...)
			der[len(der)-1] ^= 1
			f.cert = syntheticParseCert(t, der)
		}},
		{name: "wrong_issuer_key_and_name", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.issuer = syntheticIssuer(t, syntheticKey(121), "different synthetic root", nil)
		}},
		{name: "wrong_crl_issuer_name_with_correct_key", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			alias := *f
			alias.issuer = syntheticIssuer(t, f.key, "different name for synthetic key", nil)
			f.crl = syntheticList(t, alias, nil)
		}},
		{name: "wrong_certificate_issuer_name_with_correct_key", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			alias := syntheticIssuer(t, f.key, "different name for synthetic key", nil)
			f.cert = syntheticLeaf(t, alias, f.key, nil)
		}},
		{name: "wrong_crl_authority_key_id", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticListWithAKI(t, *f, []byte{0xaa, 0xbb})
		}},
		{name: "missing_crl_authority_key_id", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticListWithAKI(t, *f, nil)
		}},
		{name: "wrong_certificate_authority_key_id", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.cert = syntheticLeaf(t, f.issuer, f.key, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{{Id: testOIDAuthorityKeyID, Value: syntheticAKI(t, []byte{0xaa, 0xbb})}}
			})
		}},
		{name: "issuer_not_ca", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.issuer = syntheticIssuer(t, f.key, f.issuer.Subject.CommonName, func(c *x509.Certificate) { c.IsCA = false })
		}},
		{name: "issuer_missing_crl_sign_usage", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.issuer = syntheticIssuer(t, f.key, f.issuer.Subject.CommonName, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign })
		}},
		{name: "issuer_missing_cert_sign_usage", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.issuer = syntheticIssuer(t, f.key, f.issuer.Subject.CommonName, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign })
		}},
		{name: "issuer_self_signature_invalid", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			der := append([]byte(nil), f.issuer.Raw...)
			der[len(der)-1] ^= 1
			f.issuer = syntheticParseCert(t, der)
		}},
		{name: "issuing_distribution_point_present", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.ExtraExtensions = []pkix.Extension{{Id: testOIDIssuingPoint, Critical: true, Value: []byte{0x30, 0x00}}}
			})
		}},
		{name: "malformed_issuing_point_coverage", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.ExtraExtensions = []pkix.Extension{{Id: testOIDIssuingPoint, Critical: true, Value: []byte{0x30, 0x01, 0xff}}}
			})
		}},
		{name: "delta_crl_present", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.ExtraExtensions = []pkix.Extension{{Id: testOIDDeltaCRL, Critical: true, Value: syntheticDER(t, big.NewInt(6))}}
			})
		}},
		{name: "unknown_critical_crl_extension", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.ExtraExtensions = []pkix.Extension{{Id: testOIDUnknownCritical, Critical: true, Value: []byte{0x05, 0x00}}}
			})
		}},
		{name: "unknown_critical_certificate_extension", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.cert = syntheticLeaf(t, f.issuer, f.key, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{{Id: testOIDUnknownCritical, Critical: true, Value: []byte{0x05, 0x00}}}
			})
		}},
		{name: "certificate_reason_partition", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.cert = syntheticLeaf(t, f.issuer, f.key, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{{Id: testOIDCRLPoints, Value: syntheticPoint(t, true, false)}}
			})
		}},
		{name: "certificate_indirect_crl_issuer", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.cert = syntheticLeaf(t, f.issuer, f.key, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{{Id: testOIDCRLPoints, Value: syntheticPoint(t, false, true)}}
			})
		}},
		{name: "indirect_revoked_entry", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.RevokedCertificateEntries = []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(2002), RevocationTime: f.at.Add(-25 * time.Hour),
					ExtraExtensions: []pkix.Extension{{Id: testOIDCertificateIssuer, Critical: true, Value: []byte{0x30, 0x00}}},
				}}
			})
		}},
		{name: "stale_crl", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.ThisUpdate = f.at.Add(-48 * time.Hour)
				c.NextUpdate = f.at.Add(-time.Hour)
			})
		}},
		{name: "future_crl", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticList(t, *f, func(c *x509.RevocationList) {
				c.ThisUpdate = f.at.Add(time.Hour)
				c.NextUpdate = f.at.Add(25 * time.Hour)
			})
		}},
		{name: "missing_crl_next_update", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.crl = syntheticListWithoutNextUpdate(t, *f)
		}},
		{name: "expired_certificate", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.cert = syntheticLeaf(t, f.issuer, f.key, func(c *x509.Certificate) { c.NotAfter = f.at.Add(-time.Hour) })
		}},
		{name: "future_certificate", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.cert = syntheticLeaf(t, f.issuer, f.key, func(c *x509.Certificate) { c.NotBefore = f.at.Add(time.Hour) })
		}},
		{name: "expired_issuer", want: "unknown", edit: func(t *testing.T, f *syntheticCRLFixture) {
			f.issuer = syntheticIssuer(t, f.key, f.issuer.Subject.CommonName, func(c *x509.Certificate) { c.NotAfter = f.at.Add(-time.Hour) })
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := syntheticFixture(t)
			if tc.edit != nil {
				tc.edit(t, &f)
			}
			status, reason := check(f.cert, f.issuer, f.crl, f.at)
			if status != tc.want {
				t.Errorf("status = %q; want %q (reason %q)", status, tc.want, reason)
			}
			if status == "unknown" && reason == "" {
				t.Error("unknown result lacks a categorical reason")
			}
		})
	}
}

func TestSyntheticFixtureDeterministic(t *testing.T) {
	a := syntheticFixture(t)
	b := syntheticFixture(t)
	if !a.at.Equal(b.at) || !bytes.Equal(a.issuer.Raw, b.issuer.Raw) ||
		!bytes.Equal(a.cert.Raw, b.cert.Raw) || !bytes.Equal(a.crl.Raw, b.crl.Raw) {
		t.Fatal("fixed synthetic inputs produced different fixture bytes")
	}
}
