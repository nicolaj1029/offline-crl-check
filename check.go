package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/url"
	"time"
)

var (
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLNumber      = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidCRLReason      = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidCRLPoints      = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidFreshestCRL    = asn1.ObjectIdentifier{2, 5, 29, 46}
)

func check(cert *x509.Certificate, issuer *x509.Certificate, crl *x509.RevocationList, at time.Time) (status, reason string) {
	if cert == nil || issuer == nil || crl == nil || at.IsZero() {
		return "unknown", "missing_evidence"
	}
	if !signedSequence(cert.Raw, cert.RawTBSCertificate, cert.Signature, 2) ||
		!signedSequence(issuer.Raw, issuer.RawTBSCertificate, issuer.Signature, 2) ||
		!signedSequence(crl.Raw, crl.RawTBSRevocationList, crl.Signature, 1) || !strictCRLShape(crl) {
		return "unknown", "signed_input_shape"
	}
	if cert.Version != 3 || issuer.Version != 3 || cert.IsCA ||
		!issuer.BasicConstraintsValid || !issuer.IsCA ||
		issuer.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
		cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.BitLen() > 159 ||
		len(cert.UnhandledCriticalExtensions) != 0 || len(issuer.UnhandledCriticalExtensions) != 0 {
		return "unknown", "certificate_profile"
	}
	if !strongIssuerKey(issuer) || !approvedSignature(cert.SignatureAlgorithm) || !approvedSignature(crl.SignatureAlgorithm) {
		return "unknown", "signature_profile"
	}
	if bytes.Equal(issuer.RawIssuer, issuer.RawSubject) &&
		(!approvedSignature(issuer.SignatureAlgorithm) || issuer.CheckSignatureFrom(issuer) != nil) {
		return "unknown", "issuer_self_signature"
	}
	if at.Before(cert.NotBefore) || !at.Before(cert.NotAfter) ||
		at.Before(issuer.NotBefore) || !at.Before(issuer.NotAfter) {
		return "unknown", "certificate_time"
	}
	if len(issuer.SubjectKeyId) == 0 || !bytes.Equal(cert.RawIssuer, issuer.RawSubject) ||
		!bytes.Equal(cert.AuthorityKeyId, issuer.SubjectKeyId) || cert.CheckSignatureFrom(issuer) != nil {
		return "unknown", "certificate_issuer"
	}
	if !certificateCRLScope(cert.Extensions, issuer.SubjectKeyId) ||
		!certificateCRLScope(issuer.Extensions, nil) {
		return "unknown", "certificate_crl_scope"
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) ||
		!bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) || crl.CheckSignatureFrom(issuer) != nil {
		return "unknown", "crl_issuer_or_signature"
	}
	if crl.ThisUpdate.IsZero() || crl.NextUpdate.IsZero() || !crl.ThisUpdate.Before(crl.NextUpdate) ||
		crl.ThisUpdate.Before(issuer.NotBefore) || crl.ThisUpdate.Before(cert.NotBefore) ||
		at.Before(crl.ThisUpdate) || !at.Before(crl.NextUpdate) {
		return "unknown", "crl_time"
	}
	if !completeCRL(crl, issuer.SubjectKeyId) {
		return "unknown", "crl_scope"
	}
	seen := make(map[string]bool)
	matched := false
	for _, entry := range crl.RevokedCertificateEntries {
		if !completeEntry(entry) || entry.RevocationTime.After(crl.ThisUpdate) {
			return "unknown", "crl_entry"
		}
		serial := entry.SerialNumber.Text(16)
		if seen[serial] {
			return "unknown", "duplicate_serial"
		}
		seen[serial] = true
		if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			matched = true
		}
	}
	if matched {
		return "revoked", "listed_by_issuer"
	}
	return "good", "absent_from_applicable_crl"
}

func certificateCRLScope(extensions []pkix.Extension, issuerKeyID []byte) bool {
	seen := make(map[string]bool)
	for _, ext := range extensions {
		id := ext.Id.String()
		if seen[id] {
			return false
		}
		seen[id] = true
		switch {
		case ext.Id.Equal(oidFreshestCRL):
			return false
		case ext.Id.Equal(oidCRLPoints):
			if ext.Critical || !plainDistributionPoint(ext.Value) {
				return false
			}
		case ext.Id.Equal(oidAuthorityKeyID) && issuerKeyID != nil:
			if ext.Critical || !plainAuthorityKeyID(ext.Value, issuerKeyID) {
				return false
			}
		}
	}
	return issuerKeyID == nil || seen[oidAuthorityKeyID.String()]
}

func plainDistributionPoint(der []byte) bool {
	points, ok := exactElement(der, asn1.ClassUniversal, asn1.TagSequence, true)
	if !ok {
		return false
	}
	// Handle one fullName and no reason mask, relative name, or cRLIssuer.
	point, ok := exactElement(points.Bytes, asn1.ClassUniversal, asn1.TagSequence, true)
	if !ok {
		return false
	}
	name, ok := exactElement(point.Bytes, asn1.ClassContextSpecific, 0, true)
	if !ok {
		return false
	}
	fullName, ok := exactElement(name.Bytes, asn1.ClassContextSpecific, 0, true)
	if !ok {
		return false
	}
	uri, ok := exactElement(fullName.Bytes, asn1.ClassContextSpecific, 6, false)
	if !ok || len(uri.Bytes) == 0 || len(uri.Bytes) > 2048 {
		return false
	}
	for _, char := range uri.Bytes {
		if char < 0x21 || char > 0x7e {
			return false
		}
	}
	parsed, err := url.Parse(string(uri.Bytes))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") &&
		parsed.Hostname() != "" && parsed.User == nil && parsed.Fragment == ""
}

func completeCRL(crl *x509.RevocationList, issuerKeyID []byte) bool {
	seen := make(map[string]bool)
	for _, ext := range crl.Extensions {
		id := ext.Id.String()
		if ext.Critical || seen[id] {
			return false
		}
		seen[id] = true
		switch {
		case ext.Id.Equal(oidAuthorityKeyID):
			if !plainAuthorityKeyID(ext.Value, issuerKeyID) {
				return false
			}
		case ext.Id.Equal(oidCRLNumber):
			if crl.Number == nil || crl.Number.Sign() < 0 || crl.Number.BitLen() > 159 {
				return false
			}
			encoded, err := asn1.Marshal(crl.Number)
			if err != nil || !bytes.Equal(ext.Value, encoded) {
				return false
			}
		default:
			// Covers issuingDistributionPoint, delta, freshestCRL and unknown scope.
			return false
		}
	}
	return seen[oidAuthorityKeyID.String()] && seen[oidCRLNumber.String()]
}

func completeEntry(entry x509.RevocationListEntry) bool {
	if entry.SerialNumber == nil || entry.SerialNumber.Sign() <= 0 || entry.SerialNumber.BitLen() > 159 ||
		entry.RevocationTime.IsZero() {
		return false
	}
	if len(entry.Extensions) == 0 {
		return true
	}
	if len(entry.Extensions) != 1 || entry.Extensions[0].Critical || !entry.Extensions[0].Id.Equal(oidCRLReason) {
		return false
	}
	var reason asn1.Enumerated
	rest, err := asn1.Unmarshal(entry.Extensions[0].Value, &reason)
	if err != nil || len(rest) != 0 || int(reason) != entry.ReasonCode {
		return false
	}
	switch reason {
	case 0, 1, 2, 3, 4, 5, 6, 9, 10:
		return true
	default:
		// removeFromCRL and unassigned values cannot qualify this complete CRL.
		return false
	}
}

func strongIssuerKey(issuer *x509.Certificate) bool {
	switch key := issuer.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N != nil && key.N.BitLen() >= 2048 && key.E >= 65537
	case *ecdsa.PublicKey:
		return key.Curve != nil && key.Curve.Params().BitSize >= 256
	case ed25519.PublicKey:
		return len(key) == ed25519.PublicKeySize
	default:
		return false
	}
}

func approvedSignature(algorithm x509.SignatureAlgorithm) bool {
	switch algorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519:
		return true
	default:
		return false
	}
}

func plainAuthorityKeyID(der, expected []byte) bool {
	sequence, ok := exactElement(der, asn1.ClassUniversal, asn1.TagSequence, true)
	if !ok {
		return false
	}
	key, ok := exactElement(sequence.Bytes, asn1.ClassContextSpecific, 0, false)
	return ok && len(expected) != 0 && bytes.Equal(key.Bytes, expected)
}

func signedSequence(der, tbs, signature []byte, innerAlgorithmIndex int) bool {
	sequence, ok := exactElement(der, asn1.ClassUniversal, asn1.TagSequence, true)
	if !ok {
		return false
	}
	fields, ok := elements(sequence.Bytes, 3)
	if !ok || len(fields) != 3 || !bytes.Equal(fields[0].FullBytes, tbs) ||
		!matches(fields[0], asn1.ClassUniversal, asn1.TagSequence, true) || !strictAlgorithmIdentifier(fields[1]) ||
		!matches(fields[2], asn1.ClassUniversal, asn1.TagBitString, false) ||
		len(fields[2].Bytes) != len(signature)+1 || fields[2].Bytes[0] != 0 || !bytes.Equal(fields[2].Bytes[1:], signature) {
		return false
	}
	signedFields, ok := elements(fields[0].Bytes, 12)
	return ok && len(signedFields) > innerAlgorithmIndex &&
		bytes.Equal(signedFields[innerAlgorithmIndex].FullBytes, fields[1].FullBytes)
}

func strictAlgorithmIdentifier(element asn1.RawValue) bool {
	if !matches(element, asn1.ClassUniversal, asn1.TagSequence, true) {
		return false
	}
	fields, ok := elements(element.Bytes, 2)
	if !ok || len(fields) == 0 {
		return false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(fields[0].FullBytes, &oid)
	return err == nil && len(rest) == 0
}

func strictCRLShape(crl *x509.RevocationList) bool {
	tbs, ok := exactElement(crl.RawTBSRevocationList, asn1.ClassUniversal, asn1.TagSequence, true)
	if !ok {
		return false
	}
	fields, ok := elements(tbs.Bytes, 7)
	if !ok || (len(fields) != 6 && len(fields) != 7) ||
		!matches(fields[0], asn1.ClassUniversal, asn1.TagInteger, false) || !bytes.Equal(fields[0].Bytes, []byte{1}) ||
		!matches(fields[1], asn1.ClassUniversal, asn1.TagSequence, true) || !bytes.Equal(fields[2].FullBytes, crl.RawIssuer) ||
		!isDERTime(fields[3]) || !isDERTime(fields[4]) {
		return false
	}
	if !matches(fields[len(fields)-1], asn1.ClassContextSpecific, 0, true) ||
		!strictExtensions(fields[len(fields)-1].Bytes, crl.Extensions) {
		return false
	}
	if len(fields) == 6 {
		return len(crl.RevokedCertificateEntries) == 0
	}
	if !matches(fields[5], asn1.ClassUniversal, asn1.TagSequence, true) || len(crl.RevokedCertificateEntries) == 0 {
		return false
	}
	remaining := fields[5].Bytes
	for _, entry := range crl.RevokedCertificateEntries {
		var element asn1.RawValue
		var err error
		remaining, err = asn1.Unmarshal(remaining, &element)
		if err != nil || !bytes.Equal(element.FullBytes, entry.Raw) ||
			!matches(element, asn1.ClassUniversal, asn1.TagSequence, true) {
			return false
		}
		parts, ok := elements(element.Bytes, 3)
		if !ok || len(parts) < 2 || !matches(parts[0], asn1.ClassUniversal, asn1.TagInteger, false) ||
			!isDERTime(parts[1]) || (len(parts) == 2 && len(entry.Extensions) != 0) ||
			(len(parts) == 3 && !strictExtensions(parts[2].FullBytes, entry.Extensions)) {
			return false
		}
	}
	return len(remaining) == 0
}

func strictExtensions(der []byte, extensions []pkix.Extension) bool {
	sequence, ok := exactElement(der, asn1.ClassUniversal, asn1.TagSequence, true)
	if !ok || len(extensions) == 0 {
		return false
	}
	remaining := sequence.Bytes
	for _, ext := range extensions {
		var element asn1.RawValue
		var err error
		remaining, err = asn1.Unmarshal(remaining, &element)
		canonical, encodeErr := asn1.Marshal(ext)
		if err != nil || encodeErr != nil || !bytes.Equal(element.FullBytes, canonical) {
			return false
		}
	}
	return len(remaining) == 0
}

func isDERTime(element asn1.RawValue) bool {
	isUTC := matches(element, asn1.ClassUniversal, asn1.TagUTCTime, false) && len(element.Bytes) == 13
	isGeneralized := matches(element, asn1.ClassUniversal, asn1.TagGeneralizedTime, false) && len(element.Bytes) == 15
	if !isUTC && !isGeneralized || element.Bytes[len(element.Bytes)-1] != 'Z' {
		return false
	}
	for _, char := range element.Bytes[:len(element.Bytes)-1] {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func elements(der []byte, limit int) ([]asn1.RawValue, bool) {
	fields := make([]asn1.RawValue, 0, limit)
	for len(der) != 0 && len(fields) < limit {
		var field asn1.RawValue
		rest, err := asn1.Unmarshal(der, &field)
		if err != nil {
			return nil, false
		}
		fields = append(fields, field)
		der = rest
	}
	return fields, len(der) == 0
}

func exactElement(der []byte, class, tag int, compound bool) (asn1.RawValue, bool) {
	var element asn1.RawValue
	rest, err := asn1.Unmarshal(der, &element)
	return element, err == nil && len(rest) == 0 && matches(element, class, tag, compound)
}

func matches(element asn1.RawValue, class, tag int, compound bool) bool {
	return element.Class == class && element.Tag == tag && element.IsCompound == compound
}
