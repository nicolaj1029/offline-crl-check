# Offline CRL check

Check one X.509 end-entity certificate against one issuer-signed, complete revocation list. The checker reads local PEM files, uses a caller-supplied UTC evaluation time and requires the independently authenticated SHA-256 digest of the issuer certificate's DER encoding. The certificate and list must point to the same direct issuer and verify with its public key. The checker makes no network requests and uses no system trust store.

## Interface

```text
offline-crl-check \
  -certificate target.pem \
  -issuer issuer.pem \
  -issuer-sha256 <authenticated-issuer-DER-digest> \
  -crl issuer-crl.pem \
  -at 2030-01-15T12:00:00Z
```

| Exit | JSON status | Meaning |
| --- | --- | --- |
| `0` | `good` | The serial is absent from the supplied applicable current complete list. |
| `2` | `revoked` | The applicable list contains the target serial. |
| `3` | `unknown` | Evidence is missing, invalid, stale or outside the supported profile. |

The second JSON field, `reason`, is a fixed category. A `good` result applies only to the supplied evidence at the caller's evaluation time. Callers must establish the correct issuer digest and freshness of their evidence source. A valid list could have been superseded before its `nextUpdate`.

## Supported profile

The checker accepts directly issued certificates and full v2 CRLs with matching, key-only authority identifiers and a CRL number. It handles a certificate without a distribution point or with one ordinary HTTP(S) URI and no reason or issuer restriction. The URI is only parsed. Both certificates must be in date, the list must have been issued on or after the target certificate's `notBefore`, and the observation must be within the CRL validity window. For a self-issued issuer certificate, the checker also requires a valid self-signature. Admitted signature profiles use SHA-2 with RSA or ECDSA, or Ed25519.

Delta, indirect, scoped and reason-partitioned lists, unknown CRL extensions, delegated or aliased issuers and expired targets produce `unknown`. A `good` receipt covers a single target. Chain validation, signature timestamping, expired-certificate retention, issuer trust acquisition and certificate-policy validation are separate from this check. [RFC 5280 certificate and CRL profile](https://www.rfc-editor.org/rfc/rfc5280.html)

## Development

The utility depends on Go's standard library. The test sources build synthetic certificates and lists from fixed public fixture material at a fixed time. These fixture keys have no trust purpose. The optional OpenSSL cross-check runs only when both `CRL_CHECK_OPENSSL` and `CRL_CHECK_OPENSSL_CONF` are set to authenticated absolute paths in the reviewed worker. It uses the synthetic issuer as its sole trust input, disables default paths and stores, supplies the synthetic CRL and checks both a clean and a revoked verdict. The [runner contract](runner-contract.md) records the exact evidence expected before use. [OpenSSL verification options](https://docs.openssl.org/3.0/man1/openssl-verification-options/)

Build and synthetic test results are pending. The workflow file is inactive, and hosted isolation has yet to be verified. The project is distributed under the MIT license. [License](LICENSE)
