# ML-DSA support — design

Date: 2026-12-15
Status: approved for planning

---

## 1. Background

The provider supports classical key and signature algorithms only: RSA, ECDSA,
and Ed25519. The post-quantum readiness section added in #28 records ML-DSA as
the primary gap. NIST IR 8547 (final October 2026) deprecates RSA, ECDSA,
EdDSA, and DH after 2030 and disallows them under NIST standards after 2035, so
a private CA created today with the provider's documented defaults will outlive
the algorithms it issues.

Go 1.27 — the repo and tools toolchain floor since #27 — adds `crypto/mldsa`
(FIPS 204) and integrates ML-DSA into `crypto/x509`: ML-DSA private and public
keys, `CreateCertificate`, `CreateCertificateRequest`,
`CreateRevocationList`, `CheckSignature`, and seed-only PKCS#8 encoding per
RFC 9881. `golang.org/x/crypto/ssh` v0.61.0 serializes ML-DSA public keys as
`ssh-mldsa-{44,65,87}` when built with Go 1.27. `go-pkcs12` v0.8.0 round-trips
ML-DSA keys (converting the non-RFC expanded PKCS#8 form to seed-only on
decode), `keystore-go` v4.6.0 stores arbitrary PKCS#8 blobs, and
`smallstep/pkcs7` degenerate bundles are certificates-only.

Verified locally before design: OpenSSL 3.5.9 verifies ML-DSA X.509 chains and
reads ML-DSA CSRs, CRLs, PKCS#8 keys, and PKCS#12 keystores; keytool
(OpenJDK 25) lists ML-DSA private-key entries in both PKCS#12 and JKS stores;
and `ssh-keygen` (OpenSSH) does **not** recognize `ssh-mldsa-*` public keys, so
SSH output is cross-checked with `ssh.ParseAuthorizedKey` instead.

## 2. Goal and non-goals

**Goals**

1. Generate, describe, parse, import, and encode ML-DSA-44, ML-DSA-65, and
   ML-DSA-87 private keys.
2. Issue and parse certificates, CSRs, and CRLs carrying or signed with ML-DSA
   keys, including mixed chains (ML-DSA CA with classical leaf, and classical
   CA with ML-DSA leaf).
3. Accept `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` as `signature_algorithm` values
   on `pki_certificate`, `pki_certificate_authority`, `pki_cert_request`, and
   `pki_crl`, and expose their OIDs in `pki_oids`.
4. Produce ML-DSA OpenSSH public keys and SHA-256 fingerprints.
5. Verify PKCS#7, PKCS#12, and JKS bundles carrying ML-DSA material.
6. Update provider documentation and the post-quantum readiness section.

**Non-goals**

- SLH-DSA (FIPS 205 / RFC 9909) and Composite ML-DSA (RFC 10073): Go's
  `crypto/x509` supports neither and has no hook for unknown signature or key
  algorithms; they need a separate design covering custom TBSCertificate /
  SubjectPublicKeyInfo encoding.
- ML-KEM (FIPS 203): key establishment, not a certificate key type.
- Hardware-backed keys, PKCS#11, encrypted PEM (`ENCRYPTED PRIVATE KEY`).
- Changing any classical algorithm's naming, defaults, or output.

## 3. Constraints

- Go >= 1.27 (already the module floor). No new dependencies: use stdlib
  `crypto/mldsa` and the existing `golang.org/x/crypto v0.61.0`,
  `software.sslmate.com/src/go-pkcs12 v0.8.0`, and
  `github.com/pavlo-v-chernykh/keystore-go/v4 v4.6.0`.
- **Naming.** The parameter sets are spelled `ML-DSA-44`, `ML-DSA-65`, and
  `ML-DSA-87` everywhere: `pki_private_key.algorithm`, `signature_algorithm`,
  `public_key_algorithm`, and the `signature_algorithms` OID table. Those are
  the exact strings `x509.SignatureAlgorithm.String()` returns, which is what
  keeps `oids.go`'s table-keyed-by-Go-name invariant intact.
- **OIDs** (RFC 9881): `ML-DSA-44` = `2.16.840.1.101.3.4.3.17`,
  `ML-DSA-65` = `2.16.840.1.101.3.4.3.18`, `ML-DSA-87` =
  `2.16.840.1.101.3.4.3.19`.
- **Public-key algorithm reporting.** Go's `x509.PublicKeyAlgorithm` has a
  single `MLDSA` value for all three parameter sets. The provider reports the
  parameter set (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) in
  `public_key_algorithm`, derived from `mldsa.PublicKey.Parameters()`.
- **Private-key encoding.** ML-DSA private key PEM is PKCS#8 only (block type
  `PRIVATE KEY`, 32-byte seed-only payload per RFC 9881); there is no legacy
  format, as with Ed25519.
- **No new schema attribute.** The parameter set lives in `algorithm`; as with
  Ed25519, `rsa_bits` and `ecdsa_curve` are rejected when set alongside an
  ML-DSA algorithm.
- **Signature algorithm must match the key's exact parameter set.** All three
  ML-DSA signature algorithms map to one `x509.PublicKeyAlgorithm` value
  (`x509.MLDSA`), so a family-only check cannot distinguish them; the provider
  must reject `ML-DSA-44` with an ML-DSA-65 key before reaching crypto/x509.
- **FIPS caveat.** `crypto/mldsa` and x/crypto's SSH ML-DSA support are
  unavailable when building with the Go FIPS 140-3 Cryptographic Module
  v1.0.0 (available from v1.26.0). CI does not build FIPS mode; document the
  caveat rather than adding build tags.

## 4. Approaches

1. **Go 1.27 `crypto/mldsa` plus `crypto/x509` integration (chosen).** No new
   dependency, the provider's existing `x509.CreateCertificate` /
   `ParseCertificate` / `CreateRevocationList` paths handle ML-DSA natively,
   and the byte-exact import/drift machinery in `compare.go` sees ordinary
   `*mldsa.PublicKey` values with an `Equal` method. The only non-obvious work
   is naming and parameter-set validation.
2. **`filippo.io/mldsa` with the `filippo.io/mldsa/x509` fork.** This existed
   to backport ML-DSA before Go 1.27. Now that the floor is 1.27 it adds a
   dependency and a parallel `x509` implementation that would override
   stdlib's; rejected.
3. **`cloudflare/circl` `sign/mldsa` plus custom X.509 encoding.** CIRCL
   implements the algorithm but not X.509 issuance; certs, CSRs, and CRLs
   would need hand-rolled TBSCertificate/SPKI/signature DER and a matching
   parser, conflicting with the provider's design of delegating encoding and
   parsing to `crypto/x509` so adoption and drift detection are byte-exact.
   Rejected.

## 5. Design decisions

### 5.1 Key algorithms and parameters (`internal/pki/key.go`)

Add three `Algorithm` constants:

```go
const (
	AlgorithmMLDSA44 Algorithm = "ML-DSA-44"
	AlgorithmMLDSA65 Algorithm = "ML-DSA-65"
	AlgorithmMLDSA87 Algorithm = "ML-DSA-87"
)
```

Two unexported helpers map between the schema spelling and `mldsa.Parameters`
(comparable values per the `crypto/mldsa` documentation):

```go
func mldsaParametersFor(alg Algorithm) (mldsa.Parameters, bool)
func mldsaAlgorithmFor(params mldsa.Parameters) (Algorithm, bool)
```

- `GenerateKey` accepts the three ML-DSA algorithms, rejects non-zero `RSABits`
  or `ECDSACurve` with the same messages used for Ed25519
  (`rsa_bits is not valid for algorithm ML-DSA-65`, etc.), and calls
  `mldsa.GenerateKey`.
- `DescribeKey` and `PublicKeyAlgorithm` handle `*mldsa.PrivateKey` and
  `*mldsa.PublicKey`, returning the parameter-set `Algorithm`; an unknown
  parameter set is an error naming the parameter set.
- `EncodePrivateKeyPEM` encodes `*mldsa.PrivateKey` as PKCS#8 PEM (identical
  bytes to `EncodePrivateKeyPKCS8PEM`).
- Unchanged, because Go 1.27 and x/crypto handle ML-DSA already:
  `ParsePrivateKeyPEM` (PKCS#8 path yields `*mldsa.PrivateKey`, a
  `crypto.Signer`), `ParsePublicKeyPEM`, `EncodePrivateKeyPKCS8DER`,
  `EncodePrivateKeyPKCS8PEM`, `EncodePublicKeyPEM`, `EncodePublicKeyOpenSSH`,
  `PublicKeyFingerprintSHA256`, `PublicKeyOf`, `PublicKeysEqual` (uses the
  key's `Equal` method).

### 5.2 OID table (`internal/pki/oids.go`)

Add to `signatureAlgorithms` and `signatureAlgorithmValues`:

| Name | OID | x509 constant |
| --- | --- | --- |
| `ML-DSA-44` | `2.16.840.1.101.3.4.3.17` | `x509.MLDSA44` |
| `ML-DSA-65` | `2.16.840.1.101.3.4.3.18` | `x509.MLDSA65` |
| `ML-DSA-87` | `2.16.840.1.101.3.4.3.19` | `x509.MLDSA87` |

The three OIDs are distinct, so the table remains bijective apart from the
existing RSASSA-PSS shared OID; the `pki_oids` asymmetry (three names without
their own OID) is unchanged. `SignatureAlgorithmNames()` is sorted, so the
new names slot in without disturbing existing descriptions.

### 5.3 Signature resolution (`internal/pki/sign.go`)

- `DefaultSignatureAlgorithm(*mldsa.PrivateKey)` returns `x509.MLDSA44`,
  `x509.MLDSA65`, or `x509.MLDSA87` matching the key's parameter set.
- `signatureAlgorithmKeyTypes` maps the three ML-DSA signature algorithms to
  `x509.MLDSA`; `publicKeyAlgorithmOf(*mldsa.PrivateKey)` returns
  `x509.MLDSA`.
- `resolveSignatureAlgorithm` keeps its existing family-mismatch message for
  cross-family pairs (for example `SHA256-RSA` with an ML-DSA key). After the
  family check, when the family is `x509.MLDSA` it additionally requires
  `requested == DefaultSignatureAlgorithm(signerKey)`. On mismatch it returns:

  ```
  signature algorithm ML-DSA-44 requires a signing key of the same ML-DSA parameter set, but the signing key is ML-DSA-65
  ```

  naming the requested algorithm and the key's algorithm.

### 5.4 Provider surface

- `pki_private_key.algorithm` validator adds `ML-DSA-44`, `ML-DSA-65`,
  `ML-DSA-87`; descriptions for `algorithm` and `private_key_pem` are updated.
  computed attributes (`public_key_pem`, `public_key_openssh`,
  `public_key_fingerprint_sha256`) work unchanged through `setKeyAttributes`.
- `pki_certificate`, `pki_certificate_authority`, `pki_cert_request`, and
  `pki_crl` gain the new `signature_algorithm` values automatically because
  their validators are derived from `pki.SignatureAlgorithmNames()`. Only
  `pki_cert_request`'s description enumerates default algorithms, so only that
  one needs wording updated.
- `data.pki_certificate` and `data.pki_cert_request` report
  `public_key_algorithm` from `pki.PublicKeyAlgorithm`, which now returns the
  parameter set; their attribute descriptions are updated from
  "`RSA`, `ECDSA`, or `ED25519`" to include the ML-DSA names.
- `data.pki_oids` exposes the new signature algorithm entries with no code
  change beyond `oids.go`.

### 5.5 Bundles (`internal/pki/bundle.go`)

No production code changes expected. `encodePKCS12` delegates key marshalling
to `x509.MarshalPKCS8PrivateKey` and `go-pkcs12` v0.8.0 already supports
ML-DSA; `encodeJKS` stores PKCS#8 bytes and keystore-go is key-agnostic;
`encodePKCS7` is a degenerate certs-only structure. The stale comment naming
only RSA/ECDSA/Ed25519 as go-pkcs12 key types is updated. Tests extend the
existing all-algorithm PKCS#12 loop and add ML-DSA cross-validation against
OpenSSL and keytool, plus a JKS keytool check.

### 5.6 Documentation

- `README.md` "What you can manage": keys and CSRs bullet lists ML-DSA.
- `README.md` and `templates/index.md.tmpl` "Post-quantum readiness": move
  ML-DSA, ML-DSA OpenSSH output, and bundle interoperability from gaps to
  supported; keep SLH-DSA and Composite ML-DSA as gaps; keep ML-KEM out of
  scope; record the FIPS 140-3 Go module v1.0.0 caveat.
- Regenerate `docs/` with `make docs` so the schema-derived descriptions and
  `docs/index.md` match.

## 6. Verification and interoperability matrix

| Surface | Verified by |
| --- | --- |
| ML-DSA keygen, describe, PKCS#8 encode/parse | Go unit tests |
| ML-DSA private key readable by OpenSSL | `openssl pkey -noout -check` |
| ML-DSA cert/CSR/CRL issuance and verification | Go unit tests + `openssl verify`, `openssl req -verify`, `openssl crl -text` |
| Mixed chains (PQ CA / classical leaf and vice versa) | Go unit tests + `openssl verify` |
| Drift comparison on ML-DSA certificates | `CompareCertificate` unit tests |
| OpenSSH key and fingerprint | `ssh.ParseAuthorizedKey` round trip and `ssh.FingerprintSHA256` equality (no ssh-keygen: OpenSSH does not know `ssh-mldsa-*`) |
| PKCS#12 bundle | `go-pkcs12` decode, OpenSSL `pkcs12 -nodes`, `keytool -list` |
| JKS bundle | keystore-go decode, `keytool -list` |
| PKCS#7 bundle | `smallstep/pkcs7.Parse`, OpenSSL |
| Provider resources/data sources | OpenTofu acceptance tests (`make testacc`) |
| Generated docs | `make docs` leaves no residual diff |

## 7. Testing strategy

- Unit tests live in `internal/pki` and cover keys, OID table, signature
  resolution, certificates, CSRs, CRLs, drift comparison, and bundles. Every
  parameter set (44/65/87) appears at least in generation, encoding, and
  default-signature tests; one parameter set is enough for the heavier
  end-to-end chain and bundle tests where noted in the plan.
- Provider acceptance tests live in `internal/provider` and follow the
  existing `resource.Test` + `testAccProtoV6ProviderFactories` pattern. They
  assert computed `signature_algorithm` and `public_key_algorithm` values,
  rejected configs (`rsa_bits`/`ecdsa_curve` on ML-DSA, mismatched
  `signature_algorithm` parameter set), and empty post-apply plans.
- Tool-dependent tests use the existing helpers `requireOpenSSL`,
  `opensslRun`, `opensslCRLText`, `opensslText`, and `keytoolList`. CI already
  provisions OpenSSL and JDK 25 and fails if either is missing.
- ML-DSA key and signature sizes are large (ML-DSA-65 signature 3309 bytes,
  public key 1952 bytes); tests generate a small fixed number of keys and do
  not stress throughput.
