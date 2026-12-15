# ML-DSA Support Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add ML-DSA-44, ML-DSA-65, and ML-DSA-87 key, certificate, CSR, CRL, OpenSSH, bundle, and OID support to terraform-provider-pki using Go 1.27's stdlib `crypto/mldsa` and `crypto/x509` integration.

**Architecture:** No new dependency and no parallel X.509 implementation. `internal/pki/key.go` learns three `Algorithm` values backed by `mldsa.Parameters`, `internal/pki/oids.go` registers the three RFC 9881 signature OIDs, and `internal/pki/sign.go` resolves the default signature algorithm and enforces an exact parameter-set match. The provider layer needs only validator/description updates because `signature_algorithm` validators and data-source algorithm reporting derive from `internal/pki`; bundle encoders are already key-agnostic and only need ML-DSA tests.

**Tech Stack:** Go 1.27 (`crypto/mldsa`, `crypto/x509`), `golang.org/x/crypto/ssh` v0.61.0, `software.sslmate.com/src/go-pkcs12` v0.8.0, `github.com/pavlo-v-chernykh/keystore-go/v4` v4.6.0, `github.com/smallstep/pkcs7` v0.2.3, OpenTofu 1.11/1.12 acceptance harness, OpenSSL 3.5.9 and JDK 25 for cross-validation.

**Spec:** `docs/superpowers/specs/2026-12-15-mldsa-support-design.md`

## Global Constraints

- Go module floor is `go 1.27.0` (root and `tools/go.mod`); do not add dependencies. Use stdlib `crypto/mldsa`, existing `golang.org/x/crypto v0.61.0`, `software.sslmate.com/src/go-pkcs12 v0.8.0`, `github.com/pavlo-v-chernykh/keystore-go/v4 v4.6.0`, `github.com/smallstep/pkcs7 v0.2.3`.
- Exact algorithm spellings: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` — used for `pki_private_key.algorithm`, `signature_algorithm`, `public_key_algorithm`, and `signature_algorithms` table keys.
- Exact RFC 9881 OIDs: `ML-DSA-44` = `2.16.840.1.101.3.4.3.17`, `ML-DSA-65` = `2.16.840.1.101.3.4.3.18`, `ML-DSA-87` = `2.16.840.1.101.3.4.3.19`.
- ML-DSA private key PEM is PKCS#8 only: block type `PRIVATE KEY`, seed-only payload. No legacy format.
- No new schema attribute: parameter set is encoded in `algorithm`; `rsa_bits` and `ecdsa_curve` must be rejected for ML-DSA algorithms.
- `signature_algorithm` must match the signing key's exact parameter set. Exact mismatch error text: `signature algorithm ML-DSA-44 requires a signing key of the same ML-DSA parameter set, but the signing key is ML-DSA-65`.
- Out of scope: SLH-DSA, Composite ML-DSA, ML-KEM, HSM/PKCS#11, encrypted PEMs.
- Do not add an `ssh-keygen` cross-check: OpenSSH does not recognize `ssh-mldsa-*` keys. Use `ssh.ParseAuthorizedKey` and `ssh.FingerprintSHA256`.
- Do not add build tags or workarounds for the Go FIPS 140-3 module v1.0.0 (which lacks `crypto/mldsa`); document the caveat only.
- Gates: `go build ./...`, `go vet ./...`, empty `gofmt -l .`, `go test ./... -timeout 10m`, `make docs` leaving no residual diff, and `make testacc TESTARGS='-run <pattern>'` for acceptance tests (`openssl` and `keytool` are on PATH; `tofu` is required).
- Match the repo's existing comment style; do not add comments that merely narrate code.

## Review Focus

- [ ] `signature_algorithm = "ML-DSA-44"` with an ML-DSA-65 (or -87) key: all three share `x509.PublicKeyAlgorithm` value `x509.MLDSA`, so a family-only check would accept it; it must fail with the exact parameter-set error naming both algorithms. Covered in Task 4 (unit) and Task 7 (provider acceptance).
- [ ] `rsa_bits` or `ecdsa_curve` set alongside an ML-DSA `algorithm`: must be rejected, not silently ignored. Covered in Task 1 (unit) and Task 6 (provider acceptance).
- [ ] Importing an ML-DSA-65 private key via `file://` must reconstruct `algorithm = "ML-DSA-65"` with `rsa_bits`/`ecdsa_curve` null, and the generated `public_key_openssh` must start `ssh-mldsa-65 `. Covered in Task 6 acceptance test.
- [ ] Mixed chains: an ML-DSA CA issuing a classical leaf, and an ECDSA CA signing an ML-DSA leaf, must both issue and verify (signature algorithm resolution belongs to the signing key, not the leaf key). Covered in Task 5.
- [ ] `public_key_algorithm` in the `pki_certificate` and `pki_cert_request` data sources must report the parameter set (`ML-DSA-44/65/87`), not Go's family string `ML-DSA`. Covered in Task 7.

---

### Task 1: ML-DSA key generation, description, and canonical algorithm name

**Files:**
- Modify: `internal/pki/key.go`
- Test: `internal/pki/key_test.go`

**Interfaces:**
- Consumes: existing `Algorithm`, `KeyParams`, `GenerateKey`, `DescribeKey`, `PublicKeyAlgorithm`.
- Produces: `AlgorithmMLDSA44 Algorithm = "ML-DSA-44"`, `AlgorithmMLDSA65 Algorithm = "ML-DSA-65"`, `AlgorithmMLDSA87 Algorithm = "ML-DSA-87"`; unexported `mldsaParametersFor(alg Algorithm) (mldsa.Parameters, bool)` and `mldsaAlgorithmFor(params mldsa.Parameters) (Algorithm, bool)`.

- [ ] **Step 1: Write the failing test**

Add `"crypto/mldsa"` to `internal/pki/key_test.go`'s imports, then append:

```go
func TestGenerateKeyMLDSA(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		alg    Algorithm
		params mldsa.Parameters
	}{
		{AlgorithmMLDSA44, mldsa.MLDSA44()},
		{AlgorithmMLDSA65, mldsa.MLDSA65()},
		{AlgorithmMLDSA87, mldsa.MLDSA87()},
	} {
		k, err := GenerateKey(KeyParams{Algorithm: tc.alg})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", tc.alg, err)
		}
		mldsaKey, ok := k.(*mldsa.PrivateKey)
		if !ok {
			t.Fatalf("GenerateKey(%s) returned %T, want *mldsa.PrivateKey", tc.alg, k)
		}
		if mldsaKey.PublicKey().Parameters() != tc.params {
			t.Errorf("GenerateKey(%s) parameters = %v, want %v", tc.alg, mldsaKey.PublicKey().Parameters(), tc.params)
		}
		for _, bad := range []KeyParams{
			{Algorithm: tc.alg, RSABits: 2048},
			{Algorithm: tc.alg, ECDSACurve: "P256"},
		} {
			if _, err := GenerateKey(bad); err == nil {
				t.Errorf("GenerateKey(%+v) returned nil error; want rejection of inapplicable parameters", bad)
			}
		}
		if _, err := GenerateKey(KeyParams{Algorithm: tc.alg, RSABits: 2048}); err == nil || !strings.Contains(err.Error(), "rsa_bits is not valid for algorithm "+string(tc.alg)) {
			t.Errorf("GenerateKey(%s with rsa_bits) error = %v, want message naming rsa_bits and the algorithm", tc.alg, err)
		}
	}
}

func TestDescribeKeyAndPublicKeyAlgorithmMLDSA(t *testing.T) {
	t.Parallel()
	for _, alg := range []Algorithm{AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87} {
		k, err := GenerateKey(KeyParams{Algorithm: alg})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", alg, err)
		}
		params, err := DescribeKey(k)
		if err != nil {
			t.Fatalf("DescribeKey(%s): %v", alg, err)
		}
		if params != (KeyParams{Algorithm: alg}) {
			t.Errorf("DescribeKey(%s) = %+v, want Algorithm only", alg, params)
		}
		got, err := PublicKeyAlgorithm(PublicKeyOf(k))
		if err != nil {
			t.Fatalf("PublicKeyAlgorithm(%s): %v", alg, err)
		}
		if got != alg {
			t.Errorf("PublicKeyAlgorithm(%s) = %q, want %q", alg, got, alg)
		}
		if _, err := PublicKeyAlgorithm(mldsa.MLDSA44()); err == nil {
			t.Error("PublicKeyAlgorithm accepted an mldsa.Parameters value instead of erroring")
		}
	}
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `go test ./internal/pki -run 'MLDSA' -v`
Expected: compile failure, `undefined: AlgorithmMLDSA44`.

- [ ] **Step 3: Implement the constants, helpers, and switch cases**

In `internal/pki/key.go`: add `"crypto/mldsa"` import, the three constants next to the existing three, and the helpers:

```go
func mldsaParametersFor(alg Algorithm) (mldsa.Parameters, bool) {
	switch alg {
	case AlgorithmMLDSA44:
		return mldsa.MLDSA44(), true
	case AlgorithmMLDSA65:
		return mldsa.MLDSA65(), true
	case AlgorithmMLDSA87:
		return mldsa.MLDSA87(), true
	default:
		var zero mldsa.Parameters
		return zero, false
	}
}

func mldsaAlgorithmFor(params mldsa.Parameters) (Algorithm, bool) {
	switch params {
	case mldsa.MLDSA44():
		return AlgorithmMLDSA44, true
	case mldsa.MLDSA65():
		return AlgorithmMLDSA65, true
	case mldsa.MLDSA87():
		return AlgorithmMLDSA87, true
	default:
		return "", false
	}
}
```

Then:
- `GenerateKey`: add `case AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87:` with the same `RSABits`/`ECDSACurve` rejection messages as the Ed25519 case, then `params, _ := mldsaParametersFor(p.Algorithm); return mldsa.GenerateKey(params)`.
- `DescribeKey`: add `case *mldsa.PrivateKey:` returning `KeyParams{Algorithm: alg}` from `mldsaAlgorithmFor(key.PublicKey().Parameters())`; on `!ok` return `fmt.Errorf("unsupported ML-DSA parameter set %v", key.PublicKey().Parameters())`.
- `PublicKeyAlgorithm`: add `case *mldsa.PublicKey:` with the same helper on `key.Parameters()`; on `!ok` return an error naming the parameter set.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./internal/pki -run 'MLDSA|GenerateKey|DescribeKey|PublicKeyAlgorithm' -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/pki/key.go internal/pki/key_test.go
git commit -m "feat(keys): generate and describe ML-DSA keys"
```

---

### Task 2: ML-DSA key encoding, parsing, OpenSSH output, and fingerprint

**Files:**
- Modify: `internal/pki/key.go`
- Test: `internal/pki/key_test.go`

**Interfaces:**
- Consumes: `AlgorithmMLDSA44/65/87`, `GenerateKey`, `PublicKeyOf`, `PublicKeyAlgorithm` from Task 1.
- Produces: `EncodePrivateKeyPEM` accepts `*mldsa.PrivateKey` and emits a `PRIVATE KEY` PKCS#8 block. All other key/encoding functions keep their signatures.

- [ ] **Step 1: Write the failing test**

Add `"golang.org/x/crypto/ssh"` to `internal/pki/key_test.go`'s imports, then append:

```go
func TestMLDSAKeyEncodingRoundTrip(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		alg       Algorithm
		sshPrefix string
	}{
		{AlgorithmMLDSA44, "ssh-mldsa-44 "},
		{AlgorithmMLDSA65, "ssh-mldsa-65 "},
		{AlgorithmMLDSA87, "ssh-mldsa-87 "},
	} {
		k, err := GenerateKey(KeyParams{Algorithm: tc.alg})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", tc.alg, err)
		}

		privPEM, err := EncodePrivateKeyPEM(k)
		if err != nil {
			t.Fatalf("EncodePrivateKeyPEM(%s): %v", tc.alg, err)
		}
		block, _ := pem.Decode(privPEM)
		if block == nil || block.Type != "PRIVATE KEY" {
			t.Fatalf("%s: native PEM block type = %v, want PRIVATE KEY", tc.alg, block)
		}
		pkcs8PEM, err := EncodePrivateKeyPKCS8PEM(k)
		if err != nil {
			t.Fatalf("EncodePrivateKeyPKCS8PEM(%s): %v", tc.alg, err)
		}
		if !bytes.Equal(privPEM, pkcs8PEM) {
			t.Errorf("%s: native PEM differs from PKCS#8 PEM; ML-DSA has only the PKCS#8 encoding", tc.alg)
		}
		parsedKey, err := ParsePrivateKeyPEM(privPEM)
		if err != nil {
			t.Fatalf("ParsePrivateKeyPEM(%s): %v", tc.alg, err)
		}
		if !PublicKeysEqual(PublicKeyOf(parsedKey), PublicKeyOf(k)) {
			t.Errorf("%s: private key did not survive the PEM round trip", tc.alg)
		}

		pubPEM, err := EncodePublicKeyPEM(PublicKeyOf(k))
		if err != nil {
			t.Fatalf("EncodePublicKeyPEM(%s): %v", tc.alg, err)
		}
		pub, err := ParsePublicKeyPEM(pubPEM)
		if err != nil {
			t.Fatalf("ParsePublicKeyPEM(%s): %v", tc.alg, err)
		}
		if !PublicKeysEqual(pub, PublicKeyOf(k)) {
			t.Errorf("%s: public key did not survive the PEM round trip", tc.alg)
		}

		authorized, err := EncodePublicKeyOpenSSH(PublicKeyOf(k))
		if err != nil {
			t.Fatalf("EncodePublicKeyOpenSSH(%s): %v", tc.alg, err)
		}
		if !strings.HasPrefix(string(authorized), tc.sshPrefix) {
			t.Errorf("%s: openssh output does not start with %q: %q", tc.alg, tc.sshPrefix, authorized)
		}
		sshPub, _, _, _, err := ssh.ParseAuthorizedKey(authorized)
		if err != nil {
			t.Fatalf("%s: ssh.ParseAuthorizedKey: %v", tc.alg, err)
		}
		if sshPub.Type() != strings.TrimSuffix(tc.sshPrefix, " ") {
			t.Errorf("%s: parsed ssh key type = %q, want %q", tc.alg, sshPub.Type(), strings.TrimSuffix(tc.sshPrefix, " "))
		}
		fp, err := PublicKeyFingerprintSHA256(PublicKeyOf(k))
		if err != nil {
			t.Fatalf("PublicKeyFingerprintSHA256(%s): %v", tc.alg, err)
		}
		if fp != ssh.FingerprintSHA256(sshPub) {
			t.Errorf("%s: fingerprint %q differs from ssh.FingerprintSHA256 %q", tc.alg, fp, ssh.FingerprintSHA256(sshPub))
		}

		other, err := GenerateKey(KeyParams{Algorithm: tc.alg})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", tc.alg, err)
		}
		if !PublicKeysEqual(PublicKeyOf(k), PublicKeyOf(k)) {
			t.Errorf("%s: PublicKeysEqual said a key differs from itself", tc.alg)
		}
		if PublicKeysEqual(PublicKeyOf(k), PublicKeyOf(other)) {
			t.Errorf("%s: PublicKeysEqual matched two independently generated ML-DSA keys", tc.alg)
		}
	}
}
```

Also extend the existing `TestEmittedKeysAreReadableByOpenSSL` algorithm slice to:

```go
for _, alg := range []Algorithm{AlgorithmRSA, AlgorithmECDSA, AlgorithmED25519, AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87} {
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./internal/pki -run 'MLDSAKeyEncodingRoundTrip|EmittedKeysAreReadableByOpenSSL' -v`
Expected: FAIL — `EncodePrivateKeyPEM` returns `unsupported private key type *mldsa.PrivateKey` (the OpenSSL subtest may already pass).

- [ ] **Step 3: Implement the encoding case**

In `internal/pki/key.go`, add to `EncodePrivateKeyPEM`'s type switch:

```go
	case *mldsa.PrivateKey:
		return EncodePrivateKeyPKCS8PEM(key)
```

No other production change is needed: `ParsePrivateKeyPEM`, `EncodePublicKeyPEM`, `EncodePublicKeyOpenSSH`, and `PublicKeyFingerprintSHA256` already handle `*mldsa.PrivateKey`/`*mldsa.PublicKey` through Go 1.27 and x/crypto.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./internal/pki -run 'MLDSA|EncodePublicKeyOpenSSHAndFingerprint|EmittedKeysAreReadableByOpenSSL' -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/pki/key.go internal/pki/key_test.go
git commit -m "feat(keys): encode ML-DSA keys as PKCS#8 and cover SSH output"
```

---

### Task 3: ML-DSA signature algorithm vocabulary and OIDs

**Files:**
- Modify: `internal/pki/oids.go`
- Test: `internal/pki/oids_test.go`

**Interfaces:**
- Produces: `SignatureAlgorithmByName("ML-DSA-44"|"ML-DSA-65"|"ML-DSA-87")` returns `x509.MLDSA44/65/87`; `SignatureAlgorithmName` returns the reverse; `SignatureAlgorithmNames()` includes all three; the `signature_algorithms` table carries both directions with the RFC 9881 OIDs.

- [ ] **Step 1: Write the failing test**

Append to `internal/pki/oids_test.go` (add `"slices"` to its imports):

```go
func TestSignatureAlgorithmMLDSA(t *testing.T) {
	t.Parallel()
	want := map[string]struct {
		oid string
		alg x509.SignatureAlgorithm
	}{
		"ML-DSA-44": {"2.16.840.1.101.3.4.3.17", x509.MLDSA44},
		"ML-DSA-65": {"2.16.840.1.101.3.4.3.18", x509.MLDSA65},
		"ML-DSA-87": {"2.16.840.1.101.3.4.3.19", x509.MLDSA87},
	}

	var sigs Table
	for _, tbl := range Tables() {
		if tbl.Name == "signature_algorithms" {
			sigs = tbl
		}
	}

	for name, tc := range want {
		alg, err := SignatureAlgorithmByName(name)
		if err != nil {
			t.Fatalf("SignatureAlgorithmByName(%q): %v", name, err)
		}
		if alg != tc.alg {
			t.Errorf("SignatureAlgorithmByName(%q) = %v, want %v", name, alg, tc.alg)
		}
		gotName, err := SignatureAlgorithmName(tc.alg)
		if err != nil {
			t.Fatalf("SignatureAlgorithmName(%v): %v", tc.alg, err)
		}
		if gotName != name {
			t.Errorf("SignatureAlgorithmName(%v) = %q, want %q", tc.alg, gotName, name)
		}
		if oid := sigs.ByName[name]; oid != tc.oid {
			t.Errorf("signature_algorithms.by_name[%q] = %q, want %q", name, oid, tc.oid)
		}
		if back := sigs.ByOID[tc.oid]; back != name {
			t.Errorf("signature_algorithms.by_oid[%q] = %q, want %q", tc.oid, back, name)
		}
		if !slices.Contains(SignatureAlgorithmNames(), name) {
			t.Errorf("SignatureAlgorithmNames() does not include %q", name)
		}
	}
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `go test ./internal/pki -run TestSignatureAlgorithmMLDSA -v`
Expected: FAIL — `unknown signature algorithm "ML-DSA-44"` (table lookups return zero values / empty strings).

- [ ] **Step 3: Implement the table entries**

In `internal/pki/oids.go`, add to `signatureAlgorithms`:

```go
	"ML-DSA-44":     "2.16.840.1.101.3.4.3.17",
	"ML-DSA-65":     "2.16.840.1.101.3.4.3.18",
	"ML-DSA-87":     "2.16.840.1.101.3.4.3.19",
```

and to `signatureAlgorithmValues`:

```go
	"ML-DSA-44":     x509.MLDSA44,
	"ML-DSA-65":     x509.MLDSA65,
	"ML-DSA-87":     x509.MLDSA87,
```

The keys are the exact strings `x509.SignatureAlgorithm.String()` returns (`"ML-DSA-44"` etc.), so `SignatureAlgorithmName`'s `a.String()` lookup continues to work.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./internal/pki -run 'SignatureAlgorithm|Tables' -v`
Expected: PASS (including the existing `TestTablesAreBidirectional` and `TestSignatureAlgorithmTableIsNotBijective`).

- [ ] **Step 5: Commit**

```bash
git add internal/pki/oids.go internal/pki/oids_test.go
git commit -m "feat(oids): register ML-DSA signature algorithm OIDs"
```

---

### Task 4: Signature algorithm defaults and parameter-set matching

**Files:**
- Modify: `internal/pki/sign.go`
- Test: `internal/pki/sign_test.go`

**Interfaces:**
- Consumes: `AlgorithmMLDSA44/65/87`, `mldsaParametersFor`, `mldsaAlgorithmFor` (Task 1); the ML-DSA OID entries (Task 3).
- Produces: `DefaultSignatureAlgorithm(*mldsa.PrivateKey)` returns `x509.MLDSA44/65/87`; `resolveSignatureAlgorithm` enforces exact parameter-set matching for ML-DSA.

- [ ] **Step 1: Write the failing tests**

In `internal/pki/sign_test.go`, add three rows to `TestDefaultSignatureAlgorithm`'s table:

```go
		{KeyParams{Algorithm: AlgorithmMLDSA44}, x509.MLDSA44},
		{KeyParams{Algorithm: AlgorithmMLDSA65}, x509.MLDSA65},
		{KeyParams{Algorithm: AlgorithmMLDSA87}, x509.MLDSA87},
```

Add `"crypto/mldsa"` to the imports if the test below needs it (it does not; keys come from `GenerateKey`). Append:

```go
func TestResolveSignatureAlgorithmRejectsMLDSAParameterMismatch(t *testing.T) {
	t.Parallel()
	key65, err := GenerateKey(KeyParams{Algorithm: AlgorithmMLDSA65})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	keyEC, err := GenerateKey(KeyParams{Algorithm: AlgorithmECDSA})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	keyRSA, err := GenerateKey(KeyParams{Algorithm: AlgorithmRSA})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	for _, tc := range []struct {
		name      string
		requested x509.SignatureAlgorithm
		key       crypto.Signer
		want      string
	}{
		{
			name:      "ML-DSA-44 signature with ML-DSA-65 key",
			requested: x509.MLDSA44,
			key:       key65,
			want:      "signature algorithm ML-DSA-44 requires a signing key of the same ML-DSA parameter set, but the signing key is ML-DSA-65",
		},
		{
			name:      "ML-DSA-87 signature with ML-DSA-65 key",
			requested: x509.MLDSA87,
			key:       key65,
			want:      "signature algorithm ML-DSA-87 requires a signing key of the same ML-DSA parameter set, but the signing key is ML-DSA-65",
		},
		{
			name:      "ML-DSA-65 signature with ECDSA key",
			requested: x509.MLDSA65,
			key:       keyEC,
			want:      "requires a ML-DSA signing key, but the signing key is ECDSA",
		},
		{
			name:      "RSA signature with ML-DSA-65 key",
			requested: x509.SHA256WithRSA,
			key:       key65,
			want:      "requires a RSA signing key, but the signing key is ML-DSA",
		},
		{
			name:      "ML-DSA-44 signature with RSA key",
			requested: x509.MLDSA44,
			key:       keyRSA,
			want:      "requires a ML-DSA signing key, but the signing key is RSA",
		},
	} {
		if _, err := resolveSignatureAlgorithm(tc.requested, tc.key); err == nil {
			t.Errorf("%s: resolveSignatureAlgorithm returned nil error", tc.name)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %q, want it to contain %q", tc.name, err, tc.want)
		}
	}

	// The matching parameter set is accepted, both as requested and as default.
	if got, err := resolveSignatureAlgorithm(x509.MLDSA65, key65); err != nil || got != x509.MLDSA65 {
		t.Errorf("resolveSignatureAlgorithm(ML-DSA-65, ML-DSA-65 key) = %v, %v; want ML-DSA-65, nil", got, err)
	}
	if got, err := resolveSignatureAlgorithm(x509.UnknownSignatureAlgorithm, key65); err != nil || got != x509.MLDSA65 {
		t.Errorf("resolveSignatureAlgorithm(default, ML-DSA-65 key) = %v, %v; want ML-DSA-65, nil", got, err)
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./internal/pki -run 'DefaultSignatureAlgorithm|ResolveSignatureAlgorithmRejectsMLDSAParameterMismatch|SignatureAlgorithmKeyTypesCoversEveryOfferedAlgorithm' -v`
Expected: FAIL — `DefaultSignatureAlgorithm` rejects `*mldsa.PrivateKey` as unsupported signing key type; `TestSignatureAlgorithmKeyTypesCoversEveryOfferedAlgorithm` reports ML-DSA entries with no key family.

- [ ] **Step 3: Implement the resolution changes**

In `internal/pki/sign.go` add `"crypto/mldsa"` to imports, then:

- `DefaultSignatureAlgorithm`: add

```go
	case *mldsa.PrivateKey:
		return mldsaDefaultSignatureAlgorithm(key.PublicKey().Parameters())
```

and a helper:

```go
func mldsaDefaultSignatureAlgorithm(params mldsa.Parameters) (x509.SignatureAlgorithm, error) {
	switch params {
	case mldsa.MLDSA44():
		return x509.MLDSA44, nil
	case mldsa.MLDSA65():
		return x509.MLDSA65, nil
	case mldsa.MLDSA87():
		return x509.MLDSA87, nil
	default:
		return x509.UnknownSignatureAlgorithm, fmt.Errorf("unsupported ML-DSA parameter set %v", params)
	}
}
```

- `signatureAlgorithmKeyTypes` derivation switch: add

```go
		case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
			m[a] = x509.MLDSA
```

- `publicKeyAlgorithmOf`: add

```go
	case *mldsa.PrivateKey:
		return x509.MLDSA, nil
```

- `resolveSignatureAlgorithm`: after the existing `if needs != have { ... }` block, add

```go
	if needs == x509.MLDSA {
		def, err := DefaultSignatureAlgorithm(signerKey)
		if err != nil {
			return x509.UnknownSignatureAlgorithm, err
		}
		if requested != def {
			return x509.UnknownSignatureAlgorithm, fmt.Errorf(
				"signature algorithm %v requires a signing key of the same ML-DSA parameter set, but the signing key is %v",
				requested, def)
		}
	}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./internal/pki -run 'SignatureAlgorithm|DefaultSignatureAlgorithm' -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/pki/sign.go internal/pki/sign_test.go
git commit -m "feat(sign): resolve ML-DSA signatures by parameter set"
```

---

### Task 5: ML-DSA certificate, CSR, CRL, and drift paths

**Files:**
- Test: `internal/pki/sign_test.go`
- Test: `internal/pki/crl_test.go`
- Test: `internal/pki/compare_test.go`

**Interfaces:**
- Consumes: `GenerateKey`, `CreateCertificate`, `CreateCertRequest`, `DefaultSignatureAlgorithm`, `CreateCRL`, `CompareCertificate`, and the test helpers `testCA`, `testLeafWithAlgorithm`, `keyIDOf`, `opensslText`, `opensslCRLText`, `opensslRun`, `requireOpenSSL`.
- Produces: verified integration coverage; no new production API expected.

- [ ] **Step 1: Write the failing tests**

Append to `internal/pki/sign_test.go` (add `"os"` if not already imported; it is already imported):

```go
func TestCreateCertificateMLDSAChain(t *testing.T) {
	t.Parallel()
	now := time.Now()

	makeCA := func(t *testing.T, alg Algorithm, cn string) (*x509.Certificate, crypto.Signer) {
		t.Helper()
		key, err := GenerateKey(KeyParams{Algorithm: alg})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", alg, err)
		}
		serial, err := RandomSerial()
		if err != nil {
			t.Fatalf("RandomSerial: %v", err)
		}
		certPEM, err := CreateCertificate(CertTemplate{
			Subject:          NamedSubject{CommonName: cn}.Expand(),
			Serial:           serial,
			NotBefore:        now.Add(-time.Hour),
			NotAfter:         now.Add(24 * time.Hour),
			BasicConstraints: &BasicConstraints{CA: true, Critical: true},
			KeyUsage:         DefaultCAKeyUsagePtr(),
		}, PublicKeyOf(key), nil, key)
		if err != nil {
			t.Fatalf("CreateCertificate(%s): %v", alg, err)
		}
		cert, err := ParseCertificatePEM(certPEM)
		if err != nil {
			t.Fatalf("ParseCertificatePEM(%s): %v", alg, err)
		}
		return cert, key
	}

	makeLeaf := func(t *testing.T, alg Algorithm, ca *x509.Certificate, caKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
		t.Helper()
		key, err := GenerateKey(KeyParams{Algorithm: alg})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", alg, err)
		}
		serial, err := RandomSerial()
		if err != nil {
			t.Fatalf("RandomSerial: %v", err)
		}
		certPEM, err := CreateCertificate(CertTemplate{
			Subject:          NamedSubject{CommonName: "leaf-" + string(alg)}.Expand(),
			Serial:           serial,
			NotBefore:        now.Add(-time.Hour),
			NotAfter:         now.Add(24 * time.Hour),
			BasicConstraints: &BasicConstraints{CA: false, Critical: true},
			KeyUsage:         DefaultLeafKeyUsagePtr(),
		}, PublicKeyOf(key), ca, caKey)
		if err != nil {
			t.Fatalf("CreateCertificate(leaf %s): %v", alg, err)
		}
		cert, err := ParseCertificatePEM(certPEM)
		if err != nil {
			t.Fatalf("ParseCertificatePEM(leaf %s): %v", alg, err)
		}
		return cert, key
	}

	mlCA, mlCAKey := makeCA(t, AlgorithmMLDSA65, "ml-ca")
	if mlCA.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("ML-DSA CA signature algorithm = %v, want ML-DSA-65", mlCA.SignatureAlgorithm)
	}
	if mlCA.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("ML-DSA CA public key algorithm = %v, want ML-DSA", mlCA.PublicKeyAlgorithm)
	}
	if got, ok := mlCA.PublicKey.(*mldsa.PublicKey); !ok || got.Parameters() != mldsa.MLDSA65() {
		t.Fatalf("ML-DSA CA public key = %T, want *mldsa.PublicKey ML-DSA-65", mlCA.PublicKey)
	}
	if err := mlCA.CheckSignatureFrom(mlCA); err != nil {
		t.Fatalf("ML-DSA self-signed CA does not verify: %v", err)
	}
	if !bytes.Equal(mlCA.SubjectKeyId, keyIDOf(t, mlCA.PublicKey)) {
		t.Error("ML-DSA CA subjectKeyIdentifier does not match the key identifier of its public key")
	}

	// Mixed chains: PQ CA with classical leaf, classical CA with PQ leaf, PQ CA with PQ leaf.
	ecCA, ecCAKey := testCA(t, nil, nil, "ec-ca")
	for _, tc := range []struct {
		name string
		alg  Algorithm
		ca   *x509.Certificate
		key  crypto.Signer
	}{
		{"ML-DSA CA issues ECDSA leaf", AlgorithmECDSA, mlCA, mlCAKey},
		{"ECDSA CA issues ML-DSA-44 leaf", AlgorithmMLDSA44, ecCA, ecCAKey},
		{"ML-DSA CA issues ML-DSA-87 leaf", AlgorithmMLDSA87, mlCA, mlCAKey},
	} {
		leaf, _ := makeLeaf(t, tc.alg, tc.ca, tc.key)
		if err := leaf.CheckSignatureFrom(tc.ca); err != nil {
			t.Errorf("%s: leaf does not verify against CA: %v", tc.name, err)
		}
		if got, err := PublicKeyAlgorithm(leaf.PublicKey); err != nil || got != tc.alg {
			t.Errorf("%s: leaf PublicKeyAlgorithm = %q, %v; want %q", tc.name, got, err, tc.alg)
		}
	}

	// openssl agrees with the generated ML-DSA chain.
	bin := requireOpenSSL(t)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	leafPath := filepath.Join(dir, "leaf.pem")
	leaf, _ := makeLeaf(t, AlgorithmMLDSA44, mlCA, mlCAKey)
	if err := os.WriteFile(caPath, EncodeCertificatePEM(mlCA.Raw), 0o600); err != nil {
		t.Fatalf("writing CA PEM: %v", err)
	}
	if err := os.WriteFile(leafPath, EncodeCertificatePEM(leaf.Raw), 0o600); err != nil {
		t.Fatalf("writing leaf PEM: %v", err)
	}
	if out, err := exec.Command(bin, "verify", "-CAfile", caPath, leafPath).CombinedOutput(); err != nil {
		t.Errorf("openssl verify rejected the ML-DSA chain: %v\n%s", err, out)
	}
	text := opensslText(t, EncodeCertificatePEM(leaf.Raw))
	for _, want := range []string{"Signature Algorithm: ML-DSA-65", "Public Key Algorithm: ML-DSA-44"} {
		if !strings.Contains(text, want) {
			t.Errorf("openssl x509 -text output does not contain %q:\n%s", want, text)
		}
	}
}

func TestCreateCertRequestMLDSA(t *testing.T) {
	t.Parallel()
	for _, alg := range []Algorithm{AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87} {
		key, err := GenerateKey(KeyParams{Algorithm: alg})
		if err != nil {
			t.Fatalf("GenerateKey(%s): %v", alg, err)
		}
		pemBytes, err := CreateCertRequest(key, CertRequestTemplate{
			Subject: NamedSubject{CommonName: "ml-dsa-request"}.Expand(),
		})
		if err != nil {
			t.Fatalf("CreateCertRequest(%s): %v", alg, err)
		}
		csr, err := ParseCertRequestPEM(pemBytes)
		if err != nil {
			t.Fatalf("ParseCertRequestPEM(%s): %v", alg, err)
		}
		if csr.PublicKeyAlgorithm != x509.MLDSA {
			t.Errorf("%s: CSR public key algorithm = %v, want ML-DSA", alg, csr.PublicKeyAlgorithm)
		}
		want, err := DefaultSignatureAlgorithm(key)
		if err != nil {
			t.Fatalf("DefaultSignatureAlgorithm(%s): %v", alg, err)
		}
		if csr.SignatureAlgorithm != want {
			t.Errorf("%s: CSR signature algorithm = %v, want %v", alg, csr.SignatureAlgorithm, want)
		}
		got, err := PublicKeyAlgorithm(csr.PublicKey)
		if err != nil || got != alg {
			t.Errorf("%s: PublicKeyAlgorithm(csr.PublicKey) = %q, %v; want %q", alg, got, err, alg)
		}
	}

	key, err := GenerateKey(KeyParams{Algorithm: AlgorithmMLDSA65})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	csrPEM, err := CreateCertRequest(key, CertRequestTemplate{
		Subject: NamedSubject{CommonName: "ml-dsa-request"}.Expand(),
	})
	if err != nil {
		t.Fatalf("CreateCertRequest: %v", err)
	}
	out := opensslRun(t, csrPEM, "req", "-noout", "-verify")
	if !strings.Contains(out, "verify OK") {
		t.Errorf("openssl req -verify did not confirm the ML-DSA CSR signature:\n%s", out)
	}
}
```

Add `"crypto/mldsa"`, `"os/exec"` to `internal/pki/sign_test.go` imports (it already imports `os` and `path/filepath`).

In `internal/pki/crl_test.go`, append:

```go
func TestCreateCRLWithMLDSACA(t *testing.T) {
	t.Parallel()
	caKey, err := GenerateKey(KeyParams{Algorithm: AlgorithmMLDSA65})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, err := RandomSerial()
	if err != nil {
		t.Fatalf("RandomSerial: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	caPEM, err := CreateCertificate(CertTemplate{
		Subject:          NamedSubject{CommonName: "ml-dsa-ca"}.Expand(),
		Serial:           serial,
		NotBefore:        now.Add(-time.Hour),
		NotAfter:         now.Add(24 * time.Hour),
		BasicConstraints: &BasicConstraints{CA: true, Critical: true},
		KeyUsage:         DefaultCAKeyUsagePtr(),
	}, PublicKeyOf(caKey), nil, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	ca, err := ParseCertificatePEM(caPEM)
	if err != nil {
		t.Fatalf("ParseCertificatePEM: %v", err)
	}

	for _, requested := range []x509.SignatureAlgorithm{x509.UnknownSignatureAlgorithm, x509.MLDSA65} {
		crlPEM, err := CreateCRL(CRLTemplate{
			Number:             big.NewInt(1),
			ThisUpdate:         now.Add(-time.Minute),
			NextUpdate:         now.Add(time.Hour),
			Revoked:            []RevokedCert{{Serial: big.NewInt(0x2001), RevokedAt: now, Reason: "keyCompromise"}},
			SignatureAlgorithm: requested,
		}, ca, caKey)
		if err != nil {
			t.Fatalf("CreateCRL(%v): %v", requested, err)
		}
		crl, err := ParseCRLPEM(crlPEM)
		if err != nil {
			t.Fatalf("ParseCRLPEM: %v", err)
		}
		if crl.SignatureAlgorithm != x509.MLDSA65 {
			t.Errorf("CRL signature algorithm = %v, want ML-DSA-65", crl.SignatureAlgorithm)
		}
		if err := crl.CheckSignatureFrom(ca); err != nil {
			t.Errorf("ML-DSA CRL does not verify against its CA: %v", err)
		}
		if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(big.NewInt(0x2001)) != 0 {
			t.Errorf("CRL revoked entries = %+v, want serial 0x2001", crl.RevokedCertificateEntries)
		}
		if text := opensslCRLText(t, crlPEM); !strings.Contains(text, "Signature Algorithm: ML-DSA-65") {
			t.Errorf("openssl crl -text does not report ML-DSA-65:\n%s", text)
		}
	}
}
```

In `internal/pki/compare_test.go`, append:

```go
func TestCompareCertificateNoDriftOnMLDSACertificate(t *testing.T) {
	t.Parallel()
	ca, caKey := testCA(t, nil, nil, "homelab-ca")
	leafKey, err := GenerateKey(KeyParams{Algorithm: AlgorithmMLDSA65})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	serial, err := RandomSerial()
	if err != nil {
		t.Fatalf("RandomSerial: %v", err)
	}
	tpl := CertTemplate{
		Subject:          NamedSubject{CommonName: "leaf-ml-dsa"}.Expand(),
		Serial:           serial,
		NotBefore:        now.Add(-time.Hour),
		NotAfter:         now.Add(24 * time.Hour),
		BasicConstraints: &BasicConstraints{CA: false, Critical: true},
		KeyUsage:         DefaultLeafKeyUsagePtr(),
		ExtKeyUsage:      &ExtKeyUsage{Usages: []string{"clientAuth"}},
	}
	certPEM, err := CreateCertificate(tpl, PublicKeyOf(leafKey), ca, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	actual, err := ParseCertificatePEM(certPEM)
	if err != nil {
		t.Fatalf("ParseCertificatePEM: %v", err)
	}
	drift, err := CompareCertificate(CompareInput{
		Desired:          tpl,
		Actual:           actual,
		CA:               ca,
		DesiredPublicKey: PublicKeyOf(leafKey),
	})
	if err != nil {
		t.Fatalf("CompareCertificate: %v", err)
	}
	if len(drift) != 0 {
		t.Errorf("CompareCertificate reported drift on an unchanged ML-DSA certificate: %v", drift)
	}

	otherKey, err := GenerateKey(KeyParams{Algorithm: AlgorithmMLDSA65})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	drift, err = CompareCertificate(CompareInput{
		Desired:          tpl,
		Actual:           actual,
		CA:               ca,
		DesiredPublicKey: PublicKeyOf(otherKey),
	})
	if err != nil {
		t.Fatalf("CompareCertificate with a different key: %v", err)
	}
	if len(drift) == 0 {
		t.Error("CompareCertificate reported no drift when the desired ML-DSA public key differs")
	}
}
```

For the second call, the issuing CA's signature over `actual` still verifies because `CompareInput.CA` is unchanged; the public-key comparison is what must differ. If `CompareCertificate` returns early on the public-key drift before signature check, fine; if it also checks signature, it still verifies.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./internal/pki -run 'MLDSA' -v`
Expected: FAIL for the new tests only if Task 4 changes are absent; with Tasks 1–4 complete they should mostly pass — treat any failure as a real gap in the implementation and fix it in this task (for example, an unexpected x509 behavior). The test command must exit 0 before proceeding.

- [ ] **Step 3: Fix any gap the tests reveal**

Expected: none; if there is one, the narrowest fix in `internal/pki` with no change to the public API beyond what the spec allows.

- [ ] **Step 4: Run the package tests**

Run: `go test ./internal/pki -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/pki/sign_test.go internal/pki/crl_test.go internal/pki/compare_test.go
git commit -m "test(pki): cover ML-DSA certificates, CSRs, CRLs, and drift"
```

---

### Task 6: Provider `pki_private_key` ML-DSA support

**Files:**
- Modify: `internal/provider/resource_private_key.go`
- Test: `internal/provider/resource_private_key_test.go`

**Interfaces:**
- Consumes: `pki.AlgorithmMLDSA44/65/87`, `GenerateKey`, `DescribeKey`, `EncodePrivateKeyPEM`, `EncodePublicKeyOpenSSH`, `PublicKeyFingerprintSHA256` from Tasks 1–2.
- Produces: `pki_private_key.algorithm` accepts `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`; schema descriptions updated.

- [ ] **Step 1: Write the failing tests**

Append to `internal/provider/resource_private_key_test.go`:

```go
func TestAccPrivateKeyMLDSA(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		TerraformVersionChecks:   testAccVersionChecks,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pki_private_key" "m44" { algorithm = "ML-DSA-44" }
resource "pki_private_key" "m65" { algorithm = "ML-DSA-65" }
resource "pki_private_key" "m87" { algorithm = "ML-DSA-87" }
`,
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("pki_private_key.m44", tfjsonpath.New("algorithm"), knownvalue.StringExact("ML-DSA-44")),
				statecheck.ExpectKnownValue("pki_private_key.m44", tfjsonpath.New("private_key_pem"),
					knownvalue.StringRegexp(regexp.MustCompile(`^-----BEGIN PRIVATE KEY-----`))),
				statecheck.ExpectKnownValue("pki_private_key.m44", tfjsonpath.New("public_key_openssh"),
					knownvalue.StringRegexp(regexp.MustCompile(`^ssh-mldsa-44 `))),
				statecheck.ExpectKnownValue("pki_private_key.m65", tfjsonpath.New("algorithm"), knownvalue.StringExact("ML-DSA-65")),
				statecheck.ExpectKnownValue("pki_private_key.m65", tfjsonpath.New("public_key_openssh"),
					knownvalue.StringRegexp(regexp.MustCompile(`^ssh-mldsa-65 `))),
				statecheck.ExpectKnownValue("pki_private_key.m65", tfjsonpath.New("public_key_fingerprint_sha256"),
					knownvalue.StringRegexp(regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`))),
				statecheck.ExpectKnownValue("pki_private_key.m87", tfjsonpath.New("algorithm"), knownvalue.StringExact("ML-DSA-87")),
				statecheck.ExpectKnownValue("pki_private_key.m87", tfjsonpath.New("public_key_openssh"),
					knownvalue.StringRegexp(regexp.MustCompile(`^ssh-mldsa-87 `))),
				statecheck.ExpectKnownValue("pki_private_key.m65", tfjsonpath.New("rsa_bits"), knownvalue.Null()),
				statecheck.ExpectKnownValue("pki_private_key.m65", tfjsonpath.New("ecdsa_curve"), knownvalue.Null()),
				statecheck.ExpectSensitiveValue("pki_private_key.m65", tfjsonpath.New("private_key_pem")),
			},
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}

func TestAccPrivateKeyImportMLDSA(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "mldsa65.key")

	resource.Test(t, resource.TestCase{
		PreCheck:               func() { testAccPreCheck(t) },
		TerraformVersionChecks: testAccVersionChecks,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "pki_private_key" "origin" {
  algorithm = "ML-DSA-65"
}

resource "local_sensitive_file" "key" {
  filename        = %q
  content         = pki_private_key.origin.private_key_pem
  file_permission = "0600"
}
`, keyPath),
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				ExternalProviders: map[string]resource.ExternalProvider{
					"local": {Source: "hashicorp/local"},
				},
			},
			{
				Config: `resource "pki_private_key" "imported" {
  algorithm = "ML-DSA-65"
}`,
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				ResourceName:             "pki_private_key.imported",
				ImportState:              true,
				ImportStateId:            "file://" + keyPath,
				ImportStateVerify:        false,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 {
						return fmt.Errorf("expected 1 imported instance, got %d", len(states))
					}
					attrs := states[0].Attributes
					if attrs["algorithm"] != "ML-DSA-65" {
						return fmt.Errorf("algorithm = %q, want ML-DSA-65", attrs["algorithm"])
					}
					if v := attrs["rsa_bits"]; v != "" && v != "null" {
						return fmt.Errorf("rsa_bits = %q, want null for an ML-DSA key", v)
					}
					if v := attrs["ecdsa_curve"]; v != "" && v != "null" {
						return fmt.Errorf("ecdsa_curve = %q, want null for an ML-DSA key", v)
					}
					if !strings.HasPrefix(attrs["public_key_openssh"], "ssh-mldsa-65 ") {
						return fmt.Errorf("public_key_openssh = %q, want ssh-mldsa-65 prefix", attrs["public_key_openssh"])
					}
					if attrs["public_key_fingerprint_sha256"] == "" {
						return fmt.Errorf("public_key_fingerprint_sha256 is empty after import")
					}
					return nil
				},
			},
		},
	})
}
```

Add `"strings"` to the test file imports if absent. Extend `TestAccPrivateKeyRejectsInvalidConfig`'s map with:

```go
		"rsa_bits on mldsa": {
			config: `resource "pki_private_key" "test" {
  algorithm = "ML-DSA-65"
  rsa_bits  = 2048
}`,
			expect: regexp.MustCompile(`rsa_bits is not valid for algorithm ML-DSA-65`),
		},
		"curve on mldsa": {
			config: `resource "pki_private_key" "test" {
  algorithm   = "ML-DSA-65"
  ecdsa_curve = "P256"
}`,
			expect: regexp.MustCompile(`ecdsa_curve is not valid for algorithm ML-DSA-65`),
		},
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `make testacc TESTARGS='-run TestAccPrivateKeyMLDSA|TestAccPrivateKeyImportMLDSA|TestAccPrivateKeyRejectsInvalidConfig'`
Expected: FAIL — the algorithm validator rejects `ML-DSA-65`.

- [ ] **Step 3: Implement the schema changes**

In `internal/provider/resource_private_key.go`:
- Change the `algorithm` validator to `stringvalidator.OneOf("RSA", "ECDSA", "ED25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")`.
- Change the `algorithm` description to: `"The key algorithm: one of `RSA`, `ECDSA`, `ED25519`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`. Changing this value replaces the key."`
- Change the `private_key_pem` description to mention PKCS#8 for ML-DSA as well as Ed25519: `"The private key in its algorithm's conventional legacy PEM encoding: PKCS#1 (`RSA PRIVATE KEY`) for RSA, SEC1 (`EC PRIVATE KEY`) for ECDSA, or PKCS#8 (`PRIVATE KEY`) for Ed25519 and ML-DSA, which have no legacy encoding of their own."`

- [ ] **Step 4: Run the tests to verify they pass**

Run: `make testacc TESTARGS='-run TestAccPrivateKey'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/provider/resource_private_key.go internal/provider/resource_private_key_test.go
git commit -m "feat(private_key): support ML-DSA algorithms"
```

---

### Task 7: Provider certificate, CA, CSR, CRL, and data-source surfaces

**Files:**
- Modify: `internal/provider/data_source_certificate.go`
- Modify: `internal/provider/data_source_cert_request.go`
- Modify: `internal/provider/resource_cert_request.go`
- Test: `internal/provider/resource_certificate_authority_test.go`
- Test: `internal/provider/resource_certificate_test.go`
- Test: `internal/provider/resource_cert_request_test.go`
- Test: `internal/provider/resource_crl_test.go`
- Test: `internal/provider/data_source_certificate_test.go`
- Test: `internal/provider/data_source_oids_test.go`

**Interfaces:**
- Consumes: `pki.SignatureAlgorithmNames()`, `pki.SignatureAlgorithmByName`, `pki.PublicKeyAlgorithm`, `pki.GenerateKey` from Tasks 1–4.
- Produces: `signature_algorithm` values and `public_key_algorithm` outputs for ML-DSA across all resources and data sources.

- [ ] **Step 1: Write the failing acceptance tests**

Append to `internal/provider/resource_certificate_authority_test.go`:

```go
func TestAccCertificateAuthorityMLDSA(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		TerraformVersionChecks:   testAccVersionChecks,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pki_private_key" "ca" {
  algorithm = "ML-DSA-65"
}

resource "pki_certificate_authority" "root" {
  private_key_pem = pki_private_key.ca.private_key_pem
  validity        = "87600h"
  subject {
    common_name = "ml-dsa-root"
  }
}

data "pki_certificate" "decoded" {
  content_pem = pki_certificate_authority.root.certificate_pem
}
`,
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("pki_certificate_authority.root",
					tfjsonpath.New("signature_algorithm"), knownvalue.StringExact("ML-DSA-65")),
				statecheck.ExpectKnownValue("data.pki_certificate.decoded",
					tfjsonpath.New("public_key_algorithm"), knownvalue.StringExact("ML-DSA-65")),
				statecheck.ExpectKnownValue("data.pki_certificate.decoded",
					tfjsonpath.New("signature_algorithm"), knownvalue.StringExact("ML-DSA-65")),
			},
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}

func TestAccCertificateAuthorityRejectsMLDSAParameterMismatch(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		TerraformVersionChecks:   testAccVersionChecks,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pki_private_key" "ca" {
  algorithm = "ML-DSA-65"
}

resource "pki_certificate_authority" "root" {
  private_key_pem    = pki_private_key.ca.private_key_pem
  signature_algorithm = "ML-DSA-44"
  validity           = "87600h"
  subject { common_name = "ml-dsa-root" }
}
`,
			ExpectError: regexp.MustCompile(`signature algorithm ML-DSA-44 requires a signing key of the same ML-DSA parameter set, but the signing key is ML-DSA-65`),
		}},
	})
}
```

No import changes are needed in `resource_certificate_authority_test.go`: `regexp`, `knownvalue`, `plancheck`, `statecheck`, and `tfjsonpath` are already imported.

Append to `internal/provider/resource_certificate_test.go`:

```go
func TestAccCertificateMLDSA(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		TerraformVersionChecks:   testAccVersionChecks,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pki_private_key" "ca" {
  algorithm = "ML-DSA-65"
}

resource "pki_certificate_authority" "root" {
  private_key_pem = pki_private_key.ca.private_key_pem
  validity        = "87600h"
  subject { common_name = "ml-dsa-root" }
}

resource "pki_private_key" "leaf" {
  algorithm = "ML-DSA-44"
}

resource "pki_cert_request" "leaf" {
  private_key_pem = pki_private_key.leaf.private_key_pem
  subject { common_name = "ml-dsa-leaf" }
}

resource "pki_certificate" "leaf" {
  ca_certificate_pem = pki_certificate_authority.root.certificate_pem
  ca_private_key_pem = pki_private_key.ca.private_key_pem
  csr_pem            = pki_cert_request.leaf.cert_request_pem
  validity           = "8760h"
  key_usage { usages = ["digitalSignature"] }
}

data "pki_certificate" "leaf" {
  content_pem = pki_certificate.leaf.certificate_pem
}
`,
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("pki_certificate.leaf",
					tfjsonpath.New("signature_algorithm"), knownvalue.StringExact("ML-DSA-65")),
				statecheck.ExpectKnownValue("data.pki_certificate.leaf",
					tfjsonpath.New("public_key_algorithm"), knownvalue.StringExact("ML-DSA-44")),
				statecheck.ExpectKnownValue("data.pki_certificate.leaf",
					tfjsonpath.New("signature_algorithm"), knownvalue.StringExact("ML-DSA-65")),
			},
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}
```

Append to `internal/provider/resource_cert_request_test.go`:

```go
func TestAccCertRequestMLDSA(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		TerraformVersionChecks:   testAccVersionChecks,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pki_private_key" "test" {
  algorithm = "ML-DSA-65"
}

resource "pki_cert_request" "test" {
  private_key_pem = pki_private_key.test.private_key_pem
  subject { common_name = "ml-dsa-csr" }
}

data "pki_cert_request" "test" {
  content_pem = pki_cert_request.test.cert_request_pem
}
`,
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("pki_cert_request.test",
					tfjsonpath.New("signature_algorithm"), knownvalue.StringExact("ML-DSA-65")),
				statecheck.ExpectKnownValue("data.pki_cert_request.test",
					tfjsonpath.New("public_key_algorithm"), knownvalue.StringExact("ML-DSA-65")),
				statecheck.ExpectKnownValue("data.pki_cert_request.test",
					tfjsonpath.New("signature_algorithm"), knownvalue.StringExact("ML-DSA-65")),
				statecheck.ExpectKnownValue("data.pki_cert_request.test",
					tfjsonpath.New("signature_valid"), knownvalue.Bool(true)),
			},
		}},
	})
}
```

Append to `internal/provider/resource_crl_test.go`:

```go
func TestAccCRLMLDSA(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		TerraformVersionChecks:   testAccVersionChecks,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pki_private_key" "ca" {
  algorithm = "ML-DSA-65"
}

resource "pki_certificate_authority" "root" {
  private_key_pem = pki_private_key.ca.private_key_pem
  validity        = "87600h"
  subject { common_name = "ml-dsa-root" }
  key_usage { usages = ["keyCertSign", "crlSign"] }
}

resource "pki_crl" "test" {
  ca_certificate_pem = pki_certificate_authority.root.certificate_pem
  ca_private_key_pem = pki_private_key.ca.private_key_pem
  next_update        = "168h"
  revoked {
    serial_number = "0x2001"
    reason        = "keyCompromise"
    revoked_at    = "2026-06-01T00:00:00Z"
  }
}
`,
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("pki_crl.test",
					tfjsonpath.New("signature_algorithm"), knownvalue.StringExact("ML-DSA-65")),
				statecheck.ExpectKnownValue("pki_crl.test", tfjsonpath.New("crl_pem"),
					knownvalue.StringRegexp(regexp.MustCompile(`^-----BEGIN X509 CRL-----`))),
			},
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}
```

Add to `internal/provider/data_source_oids_test.go` inside `TestAccDataSourceOIDs`'s `ConfigStateChecks`:

```go
				statecheck.ExpectKnownValue("data.pki_oids.std",
					tfjsonpath.New("signature_algorithms").AtMapKey("by_name").AtMapKey("ML-DSA-65"),
					knownvalue.StringExact("2.16.840.1.101.3.4.3.18")),
				statecheck.ExpectKnownValue("data.pki_oids.std",
					tfjsonpath.New("signature_algorithms").AtMapKey("by_oid").AtMapKey("2.16.840.1.101.3.4.3.19"),
					knownvalue.StringExact("ML-DSA-87")),
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `make testacc TESTARGS='-run "TestAccCertificateAuthorityMLDSA|TestAccCertificateAuthorityRejectsMLDSAParameterMismatch|TestAccCertificateMLDSA|TestAccCertRequestMLDSA|TestAccCRLMLDSA|TestAccDataSourceOIDs"'`
Expected: FAIL — descriptions aside, the `pki_private_key` algorithm validator is already updated in Task 6, so these may pass before the description edits; if they pass, continue to Step 3 for the description updates and re-run at Step 4.

- [ ] **Step 3: Update descriptions**

- `internal/provider/data_source_certificate.go` and `internal/provider/data_source_cert_request.go`: change `"The public key's algorithm: `RSA`, `ECDSA`, or `ED25519`."` to `"The public key's algorithm: `RSA`, `ECDSA`, `ED25519`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`."`
- `internal/provider/resource_cert_request.go` `signature_algorithm` description: after the ECDSA sentence add `", and for ML-DSA its parameter-set algorithm (ML-DSA-44, ML-DSA-65, or ML-DSA-87) before the sentence ending \"The resolved name is written back to state.\"` — write it as natural prose, for example:

```go
					"algorithm for the key is chosen: SHA-256 with RSA, Ed25519's pure algorithm, " +
					"for ECDSA the hash matched to the curve's field size (P-256 to SHA-256, " +
					"P-384 to SHA-384, P-521 to SHA-512), and for ML-DSA the key's parameter set " +
					"(ML-DSA-44, ML-DSA-65, or ML-DSA-87). The resolved name is written back to " +
					"state. Changing this value replaces the request.",
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `make testacc TESTARGS='-run "TestAccCertificate|TestAccCertRequest|TestAccCRL|TestAccDataSourceOIDs"'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/provider/data_source_certificate.go internal/provider/data_source_cert_request.go internal/provider/resource_cert_request.go internal/provider/resource_certificate_authority_test.go internal/provider/resource_certificate_test.go internal/provider/resource_cert_request_test.go internal/provider/resource_crl_test.go internal/provider/data_source_oids_test.go
git commit -m "feat(provider): support ML-DSA across certificate, CA, CSR, CRL, and data sources"
```

---

### Task 8: Bundle formats with ML-DSA

**Files:**
- Modify: `internal/pki/bundle.go` (comment only)
- Test: `internal/pki/bundle_pkcs12_test.go`
- Test: `internal/pki/bundle_jks_test.go`
- Test: `internal/pki/bundle_test.go`

**Interfaces:**
- Consumes: `GenerateKey`/`testLeafWithAlgorithm` (Task 1), `EncodeBundle` with `BundleInput`.
- Produces: verified PKCS#12, JKS, and PKCS#7 output for ML-DSA keys and certificates.

- [ ] **Step 1: Write the failing tests**

In `internal/pki/bundle_pkcs12_test.go`, extend the algorithm slice in `TestEncodePKCS12RoundTripsAllKeyAlgorithms`:

```go
	for _, alg := range []Algorithm{AlgorithmRSA, AlgorithmECDSA, AlgorithmED25519, AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87} {
```

Append:

```go
func TestEncodePKCS12MLDSAIsReadableByOpenSSLAndKeytool(t *testing.T) {
	t.Parallel()
	leaf, key, ca := testLeafWithAlgorithm(t, AlgorithmMLDSA65)

	out, err := EncodeBundle(BundleInput{
		Format:      FormatPKCS12,
		Certificate: leaf,
		PrivateKey:  key,
		Chain:       []*x509.Certificate{ca},
		Password:    testPassword,
	})
	if err != nil {
		t.Fatalf("EncodeBundle: %v", err)
	}

	nodes := opensslRun(t, out, "pkcs12", "-nodes", "-passin", "pass:"+testPassword)
	for _, want := range []string{"BEGIN PRIVATE KEY", "BEGIN CERTIFICATE"} {
		if !strings.Contains(nodes, want) {
			t.Errorf("openssl pkcs12 -nodes output does not contain %q:\n%s", want, nodes)
		}
	}

	text := keytoolList(t, out, testPassword)
	if !strings.Contains(text, "PrivateKeyEntry") {
		t.Errorf("keytool -list does not report a PrivateKeyEntry for the ML-DSA PKCS#12 bundle:\n%s", text)
	}
}
```

In `internal/pki/bundle_jks_test.go`, append:

```go
func TestEncodeJKSWithMLDSAPrivateKeyEntry(t *testing.T) {
	t.Parallel()
	leaf, key, ca := testLeafWithAlgorithm(t, AlgorithmMLDSA65)

	out, err := EncodeBundle(BundleInput{
		Format: FormatJKS, Certificate: leaf, PrivateKey: key,
		Chain: []*x509.Certificate{ca}, Password: testPassword, FriendlyName: "leaf",
	})
	if err != nil {
		t.Fatalf("EncodeBundle: %v", err)
	}

	ks := keystore.New()
	if err := ks.Load(bytes.NewReader(out), []byte(testPassword)); err != nil {
		t.Fatalf("Load: %v", err)
	}
	entry, err := ks.GetPrivateKeyEntry("leaf", []byte(testPassword))
	if err != nil {
		t.Fatalf("GetPrivateKeyEntry: %v", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(entry.PrivateKey)
	if err != nil {
		t.Fatalf("stored private key is not valid PKCS#8: %v", err)
	}
	mldsaKey, ok := parsed.(*mldsa.PrivateKey)
	if !ok {
		t.Fatalf("stored private key is %T, want *mldsa.PrivateKey", parsed)
	}
	want, ok := key.(*mldsa.PrivateKey)
	if !ok {
		t.Fatalf("test key is %T, want *mldsa.PrivateKey", key)
	}
	if !mldsaKey.Equal(want) {
		t.Error("stored ML-DSA private key does not equal the input key")
	}

	text := keytoolList(t, out, testPassword)
	if !strings.Contains(text, "leaf") || !strings.Contains(text, "PrivateKeyEntry") {
		t.Errorf("keytool -list does not report the ML-DSA PrivateKeyEntry:\n%s", text)
	}
}
```

Add `"crypto/mldsa"` to `bundle_jks_test.go` imports.

In `internal/pki/bundle_test.go`, append:

```go
func TestEncodeBundlePKCS7WithMLDSACertificate(t *testing.T) {
	t.Parallel()
	leaf, _, ca := testLeafWithAlgorithm(t, AlgorithmMLDSA44)

	out, err := EncodeBundle(BundleInput{
		Format:      FormatPKCS7,
		Certificate: leaf,
		Chain:       []*x509.Certificate{ca},
	})
	if err != nil {
		t.Fatalf("EncodeBundle: %v", err)
	}
	p7, err := pkcs7.Parse(out)
	if err != nil {
		t.Fatalf("emitted PKCS#7 does not parse: %v", err)
	}
	if len(p7.Certificates) != 2 || !bytes.Equal(p7.Certificates[0].Raw, leaf.Raw) || !bytes.Equal(p7.Certificates[1].Raw, ca.Raw) {
		t.Fatalf("PKCS#7 does not carry the ML-DSA leaf and CA certificates in order")
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail or expose gaps**

Run: `go test ./internal/pki -run 'PKCS12|JKS|PKCS7' -v`
Expected: the new tests may already pass because the bundle encoders are key-agnostic; any failure is a real gap to fix narrowly in `internal/pki/bundle.go`.

- [ ] **Step 3: Update the stale comment**

In `internal/pki/bundle.go`, update the comment that says go-pkcs12 accepts RSA, ECDSA, and Ed25519 alike to include ML-DSA (it now accepts ML-DSA as well).

- [ ] **Step 4: Run the package tests**

Run: `go test ./internal/pki -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/pki/bundle.go internal/pki/bundle_pkcs12_test.go internal/pki/bundle_jks_test.go internal/pki/bundle_test.go
git commit -m "test(bundles): verify PKCS#7, PKCS#12, and JKS with ML-DSA"
```

---

### Task 9: Documentation and generated docs

**Files:**
- Modify: `README.md`
- Modify: `templates/index.md.tmpl`
- Modify (generated): `docs/index.md`, `docs/resources/*.md`, `docs/data-sources/*.md`

**Interfaces:**
- Consumes: schema description changes from Tasks 6–7.
- Produces: updated README, template, and rendered provider docs.

- [ ] **Step 1: Update README and template text**

In `README.md`, change the "Keys and CSRs" bullet to:

```markdown
- **Keys and CSRs** — generate RSA, ECDSA, Ed25519, or ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87) private keys and create certificate signing requests with rich subjects and SANs.
```

In both `README.md` and `templates/index.md.tmpl`, replace the `## Post-quantum readiness` section body with:

```markdown
## Post-quantum readiness

ML-DSA (FIPS 204 / RFC 9881) is supported for all three parameter sets
(ML-DSA-44, ML-DSA-65, ML-DSA-87): key generation and import, certificates,
CSRs, CRLs, OpenSSH public-key and fingerprint output, and the PKCS#7,
PKCS#12, and JKS bundle formats.

Still unsupported:

- **SLH-DSA (FIPS 205 / RFC 9909)** — not supported by Go's `crypto/x509`;
  requires separate implementation work.
- **Composite ML-DSA (RFC 10073)** — not supported by Go's `crypto/x509`;
  requires separate implementation work.
- **ML-KEM** — out of scope: it is a key-establishment mechanism, not a
  certificate key type.

ML-DSA relies on Go's `crypto/mldsa`, which is unavailable when building with
the FIPS 140-3 Go Cryptographic Module v1.0.0 (available from v1.26.0 or later).

Motivation: NIST IR 8547 deprecates quantum-vulnerable algorithms (RSA, ECDSA,
EdDSA, DH) after 2030 and disallows them under NIST standards after 2035.
```

- [ ] **Step 2: Regenerate provider docs**

Run: `make docs`
Expected: exits 0, updating `docs/index.md`, `docs/resources/private_key.md`, `docs/resources/cert_request.md`, `docs/data-sources/certificate.md`, `docs/data-sources/cert_request.md`, and `docs/data-sources/oids.md` (the exact set depends on the description edits).

- [ ] **Step 3: Verify docs are idempotent and list the diff**

Run: `make docs && git status --porcelain`
Expected: second `make docs` leaves the same file list; only `README.md`, `templates/index.md.tmpl`, and `docs/**` files changed.

- [ ] **Step 4: Run the full gates**

Run:
```bash
go build ./...
go vet ./...
test -z "$(gofmt -l .)"
go test ./... -timeout 10m
make testacc
```
Expected: all PASS (acceptance tests need `tofu` and take a few minutes).

- [ ] **Step 5: Commit**

```bash
git add README.md templates/index.md.tmpl docs/index.md docs/resources docs/data-sources
git commit -m "docs: document ML-DSA support"
```
