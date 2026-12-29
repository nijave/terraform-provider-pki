# internal/pkcs12

A vendored fork of [go-pkcs12](https://github.com/SSLMate/go-pkcs12)
(`software.sslmate.com/src/go-pkcs12`), **v0.8.0**, copied from the module
cache. BSD-licensed; see [LICENSE](LICENSE).

## Local deviation

`Encoder.EncodeWithFriendlyName` (in `pkcs12.go`) behaves like `Encode` but
adds a PKCS#9 `friendlyName` attribute (OID 1.2.840.113549.1.9.20, BMPString)
to the end-entity certificate bag and the private key bag when a non-empty
name is given. Upstream `Encoder.Encode` sets only the `localKeyId` attribute,
so Java synthesizes the keystore alias and ignores a requested name. Upstream
has not added friendlyName support to `Encode` (SSLMate/go-pkcs12#34), which
is why this is kept as a fork rather than an upstream call.

`Encode` itself is unchanged from upstream when no friendly name is passed,
and all other files are unmodified apart from the module path in
`crypto.go`'s `internal/rc2` import (also vendored, under `internal/rc2`).
`friendly_name_test.go` is this project's own test (GPL-3.0-or-later); every
other file in this directory is the upstream BSD-licensed source.

If go-pkcs12 ever ships first-class friendlyName support on `Encode`, delete
this fork and switch back to the upstream import.
