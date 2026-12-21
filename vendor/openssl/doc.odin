// Package `openssl` provides minimal dynamic-library bindings to the system's OpenSSL
// (`libssl` and `libcrypto`, OpenSSL 3.x / 4.x) together with a `core:nbio/tls` provider
// implementation (`nbio_tls_provider`).
//
// This package links exclusively against dynamic system libraries so security updates
// are supplied by the host OS rather than vendored binaries:
//   - Linux / BSD: `libssl` and `libcrypto` (installed via system package manager)
//   - macOS: `libssl.4` and `libcrypto.4` by default (e.g. Homebrew `openssl`), rather
//     than unversioned `libssl`/`libcrypto`, to avoid accidentally linking legacy OpenSSL 1.1
//     or LibreSSL from `/usr/local/lib` (which is searched before `/opt/homebrew/lib`);
//     override via `-define:OPENSSL_SSL_LIB=system:ssl.3 -define:OPENSSL_CRYPTO_LIB=system:crypto.3`
//     for OpenSSL 3.
//   - Windows: `libssl.lib` and `libcrypto.lib` (import libraries for `libssl-{3,4}-*.dll` / `libcrypto-{3,4}-*.dll`)
package openssl
