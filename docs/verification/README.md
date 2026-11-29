# MAJAX public self-attestation: independent key copy and test code

This directory anchors the MAJAX attestation public key outside
the MAJAX websites. The key is public. Its SHA-256 fingerprint, calculated over
the 44-byte SubjectPublicKeyInfo DER encoding, is:

```text
2c91c19bed475352eb53b4f432994ea720555eff71d12bf756fda76ff63357ed
```

Compare this key with
`https://majax.fr/verification-cryptographique/data/public-attestation-ed25519.pem`
before verifying the statement and detached signature. This is an independent
publication channel, not a third-party certification. A verifier must pin this
repository revision or the fingerprint through a channel it trusts; merely
fetching both sites at once does not establish an external root of trust.

The daily generator and server-module harness are included here for review.
The generic ML-KEM CLI and its source are in this repository. The native
binary fingerprint published in the signed statement is listed in
`CHECKSUMS.sha256` at the repository root. The server-module harness requires
the private deployed MAJAX modules, so its full four-module run cannot be
replayed from this repository alone. Android RTC and end-to-end application
domain isolation are not covered by these scripts. No production keys, user
data, or signing private key are included.

To verify the latest detached signature, download the canonical statement and
signature from the verification page, then run:

```sh
openssl pkeyutl -verify -pubin \
  -inkey docs/verification/majax-attestation-ed25519.pem \
  -sigfile latest-attestation.sig \
  -in latest-attestation.statement.json -rawin
```

`sh scripts/test-prebuilt.sh` runs the public native-engine verification path.
The three scripts in this directory disclose the exact daily test logic, but
running the complete daily service requires the deployed server modules,
middleware, isolated container, and a private signing key. A reviewer can
inspect the signed reports and their method statements without those assets.
