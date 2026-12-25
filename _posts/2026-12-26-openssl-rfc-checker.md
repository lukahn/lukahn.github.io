---
layout:     post
title:      "New tool: OpenSSL RFC checker"
date:       2026-12-26 00:00:00
author:     Luke Wakefield
summary:    "I built a browser-only checker for OpenSSL configuration files, PKCS#10 CSRs, X.509 certificates, and CRLs, plus PowerShell and bash scripts that build a complete test chain from the example configs."
categories: openssl
thumbnail: toolbox
tags:
 - openssl
 - pki
 - x509
 - csr
 - crl
 - rfc5280
 - certificates
---

OpenSSL configuration files are easy to write and surprisingly hard to get right. A working TLS setup can hide a non-critical `basicConstraints`, an `otherName` with a comma where a semicolon belongs, or a CRL that is missing the Authority Key Identifier (AKI) a relying party expects. `openssl` will often generate something for you regardless, and the problem only appears later, in a client that rejects the certificate or a path validation that never succeeds.

I wanted a quick way to check the configuration text and the artefacts it produces without uploading anything to a server. The result is the [OpenSSL RFC checker][checker]: a static page on this site that processes OpenSSL configs (`.cnf`), PKCS#10 Certificate Signing Requests (CSRs), X.509 certificates, and Certificate Revocation Lists (CRLs) locally in the browser. It has no backend, no analytics, no cookies, and no third-party requests.

<br>
## What the checker looks at

The checker has four entry points, and auto-detection recognises PEM and DER inputs as well as OpenSSL config text. PEM is Privacy-Enhanced Mail, the familiar `-----BEGIN ...-----` base64 text format; DER is Distinguished Encoding Rules, the binary equivalent.

* **OpenSSL configs.** It parses active (uncommented) `config(5)` syntax — sections, variables, quoting, line continuations, `.include` directives, DNs, `[req]`, `[ca]`/`[CA_default]`, policies, and active extension profiles. It then checks the rules that are easy to get wrong: criticality, section-reference syntax, CRL AKI, policy qualifiers and `explicitText`, `otherName` punctuation, `nameConstraints` address/mask and DNS forms, `pathlen`/`keyUsage` consistency, and custom `ASN1:`/`DER:` extensions. Commented examples are documentation and are intentionally ignored. The checker never executes OpenSSL or reads key files.
* **CSRs.** It parses PKCS#10 `CertificationRequest` structures in `CERTIFICATE REQUEST` and `NEW CERTIFICATE REQUEST` PEM blocks, or raw DER. It checks the version, subject, `SubjectPublicKeyInfo`, signature-algorithm consistency, the signature BIT STRING alignment, and PKCS#9 attributes such as `extensionRequest`, `challengePassword`, and `unstructuredName`. Requested extensions go through the same criticality and value rules as certificates, with one sensible difference: a CSR normally has no issuer yet, so an absent AKI or Subject Key Identifier (SKI) is informational, not a failure. Challenge-password values are never displayed.
* **Certificates.** It checks the structure, serial and validity encoding, issuer and subject, public-key recognition (RSA, Elliptic Curve (EC), EdDSA, ML-DSA, and SLH-DSA), and the common extensions: `basicConstraints`, `keyUsage`, Extended Key Usage (EKU), SKI, AKI, `subjectAltName`, `issuerAltName`, Authority Information Access (AIA), Subject Information Access (SIA), CRL distribution points, `freshestCRL`, `certificatePolicies`, policy constraints and mappings, `inhibitAnyPolicy`, `nameConstraints`, `tlsfeature`, `noCheck`, and `proxyCertInfo`.
* **CRLs.** It checks the CRL structure, version, issuer, thisUpdate and nextUpdate encodings, revoked entries, required AKI and CRL Number extensions, `issuingDistributionPoint`, `freshestCRL`, `deltaCRLIndicator`, and entry extensions such as `reasonCode` and `invalidityDate`.

A clean result is not a certificate of approval. The checker does not verify signatures, prove possession of a CSR's private key, build or validate a certification path, process name constraints along a path, evaluate policy trees, or check revocation status. Extensions it does not recognise are reported as warnings when marked critical and informational otherwise. A clean result means no failures were found in the rules that were checked, and every report lists what was and was not covered.

<br>
## Examples of what it catches

The most useful thing about a linter is showing the before and after. These are real patterns from the example configs and from deliberately broken test cases.

**A CA `basicConstraints` that is not critical.** In RFC 5280, a Certificate Authority (CA) certificate that validates certificate signatures must include `basicConstraints` and mark it critical. The checker reports `RFC5280-4.2.1.9-CRIT` for this:

```ini
# Reported: CA basicConstraints is not critical
basicConstraints = CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
```

The fix is `basicConstraints = critical, CA:TRUE`. The `critical` flag means a relying party that does not understand the extension must reject the certificate; marking an extension non-critical lets software ignore it. That is helpful for optional information and dangerous for a constraint that defines what the certificate may be used for.

**An `otherName` with the wrong separator.** `otherName` uses two separators: a semicolon between the Object Identifier (OID) and the ASN.1 type/value, and a colon between the type and its value. The short form looks like this:

```ini
subjectAltName = otherName:1.3.6.1.4.1.32473.8.1;UTF8:Example OtherName
```

A comma in place of the semicolon is a common mistake because ordinary Subject Alternative Name (SAN) entries are comma-separated. The checker reports `CFG-GN-OTHERN-SYNTAX`. When combining several SAN entries, the long form is less error-prone:

```ini
[ v3_leaf_req ]
subjectAltName = @leaf_alt_names

[ leaf_alt_names ]
DNS.1 = www.example.com
DNS.2 = example.com
IP.1 = 192.0.2.10
otherName.1 = 1.3.6.1.4.1.32473.8.1;UTF8:Example OtherName
```

**A CRL missing its Authority Key Identifier.** OpenSSL 4.0 stopped adding AKI to CRLs automatically, but RFC 5280 still requires it in every CRL. The checker reports `CFG-CA-CRL-AKI` if the CRL extension profile is missing it. Both CA example configs now actively set `crl_extensions = crl_ext` and `authorityKeyIdentifier = keyid:always` under `[crl_ext]`. That is why a generated CRL contains both the AKI and the CRL Number from the `crlnumber` file.

**A DNS name constraint written with a leading dot.** OpenSSL accepts `DNS:.example.com`, but RFC 5280 expresses DNS constraints as `example.com`, which covers that domain and any name formed by adding labels to its left. The leading-dot form is specified for URI and email constraints, not for DNS names. The checker warns with `CFG-NC-DNS-DOT`; `URI:.example.com` and `email:.example.com` remain valid.

It also flags older OpenSSL traps such as `email:move`, which is documented in OpenSSL 4.1 but fails in 4.1.1 (`CFG-GN-EMAILMOVE`), and checks that policy `explicitText` is not encoded as IA5String, as RFC 6818 requires.

<br>
## Building a test chain

The checker includes the three master configs at the top of the page as browser-viewable text and as downloadable `.cnf` files: [root-ca.cnf][root-cnf], [sub-ca.cnf][sub-cnf], and [leaf.cnf][leaf-cnf]. They set up a Root CA, a Sub-CA, and a leaf certificate request for `www.example.com` and `example.com`, with only the safe minimum active and everything else commented out.

To build the whole chain without typing the commands by hand, download the three configs and one of the scripts below into the same folder. Both scripts are all-in-one: they create the `pki/` directory layout and the `index.txt`, `serial`, and `crlnumber` files; generate the keys; create the self-signed Root; create and sign the Sub-CA; create and sign the leaf; generate both CRLs; and verify the leaf chain. They refuse to overwrite an existing `pki/` directory. PowerShell also has a `-Force` switch for replacing a disposable test PKI.

**PowerShell (Windows):**

```powershell
pwsh -File .\New-OpenSslTestChain.ps1 -WorkDir .
```

The default key type is `ec` (P-384 for the CAs, P-256 for the leaf). Pass `-KeyType rsa` for RSA 4096/3072/2048 keys, or `-KeyType mldsa` for ML-DSA-87/65/44 keys with OpenSSL 4.1 or later. If `openssl` is not on `PATH`, pass `-OpenSSL "C:\Program Files\OpenSSL-Win64\bin\openssl.exe"`. If your execution policy blocks local scripts, run `pwsh -NoProfile -ExecutionPolicy Bypass -File .\New-OpenSslTestChain.ps1 -WorkDir .`.

**Bash (Linux and macOS):**

```bash
chmod +x setup-chain.sh
./setup-chain.sh .
```

Set `OPENSSL=/path/to/openssl` if it is not on `PATH`, and `KEY_TYPE=rsa` or `KEY_TYPE=mldsa` to choose another key type.

Both scripts run the same chain of commands. The essential steps are:

```bash
# Root CA (self-signed)
openssl req -new -x509 -config root-ca.cnf \
  -key pki/root-ca/private/root-ca.key \
  -out pki/root-ca/root-ca.crt -days 7300 -sha384

# Sub-CA request, signed by the Root
openssl req -new -config sub-ca.cnf \
  -key pki/sub-ca/private/sub-ca.key \
  -out pki/sub-ca/sub-ca.csr
openssl ca -batch -config root-ca.cnf \
  -in pki/sub-ca/sub-ca.csr -out pki/sub-ca/sub-ca.crt \
  -extensions v3_sub_ca -days 3650 -notext

# Leaf request, signed by the Sub-CA
openssl req -new -config leaf.cnf \
  -key pki/leaf/private/www.example.com.key \
  -out pki/leaf/www.example.com.csr
openssl ca -batch -config sub-ca.cnf \
  -in pki/leaf/www.example.com.csr -out pki/leaf/www.example.com.crt \
  -extensions v3_leaf -days 397 -notext

# Verify the chain
openssl verify -CAfile pki/root-ca/root-ca.crt \
  -untrusted pki/sub-ca/sub-ca.crt \
  pki/leaf/www.example.com.crt
```

The scripts also generate `pki/root-ca/crl.pem` and `pki/sub-ca/crl.pem`. To revoke the leaf and regenerate the Sub-CA CRL:

```bash
openssl ca -batch -config sub-ca.cnf \
  -revoke pki/leaf/www.example.com.crt -crl_reason keyCompromise
openssl ca -batch -config sub-ca.cnf -gencrl -out pki/sub-ca/crl.pem
```

The paths in the configs are relative to the current directory (`dir = ./pki/root-ca` and `dir = ./pki/sub-ca`), which is why the scripts change into the folder holding the configs before running OpenSSL. After the chain is built, upload the configs, `pki/leaf/www.example.com.csr`, the three certificates, and the CRLs to the [RFC checker][checker]. The configs should pass with no failures or warnings; the leaf certificate should show its SANs and critical extensions; and the revoked CRL should list one revoked certificate with a reason code.

<br>
## Try it

The checker is at <https://lukahn.com/rfc-checker/>. The page starts with the three example configs, each with a **View** link that opens the config as plain text in the browser and a **Download .cnf** link for use with OpenSSL.

The downloadable scripts are:

* [New-OpenSslTestChain.ps1][ps-script] — PowerShell (Windows)
* [setup-chain.sh][sh-script] — bash (Linux/macOS)

The checker is written by an AI assistant from a specification and has not been independently audited, so read the explanations against the RFCs and OpenSSL documentation rather than treating a clean report as authority. The example configs and checker are tested: the config suite passes 530 OpenSSL cases (the hybrid post-quantum chain is skipped unless `oqs-provider` is installed), and the checker's own 28 tests pass.

<br>
## References

* OpenSSL RFC checker — <https://lukahn.com/rfc-checker/>
* RFC 5280 — [Internet X.509 Public Key Infrastructure Certificate and CRL Profile][rfc5280]
* RFC 2986 — [PKCS #10: Certification Request Syntax Specification][rfc2986]
* RFC 6818 — [Updates to RFC 5280][rfc6818]
* OpenSSL — [x509v3_config(5)][x509v3]
* OpenSSL — [openssl-ca(1)][opensslca]
* Example configs — [root-ca.cnf][root-cnf], [sub-ca.cnf][sub-cnf], [leaf.cnf][leaf-cnf]
* Chain setup scripts — [New-OpenSslTestChain.ps1][ps-script], [setup-chain.sh][sh-script]

[checker]: https://lukahn.com/rfc-checker/
[rfc5280]: https://www.rfc-editor.org/rfc/rfc5280
[rfc2986]: https://www.rfc-editor.org/rfc/rfc2986
[rfc6818]: https://www.rfc-editor.org/rfc/rfc6818
[x509v3]: https://docs.openssl.org/master/man5/x509v3_config/
[opensslca]: https://docs.openssl.org/master/man1/openssl-ca/
[root-cnf]: https://lukahn.com/rfc-checker/examples/root-ca.cnf.txt
[sub-cnf]: https://lukahn.com/rfc-checker/examples/sub-ca.cnf.txt
[leaf-cnf]: https://lukahn.com/rfc-checker/examples/leaf.cnf.txt
[ps-script]: https://lukahn.com/assets/scripts/openssl-rfc-checker/New-OpenSslTestChain.ps1
[sh-script]: https://lukahn.com/assets/scripts/openssl-rfc-checker/setup-chain.sh
