#!/usr/bin/env bash
# Creates a disposable Root CA -> Sub-CA -> leaf certificate chain with OpenSSL.
#
# Usage:
#   ./setup-chain.sh [work-dir]
#
# work-dir must contain root-ca.cnf, sub-ca.cnf, and leaf.cnf (default: current
# directory). The script creates pki/ in that directory and refuses to overwrite
# an existing pki/ directory.
#
# Environment:
#   OPENSSL   openssl executable (default: openssl on PATH)
#   KEY_TYPE  ec (default), rsa, or mldsa (ML-DSA requires OpenSSL 4.1+)
#
# This is a learning/demo PKI, not a production CA.

set -euo pipefail

OPENSSL="${OPENSSL:-openssl}"
KEY_TYPE="${KEY_TYPE:-ec}"
WORKDIR="${1:-$PWD}"

if [[ ! -d "$WORKDIR" ]]; then
    printf 'Work directory not found: %s\n' "$WORKDIR" >&2
    exit 1
fi
cd "$WORKDIR"

for config in root-ca.cnf sub-ca.cnf leaf.cnf; do
    if [[ ! -f "$config" ]]; then
        printf 'Missing %s in %s. Download root-ca.cnf, sub-ca.cnf, and leaf.cnf from https://lukahn.com/rfc-checker/ and save them here.\n' "$config" "$PWD" >&2
        exit 1
    fi
done

if [[ -e pki ]]; then
    printf 'A pki directory already exists in %s. Choose another work directory, or remove the disposable test PKI first.\n' "$PWD" >&2
    exit 1
fi

mkdir -p \
    pki/root-ca/certs pki/root-ca/newcerts pki/root-ca/private \
    pki/sub-ca/certs pki/sub-ca/newcerts pki/sub-ca/private \
    pki/leaf/private
: > pki/root-ca/index.txt
printf '1000' > pki/root-ca/serial
printf '1000' > pki/root-ca/crlnumber
: > pki/sub-ca/index.txt
printf '1000' > pki/sub-ca/serial
printf '1000' > pki/sub-ca/crlnumber

case "$KEY_TYPE" in
    ec)
        "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out pki/root-ca/private/root-ca.key
        "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out pki/sub-ca/private/sub-ca.key
        "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out pki/leaf/private/www.example.com.key
        ;;
    rsa)
        "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out pki/root-ca/private/root-ca.key
        "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out pki/sub-ca/private/sub-ca.key
        "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out pki/leaf/private/www.example.com.key
        ;;
    mldsa)
        "$OPENSSL" genpkey -algorithm ML-DSA-87 -out pki/root-ca/private/root-ca.key
        "$OPENSSL" genpkey -algorithm ML-DSA-65 -out pki/sub-ca/private/sub-ca.key
        "$OPENSSL" genpkey -algorithm ML-DSA-44 -out pki/leaf/private/www.example.com.key
        ;;
    *)
        printf 'KEY_TYPE must be ec, rsa, or mldsa (got %s).\n' "$KEY_TYPE" >&2
        exit 2
        ;;
esac

# Root CA (self-signed).
"$OPENSSL" req -new -x509 -config root-ca.cnf -key pki/root-ca/private/root-ca.key -out pki/root-ca/root-ca.crt -days 7300 -sha384

# Sub-CA CSR and certificate signed by the Root.
"$OPENSSL" req -new -config sub-ca.cnf -key pki/sub-ca/private/sub-ca.key -out pki/sub-ca/sub-ca.csr
"$OPENSSL" ca -batch -config root-ca.cnf -in pki/sub-ca/sub-ca.csr -out pki/sub-ca/sub-ca.crt -extensions v3_sub_ca -days 3650 -notext

# Leaf CSR and certificate signed by the Sub-CA.
"$OPENSSL" req -new -config leaf.cnf -key pki/leaf/private/www.example.com.key -out pki/leaf/www.example.com.csr
"$OPENSSL" ca -batch -config sub-ca.cnf -in pki/leaf/www.example.com.csr -out pki/leaf/www.example.com.crt -extensions v3_leaf -days 397 -notext

# Both CAs' CRLs, then verify the leaf against the chain.
"$OPENSSL" ca -batch -config root-ca.cnf -gencrl -out pki/root-ca/crl.pem
"$OPENSSL" ca -batch -config sub-ca.cnf -gencrl -out pki/sub-ca/crl.pem
"$OPENSSL" verify -CAfile pki/root-ca/root-ca.crt -untrusted pki/sub-ca/sub-ca.crt pki/leaf/www.example.com.crt

printf '\nCreated a disposable test PKI in %s using %s keys.\n' "$PWD" "$KEY_TYPE"
printf '  Root CA:   pki/root-ca/root-ca.crt\n'
printf '  Sub-CA:    pki/sub-ca/sub-ca.crt\n'
printf '  Leaf:      pki/leaf/www.example.com.crt\n'
printf '  Leaf CSR:  pki/leaf/www.example.com.csr\n'
printf '  CRLs:      pki/root-ca/crl.pem, pki/sub-ca/crl.pem\n\n'
printf 'Revoke the leaf and regenerate the Sub-CA CRL:\n'
printf '  openssl ca -batch -config sub-ca.cnf -revoke pki/leaf/www.example.com.crt -crl_reason keyCompromise\n'
printf '  openssl ca -batch -config sub-ca.cnf -gencrl -out pki/sub-ca/crl.pem\n\n'
printf 'Check the configs or artifacts locally at https://lukahn.com/rfc-checker/\n'
