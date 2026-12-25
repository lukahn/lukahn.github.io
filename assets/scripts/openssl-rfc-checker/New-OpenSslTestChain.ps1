#requires -Version 5.1
<#
.SYNOPSIS
Creates a disposable Root CA -> Sub-CA -> leaf certificate chain with OpenSSL.

.DESCRIPTION
Run this from a folder containing the three example configs (root-ca.cnf,
sub-ca.cnf, leaf.cnf) or pass -WorkDir. The script creates pki/ in that folder,
generates keys and certificates using the configs' relative paths, generates
the Root and Sub-CA CRLs, and verifies the leaf chain.

This is a learning/demo PKI, not a production CA. Use ec, rsa, or mldsa
(ML-DSA requires OpenSSL 4.1 or later).

.PARAMETER WorkDir
Folder containing root-ca.cnf, sub-ca.cnf, and leaf.cnf. Defaults to the current directory.

.PARAMETER OpenSSL
Path to the openssl executable. Defaults to $env:OPENSSL or openssl on PATH.

.PARAMETER KeyType
ec (default), rsa, or mldsa.

.PARAMETER Force
Replace an existing pki directory in WorkDir. This deletes the existing test PKI.

.EXAMPLE
pwsh -File .\New-OpenSslTestChain.ps1 -WorkDir .

.EXAMPLE
pwsh -File .\New-OpenSslTestChain.ps1 -WorkDir C:\temp\pki-demo -KeyType rsa
#>
[CmdletBinding()]
param(
    [string]$WorkDir = (Get-Location).Path,
    [string]$OpenSSL = $env:OPENSSL,
    [ValidateSet('ec', 'rsa', 'mldsa')]
    [string]$KeyType = 'ec',
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $OpenSSL) { $OpenSSL = 'openssl' }

$resolvedWorkDir = (Resolve-Path -LiteralPath $WorkDir).Path

function Invoke-OpenSsl {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    & $OpenSSL @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "OpenSSL failed with exit code $LASTEXITCODE. Command: $OpenSSL $($Arguments -join ' ')"
    }
}

Push-Location -LiteralPath $resolvedWorkDir
try {
    foreach ($config in 'root-ca.cnf', 'sub-ca.cnf', 'leaf.cnf') {
        if (-not (Test-Path -LiteralPath $config -PathType Leaf)) {
            throw "Missing $config in $resolvedWorkDir. Download root-ca.cnf, sub-ca.cnf, and leaf.cnf from https://lukahn.com/rfc-checker/ and save them beside this script."
        }
    }

    if (Test-Path -LiteralPath 'pki') {
        if (-not $Force) {
            throw "A pki directory already exists in $resolvedWorkDir. Choose another -WorkDir, or pass -Force to replace this disposable test PKI."
        }
        Remove-Item -LiteralPath 'pki' -Recurse -Force
    }

    foreach ($directory in @(
        'pki/root-ca/certs', 'pki/root-ca/newcerts', 'pki/root-ca/private',
        'pki/sub-ca/certs', 'pki/sub-ca/newcerts', 'pki/sub-ca/private',
        'pki/leaf/private'
    )) {
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
    }
    foreach ($ca in 'root-ca', 'sub-ca') {
        [System.IO.File]::WriteAllText((Join-Path $resolvedWorkDir "pki/$ca/index.txt"), '')
        [System.IO.File]::WriteAllText((Join-Path $resolvedWorkDir "pki/$ca/serial"), '1000')
        [System.IO.File]::WriteAllText((Join-Path $resolvedWorkDir "pki/$ca/crlnumber"), '1000')
    }

    switch ($KeyType) {
        'rsa' {
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:4096', '-out', 'pki/root-ca/private/root-ca.key')
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', 'pki/sub-ca/private/sub-ca.key')
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', 'pki/leaf/private/www.example.com.key')
        }
        'mldsa' {
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'ML-DSA-87', '-out', 'pki/root-ca/private/root-ca.key')
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'ML-DSA-65', '-out', 'pki/sub-ca/private/sub-ca.key')
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'ML-DSA-44', '-out', 'pki/leaf/private/www.example.com.key')
        }
        default {
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384', '-pkeyopt', 'ec_param_enc:named_curve', '-out', 'pki/root-ca/private/root-ca.key')
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384', '-pkeyopt', 'ec_param_enc:named_curve', '-out', 'pki/sub-ca/private/sub-ca.key')
            Invoke-OpenSsl -Arguments @('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-pkeyopt', 'ec_param_enc:named_curve', '-out', 'pki/leaf/private/www.example.com.key')
        }
    }

    # Root CA (self-signed).
    Invoke-OpenSsl -Arguments @('req', '-new', '-x509', '-config', 'root-ca.cnf', '-key', 'pki/root-ca/private/root-ca.key', '-out', 'pki/root-ca/root-ca.crt', '-days', '7300', '-sha384')

    # Sub-CA CSR and certificate signed by the Root.
    Invoke-OpenSsl -Arguments @('req', '-new', '-config', 'sub-ca.cnf', '-key', 'pki/sub-ca/private/sub-ca.key', '-out', 'pki/sub-ca/sub-ca.csr')
    Invoke-OpenSsl -Arguments @('ca', '-batch', '-config', 'root-ca.cnf', '-in', 'pki/sub-ca/sub-ca.csr', '-out', 'pki/sub-ca/sub-ca.crt', '-extensions', 'v3_sub_ca', '-days', '3650', '-notext')

    # Leaf CSR and certificate signed by the Sub-CA.
    Invoke-OpenSsl -Arguments @('req', '-new', '-config', 'leaf.cnf', '-key', 'pki/leaf/private/www.example.com.key', '-out', 'pki/leaf/www.example.com.csr')
    Invoke-OpenSsl -Arguments @('ca', '-batch', '-config', 'sub-ca.cnf', '-in', 'pki/leaf/www.example.com.csr', '-out', 'pki/leaf/www.example.com.crt', '-extensions', 'v3_leaf', '-days', '397', '-notext')

    # Both CAs' CRLs, then verify the leaf against the chain.
    Invoke-OpenSsl -Arguments @('ca', '-batch', '-config', 'root-ca.cnf', '-gencrl', '-out', 'pki/root-ca/crl.pem')
    Invoke-OpenSsl -Arguments @('ca', '-batch', '-config', 'sub-ca.cnf', '-gencrl', '-out', 'pki/sub-ca/crl.pem')
    Invoke-OpenSsl -Arguments @('verify', '-CAfile', 'pki/root-ca/root-ca.crt', '-untrusted', 'pki/sub-ca/sub-ca.crt', 'pki/leaf/www.example.com.crt')

    Write-Host ''
    Write-Host "Created a disposable test PKI in $resolvedWorkDir using $KeyType keys."
    Write-Host '  Root CA:   pki/root-ca/root-ca.crt'
    Write-Host '  Sub-CA:    pki/sub-ca/sub-ca.crt'
    Write-Host '  Leaf:      pki/leaf/www.example.com.crt'
    Write-Host '  Leaf CSR:  pki/leaf/www.example.com.csr'
    Write-Host '  CRLs:      pki/root-ca/crl.pem, pki/sub-ca/crl.pem'
    Write-Host ''
    Write-Host 'Revoke the leaf and regenerate the Sub-CA CRL:'
    Write-Host '  openssl ca -batch -config sub-ca.cnf -revoke pki/leaf/www.example.com.crt -crl_reason keyCompromise'
    Write-Host '  openssl ca -batch -config sub-ca.cnf -gencrl -out pki/sub-ca/crl.pem'
    Write-Host ''
    Write-Host 'Check the configs or artifacts locally at https://lukahn.com/rfc-checker/'
}
finally {
    Pop-Location
}
