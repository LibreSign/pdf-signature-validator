# PDF Signature Validator

Minimal PHP library to extract and validate PDF signatures.

## Install

```bash
composer require libresign/pdf-signature-validator
```

## Usage

```php
use LibreSign\PdfSignatureValidator\Parser\PdfSignatureValidator;

$validator = new PdfSignatureValidator();

$results = $validator->validateFromString($pdfBinaryContent);
// or: $results = $validator->validateFromResource($resource);
```

Each item in `$results` includes:
- `signatureValidation` (ValidationResult)
- `certificateValidation` (ValidationResult)

## Development

Use the CI workflows as the source of truth. For local execution, use the scripts declared in `composer.json`.

## Temporary dependency patches

The local patch in patches/phpseclib/2319-ecdsa-cms.patch is the production
code hunk from [phpseclib #2319](https://github.com/phpseclib/phpseclib/pull/2319)
(commit [a58e759](https://github.com/phpseclib/phpseclib/commit/a58e7596906f370b645d07b60a683445596d7e4f)),
under phpseclib's MIT license. It fixes [LibreSign #9700](https://github.com/LibreSign/libresign/issues/9700).
The local file and patches.lock.json pin the patch contents.
Remove the patch and regenerate the lockfiles when a phpseclib release
contains the fix.

Composer Patches is a development dependency here. This patch is applied
when this repository is the Composer root, not when it is installed as
a library; LibreSign applies the same patch in its 3rdparty root.

For a fresh checkout, `composer install` applies the patch automatically.
If dependencies were already installed before the plugin was added, run
`composer install` followed by `composer patches-repatch` to reinstall and
patch the existing phpseclib package. This extra step is not needed for
a fresh installation. Note that repatching discards local changes to
patched dependencies.

The ECDSA PDF regression fixtures were generated using a synthetic P-256
self-signed certificate with digitalSignature key usage and an OpenSSL CMS
detached SHA-256 signature. The alternative fixture changes only
SignerInfo.signatureAlgorithm from ecdsa-with-SHA256 to id-ecPublicKey
and adjusts the ASN.1 lengths. The negative fixture flips a byte of the
ECDSA signature value without changing the signed PDF bytes. Poppler
validates both original fixtures and rejects the negative fixture.
No private keys are committed.
