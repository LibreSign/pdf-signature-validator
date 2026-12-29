<?php

// SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LibreSign\PdfSignatureValidator\Tests\Unit\Parser;

use LibreSign\PdfSignatureValidator\Model\ValidationReason;
use LibreSign\PdfSignatureValidator\Model\ValidationState;
use LibreSign\PdfSignatureValidator\Parser\CertificateExtractor;
use LibreSign\PdfSignatureValidator\Parser\SignatureValidator;
use PHPUnit\Framework\TestCase;

/**
 * Tests for cryptographic signature validation.
 */
final class SignatureValidatorTest extends TestCase
{
    private SignatureValidator $signatureValidator;
    private CertificateExtractor $certificateExtractor;

    protected function setUp(): void
    {
        $this->signatureValidator = new SignatureValidator();
        $this->certificateExtractor = new CertificateExtractor();
    }

    public function testVerifyDigestWithValidByteRange(): void
    {
        // Simple test with known data
        $content = 'The quick brown fox jumps over the lazy dog';
        $digest = hash('sha256', $content, true);
        $byteRange = [
            'offset1' => 0,
            'length1' => strlen($content),
            'offset2' => strlen($content),
            'length2' => strlen($content),
        ];

        $result = $this->signatureValidator->verifyDigest(
            $content,
            $digest,
            'SHA256',
            $byteRange,
        );

        $this->assertTrue($result->isValid);
    }

    public function testVerifyDigestWithMismatchedContent(): void
    {
        $content = 'The quick brown fox jumps over the lazy dog';
        $wrongDigest = hash('sha256', 'different content', true);
        $byteRange = [
            'offset1' => 0,
            'length1' => strlen($content),
            'offset2' => strlen($content),
            'length2' => strlen($content),
        ];

        $result = $this->signatureValidator->verifyDigest(
            $content,
            $wrongDigest,
            'SHA256',
            $byteRange,
        );

        $this->assertFalse($result->isValid);
        $this->assertSame('Digest Mismatch.', $result->state->value);
        $this->assertSame(ValidationReason::DIGEST_MISMATCH, $result->reasonCode);
    }

    public function testVerifyDigestWithoutByteRange(): void
    {
        $result = $this->signatureValidator->verifyDigest(
            'content',
            'digest',
            'SHA256',
            null,
        );

        $this->assertFalse($result->isValid);
        $this->assertSame(ValidationReason::NO_BYTE_RANGE, $result->reasonCode);
    }

    public function testVerifySignatureWithValidOpenSslSignature(): void
    {
        $privateKey = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        $this->assertNotFalse($privateKey);

        $data = 'signed content';
        $signature = '';
        $signed = openssl_sign($data, $signature, $privateKey, OPENSSL_ALGO_SHA256);
        $this->assertTrue($signed);

        $details = openssl_pkey_get_details($privateKey);
        $this->assertIsArray($details);
        $publicKeyPem = $details['key'];

        $result = $this->signatureValidator->verifySignature(
            $data,
            $signature,
            $publicKeyPem,
            'SHA256',
        );

        $this->assertTrue($result->isValid);
    }

    public function testVerifySignatureWithInvalidSignatureBytes(): void
    {
        $privateKey = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        $this->assertNotFalse($privateKey);

        $details = openssl_pkey_get_details($privateKey);
        $this->assertIsArray($details);
        $publicKeyPem = $details['key'];

        $result = $this->signatureValidator->verifySignature(
            'signed content',
            'invalid-signature',
            $publicKeyPem,
            'SHA256',
        );

        $this->assertFalse($result->isValid);
        $this->assertSame(ValidationReason::SIGNATURE_CERTIFICATE_MISMATCH, $result->reasonCode);
    }

    public function testVerifyDetachedCmsSignatureWithoutByteRange(): void
    {
        $result = $this->signatureValidator->verifyDetachedCmsSignature('content', 'signature', null);

        $this->assertSame(ValidationState::NOT_VERIFIED, $result->state);
        $this->assertSame(ValidationReason::NO_BYTE_RANGE, $result->reasonCode);
    }

    public function testVerifyDetachedCmsSignatureKeepsLargeDocumentOutOfTheCmsStructure(): void
    {
        $content = str_repeat('0123456789abcdef', 512 * 1024);
        $signature = $this->signDetached($content);
        $byteRange = $this->byteRangeCovering($content);

        memory_reset_peak_usage();
        $before = memory_get_usage();
        $result = $this->signatureValidator->verifyDetachedCmsSignature($content, $signature, $byteRange);
        $used = memory_get_peak_usage() - $before;

        $this->assertSame(ValidationState::SIGNATURE_VALID, $result->state);
        $this->assertLessThan(
            4 * strlen($content),
            $used,
            'Verifying a detached signature must not copy the document several times.',
        );
    }

    public function testVerifyDetachedCmsSignatureRejectsModifiedDocument(): void
    {
        $content = str_repeat('signed content ', 1024);
        $signature = $this->signDetached($content);
        $modified = $content;
        $modified[100] = 'X';

        $result = $this->signatureValidator->verifyDetachedCmsSignature(
            $modified,
            $signature,
            $this->byteRangeCovering($modified),
        );

        $this->assertSame(ValidationState::SIGNATURE_INVALID, $result->state);
    }

    public function testVerifyDetachedCmsSignatureWithoutSignedAttributes(): void
    {
        $content = str_repeat('signed content ', 1024);
        $signature = $this->signDetached($content, OPENSSL_CMS_NOATTR);
        $modified = $content;
        $modified[100] = 'X';

        $intact = $this->signatureValidator->verifyDetachedCmsSignature(
            $content,
            $signature,
            $this->byteRangeCovering($content),
        );
        $tampered = $this->signatureValidator->verifyDetachedCmsSignature(
            $modified,
            $signature,
            $this->byteRangeCovering($modified),
        );

        $this->assertSame(ValidationState::SIGNATURE_VALID, $intact->state);
        $this->assertSame(ValidationState::SIGNATURE_INVALID, $tampered->state);
    }

    /**
     * @return array{offset1:int,length1:int,offset2:int,length2:int}
     */
    private function byteRangeCovering(string $content): array
    {
        return [
            'offset1' => 0,
            'length1' => strlen($content),
            'offset2' => strlen($content),
            'length2' => strlen($content),
        ];
    }

    /**
     * Signs the content with a throwaway key and returns the detached CMS signature as DER.
     */
    private function signDetached(string $content, int $flags = 0): string
    {
        $privateKey = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        $this->assertNotFalse($privateKey);
        $config = tempnam(sys_get_temp_dir(), 'cms-cnf-');
        $input = tempnam(sys_get_temp_dir(), 'cms-in-');
        $output = tempnam(sys_get_temp_dir(), 'cms-out-');
        $this->assertIsString($config);
        $this->assertIsString($input);
        $this->assertIsString($output);

        try {
            // phpseclib matches a signer only to a certificate that may sign documents.
            file_put_contents(
                $config,
                "[req]\ndistinguished_name=dn\nx509_extensions=signing\n[dn]\n"
                . "[signing]\nkeyUsage=critical,digitalSignature\n",
            );
            $options = ['digest_alg' => 'sha256', 'config' => $config, 'x509_extensions' => 'signing'];
            $request = openssl_csr_new(['commonName' => 'Detached CMS test'], $privateKey, $options);
            $this->assertNotFalse($request);
            $certificate = openssl_csr_sign($request, null, $privateKey, 1, $options);
            $this->assertNotFalse($certificate);

            file_put_contents($input, $content);
            $signed = openssl_cms_sign(
                $input,
                $output,
                $certificate,
                $privateKey,
                [],
                OPENSSL_CMS_DETACHED | OPENSSL_CMS_BINARY | $flags,
                OPENSSL_ENCODING_DER,
            );
            $this->assertTrue($signed);
            $signature = file_get_contents($output);
        } finally {
            unlink($config);
            unlink($input);
            unlink($output);
        }
        $this->assertIsString($signature);

        return $signature;
    }
}
