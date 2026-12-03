/*
 * Copyright 2026 LY Corporation
 *
 * LY Corporation licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */

package com.linecorp.line.auth.fido.fido2.server.model;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;

import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;

import com.linecorp.line.auth.fido.fido2.common.extension.CredentialProtectionPolicy;
import com.linecorp.line.auth.fido.fido2.common.server.COSEAlgorithm;
import com.linecorp.line.auth.fido.fido2.server.cose.COSEEllipticCurve;
import com.linecorp.line.auth.fido.fido2.server.error.InternalErrorCode;
import com.linecorp.line.auth.fido.fido2.server.exception.FIDO2ServerRuntimeException;

class AuthenticatorDataTest {
    private static final String P256_X_HEX = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    private static final String P256_Y_HEX = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    private static final ECCKey PUBLIC_KEY = ECCKey.builder()
            .algorithm(COSEAlgorithm.ES256)
            .curve(COSEEllipticCurve.P256)
            .x(Hex.decode(P256_X_HEX))
            .y(Hex.decode(P256_Y_HEX))
            .build();

    private static final String COSE_KEY_FIELDS_HEX = "010203262001215820" + P256_X_HEX + "225820" + P256_Y_HEX;
    // A5 declares five map entries. BF starts a map that ends at FF.
    private static final byte[] DEFINITE_LENGTH_PUBLIC_KEY = Hex.decode("a5" + COSE_KEY_FIELDS_HEX);
    private static final byte[] INDEFINITE_LENGTH_PUBLIC_KEY = Hex.decode("bf" + COSE_KEY_FIELDS_HEX + "ff");
    private static final byte[] CRED_PROTECT_EXTENSION = Hex.decode("a16b6372656450726f7465637402");

    /**
     * Builds authenticator data bytes with configurable sections.
     *
     * <p>Always writes: 32-byte zero-filled rpIdHash + 1-byte flags + 4-byte signCount.
     *
     * <p>When AT_MASK is set in {@code flags}, the attested credential data section is appended:
     * 16-byte zero-filled aaguid + 2-byte unsigned big-endian credentialIdLength +
     * {@code credentialIdLength} zero bytes of credentialId + a CBOR-encoded ES256/P-256
     * public key.
     *
     * <p>AT_MASK and {@code credentialIdLength} must agree: either both are present, or neither
     * is. Mismatched input raises {@link IllegalArgumentException}.
     */
    private static byte[] buildAuthenticatorData(
            int flags, long signCount, Integer credentialIdLength) {
        return buildAuthenticatorData(flags, signCount, credentialIdLength, INDEFINITE_LENGTH_PUBLIC_KEY);
    }

    private static byte[] buildAuthenticatorData(
            int flags, long signCount, Integer credentialIdLength,
            byte[] publicKeyBytes, byte... extensionBytes) {
        final boolean atIncluded = (flags & AuthenticatorData.AT_MASK) != 0;
        if (atIncluded != (credentialIdLength != null)) {
            throw new IllegalArgumentException(
                    "AT_MASK in flags must correspond to a non-null credentialIdLength");
        }

        int size = 32 + 1 + 4 + extensionBytes.length;
        if (atIncluded) {
            size += 16 + 2 + credentialIdLength + publicKeyBytes.length;
        }
        final ByteBuffer buffer = ByteBuffer.allocate(size);
        buffer.put(new byte[32]); // rpIdHash
        buffer.put((byte) flags);
        buffer.putInt((int) signCount);
        if (atIncluded) {
            buffer.put(new byte[16]); // aaguid
            buffer.putShort(credentialIdLength.shortValue());
            buffer.put(new byte[credentialIdLength]); // credentialId
            buffer.put(publicKeyBytes);
        }
        buffer.put(extensionBytes);
        return buffer.array();
    }

    @Test
    void decode_backupEligibleAndBackupState_bothTrue() throws IOException {
        // BE=1, BS=1
        final int flags = AuthenticatorData.BE_MASK | AuthenticatorData.BS_MASK;
        final byte[] encoded = buildAuthenticatorData(flags, 0, null);

        final AuthenticatorData result = AuthenticatorData.decode(encoded);

        assertTrue(result.isBackupEligibility());
        assertTrue(result.isBackupState());
    }

    @Test
    void decode_backupEligibleOnly_backupStateFalse() throws IOException {
        // BE=1, BS=0
        final int flags = AuthenticatorData.BE_MASK;
        final byte[] encoded = buildAuthenticatorData(flags, 0, null);

        final AuthenticatorData result = AuthenticatorData.decode(encoded);

        assertTrue(result.isBackupEligibility());
        assertFalse(result.isBackupState());
    }

    @Test
    void decode_neitherBackupEligibleNorBackupState() throws IOException {
        // BE=0, BS=0
        final byte[] encoded = buildAuthenticatorData(0, 0, null);

        final AuthenticatorData result = AuthenticatorData.decode(encoded);

        assertFalse(result.isBackupEligibility());
        assertFalse(result.isBackupState());
    }

    @Test
    void decode_backupStateWithoutBackupEligibility_throwsException() {
        // BE=0, BS=1 — invalid state
        final int flags = AuthenticatorData.BS_MASK;
        final byte[] encoded = buildAuthenticatorData(flags, 0, null);

        final FIDO2ServerRuntimeException exception = assertThrows(
                FIDO2ServerRuntimeException.class,
                () -> AuthenticatorData.decode(encoded)
        );

        assertEquals(InternalErrorCode.INVALID_BACKUP_STATE_FLAG_SET, exception.getErrorCode());
    }

    @Test
    void decode_zeroCredentialIdLength_throwsException() {
        final byte[] encoded = buildAuthenticatorData(AuthenticatorData.AT_MASK, 0, 0);

        final FIDO2ServerRuntimeException exception = assertThrows(
                FIDO2ServerRuntimeException.class,
                () -> AuthenticatorData.decode(encoded)
        );

        assertEquals(InternalErrorCode.INVALID_CREDENTIAL_ID_LENGTH, exception.getErrorCode());
    }

    @Test
    void decode_256CredentialIdLength_success() {
        final byte[] encoded = buildAuthenticatorData(AuthenticatorData.AT_MASK, 0, 256);

        assertDoesNotThrow(() -> AuthenticatorData.decode(encoded));
    }

    @Test
    void decode_definiteLengthPublicKeyWithExtension_readsPublicKeyAndCredProtect() throws IOException {
        final int flags = AuthenticatorData.AT_MASK | AuthenticatorData.ED_MASK;
        final byte[] encoded = buildAuthenticatorData(
                flags, 0, 32, DEFINITE_LENGTH_PUBLIC_KEY, CRED_PROTECT_EXTENSION);

        final AuthenticatorData result = AuthenticatorData.decode(encoded);

        assertEquals(PUBLIC_KEY, result.getAttestedCredentialData().getCredentialPublicKey());
        assertEquals(CredentialProtectionPolicy.USER_VERIFICATION_OPTIONAL_WITH_CREDENTIAL_ID_LIST,
                     result.getExtensions().getCredProtect());
    }

    @Test
    void decode_indefiniteLengthPublicKeyWithExtension_readsPublicKeyAndCredProtect() throws IOException {
        final int flags = AuthenticatorData.AT_MASK | AuthenticatorData.ED_MASK;
        final byte[] encoded = buildAuthenticatorData(
                flags, 0, 32, INDEFINITE_LENGTH_PUBLIC_KEY, CRED_PROTECT_EXTENSION);

        final AuthenticatorData result = AuthenticatorData.decode(encoded);

        assertEquals(PUBLIC_KEY, result.getAttestedCredentialData().getCredentialPublicKey());
        assertEquals(CredentialProtectionPolicy.USER_VERIFICATION_OPTIONAL_WITH_CREDENTIAL_ID_LIST,
                     result.getExtensions().getCredProtect());
    }

    @Test
    void decode_definiteLengthPublicKeyWithoutExtensions_readsPublicKey() throws IOException {
        final byte[] encoded = buildAuthenticatorData(
                AuthenticatorData.AT_MASK, 0, 32, DEFINITE_LENGTH_PUBLIC_KEY);

        final AuthenticatorData result = AuthenticatorData.decode(encoded);

        assertTrue(result.isAtIncluded());
        assertFalse(result.isEdIncluded());
        assertEquals(PUBLIC_KEY, result.getAttestedCredentialData().getCredentialPublicKey());
        assertNull(result.getExtensions());
    }

    @Test
    void decode_credentialIdLengthExceedingMax_throwsException() {
        // 1024 is the first value over the 1023-byte upper bound
        final byte[] encoded = buildAuthenticatorData(AuthenticatorData.AT_MASK, 0, 1024);

        final FIDO2ServerRuntimeException exception = assertThrows(
                FIDO2ServerRuntimeException.class,
                () -> AuthenticatorData.decode(encoded)
        );

        assertEquals(InternalErrorCode.INVALID_CREDENTIAL_ID_LENGTH, exception.getErrorCode());
    }

    @Test
    void decode_maxUnsignedCredentialIdLength_throwsException() {
        // 0xFFFF — largest value representable in the uint16 length field
        final byte[] encoded = buildAuthenticatorData(AuthenticatorData.AT_MASK, 0, 0xFFFF);

        final FIDO2ServerRuntimeException exception = assertThrows(
                FIDO2ServerRuntimeException.class,
                () -> AuthenticatorData.decode(encoded)
        );

        assertEquals(InternalErrorCode.INVALID_CREDENTIAL_ID_LENGTH, exception.getErrorCode());
    }

    @Test
    void decode_allFlagsCombined_parsedCorrectly() throws IOException {
        // UP=1, UV=1, BE=1, BS=1
        final int flags = AuthenticatorData.UP_MASK | AuthenticatorData.UV_MASK
                          | AuthenticatorData.BE_MASK | AuthenticatorData.BS_MASK;
        final byte[] encoded = buildAuthenticatorData(flags, 42, null);

        final AuthenticatorData result = AuthenticatorData.decode(encoded);

        assertTrue(result.isUserPresent());
        assertTrue(result.isUserVerified());
        assertTrue(result.isBackupEligibility());
        assertTrue(result.isBackupState());
        assertFalse(result.isAtIncluded());
        assertEquals(42, result.getSignCount());
    }
}
