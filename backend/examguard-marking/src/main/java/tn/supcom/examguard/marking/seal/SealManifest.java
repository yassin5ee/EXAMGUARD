package tn.supcom.examguard.marking.seal;

import tn.supcom.examguard.crypto.Nonces;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

/** Annex A.3. All fixed-width fields are big endian. No recipient identity is serialized. */
public record SealManifest(UUID examId, UUID copyId, long fingerprintId, long issuedAt, String originalSha256) {
    private static final byte VERSION = 1;
    private static final int FIELDS = 79;
    private static final int SIGNED = FIELDS + 64;
    static final int FRAME = 2 + 12 + SIGNED + 16;
    private static final byte[] DOMAIN = ascii("EG/MAN/1");

    public SealManifest {
        if (examId == null || copyId == null || fingerprintId >>> 48 != 0 || issuedAt < 0
                || issuedAt > java.time.Instant.MAX.getEpochSecond()
                || originalSha256 == null || !originalSha256.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid distribution manifest");
        }
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static void uuid(ByteBuffer out, UUID value) {
        out.putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits());
    }

    private static byte[] prefix(UUID exam, UUID copy) {
        var out = ByteBuffer.allocate(33).put(VERSION);
        uuid(out, exam);
        uuid(out, copy);
        return out.array();
    }

    static SecretKey derive(SecretKey master, boolean placement, UUID exam, UUID copy)
            throws GeneralSecurityException {
        byte[] domain = ascii(placement ? "EG/st-pos/v1" : "EG/st-aead/v1");
        var info = ByteBuffer.allocate(5 + domain.length + 2 * 21);
        info.put((byte) 1).putInt(domain.length).put(domain);
        for (UUID id : new UUID[]{exam, copy}) {
            info.put((byte) 2).putInt(16);
            uuid(info, id);
        }
        byte[] salt = MessageDigest.getInstance("SHA-256").digest(ascii("ExamGuard/HKDF/v1"));
        var params = HKDFParameterSpec.ofExtract().addIKM(master).addSalt(salt).thenExpand(info.array(), 32);
        return KDF.getInstance("HKDF-SHA256").deriveKey(placement ? "ChaCha20" : "AES", params);
    }

    private static Cipher cipher(int mode, SecretKey master, UUID exam, UUID copy, byte[] nonce)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, derive(master, false, exam, copy), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(prefix(exam, copy));
        return cipher;
    }

    // Production allocates one new copy UUID per encryption. Retries return the stored PDF.
    byte[] seal(SecretKey master, PrivateKey signingKey) throws GeneralSecurityException {
        var body = ByteBuffer.allocate(SIGNED).put(prefix(examId, copyId));
        for (int shift = 40; shift >= 0; shift -= 8) body.put((byte) (fingerprintId >>> shift));
        body.putLong(issuedAt).put(HexFormat.of().parseHex(originalSha256));
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(signingKey);
        signer.update(DOMAIN);
        signer.update(body.array(), 0, FIELDS);
        body.put(signer.sign());
        byte[] nonce = Nonces.randomGcmNonce();
        byte[] encrypted = cipher(Cipher.ENCRYPT_MODE, master, examId, copyId, nonce).doFinal(body.array());
        return ByteBuffer.allocate(FRAME).putShort((short) SIGNED).put(nonce).put(encrypted).array();
    }

    static Optional<SealManifest> open(byte[] frame, SecretKey master, PublicKey verificationKey,
                                       UUID exam, UUID copy) throws GeneralSecurityException {
        if (frame.length != FRAME || ByteBuffer.wrap(frame).getShort() != SIGNED) return Optional.empty();
        byte[] nonce = new byte[12];
        ByteBuffer.wrap(frame, 2, 12).get(nonce);
        try {
            byte[] signed = cipher(Cipher.DECRYPT_MODE, master, exam, copy, nonce).doFinal(frame, 14, SIGNED + 16);
            var verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(verificationKey);
            verifier.update(DOMAIN);
            verifier.update(signed, 0, FIELDS);
            if (!verifier.verify(signed, FIELDS, 64)) return Optional.empty();
            var in = ByteBuffer.wrap(signed);
            if (in.get() != VERSION || !exam.equals(new UUID(in.getLong(), in.getLong()))
                    || !copy.equals(new UUID(in.getLong(), in.getLong()))) return Optional.empty();
            long fp = 0;
            for (int i = 0; i < 6; i++) fp = (fp << 8) | Byte.toUnsignedLong(in.get());
            long time = in.getLong();
            if (time < 0 || time > java.time.Instant.MAX.getEpochSecond()) return Optional.empty();
            return Optional.of(new SealManifest(exam, copy, fp, time,
                    HexFormat.of().formatHex(signed, in.position(), FIELDS)));
        } catch (AEADBadTagException | SignatureException invalid) {
            return Optional.empty();
        }
    }
}
