package tn.supcom.examguard.marking.watermark;

import javax.crypto.KDF;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.UUID;

/** Annex A.2: pseudonymous 32-bit exam identifier followed by CRC-16/CCITT-FALSE. */
public final class WatermarkCode {
    public static final int BIT_LENGTH = 48;
    private static final String HMAC = "HmacSHA256";

    private WatermarkCode() { }

    public static long derive(SecretKey markingKey, UUID examId) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC);
        mac.init(deriveKey(markingKey, "EG/wm-id/v1"));
        byte[] digest = mac.doFinal(ByteBuffer.allocate(16).putLong(examId.getMostSignificantBits())
                .putLong(examId.getLeastSignificantBits()).array());
        long id = Integer.toUnsignedLong(ByteBuffer.wrap(digest).getInt());
        return (id << 16) | checksum(id);
    }

    public static boolean isValid(long code) {
        return code >= 0 && code < (1L << BIT_LENGTH) && checksum(code >>> 16) == (code & 0xffff);
    }

    public static boolean matches(SecretKey markingKey, UUID examId, long code) throws GeneralSecurityException {
        return isValid(code) && derive(markingKey, examId) == code;
    }

    static SecretKey deriveKey(SecretKey markingKey, String domain) throws GeneralSecurityException {
        byte[] label = domain.getBytes(StandardCharsets.UTF_8);
        byte[] info = ByteBuffer.allocate(5 + label.length).put((byte) 1).putInt(label.length).put(label).array();
        byte[] salt = MessageDigest.getInstance("SHA-256")
                .digest("ExamGuard/HKDF/v1".getBytes(StandardCharsets.UTF_8));
        var parameters = HKDFParameterSpec.ofExtract().addIKM(markingKey).addSalt(salt).thenExpand(info, 32);
        return KDF.getInstance("HKDF-SHA256").deriveKey(HMAC, parameters);
    }

    private static int checksum(long id) {
        int crc = 0xffff;
        for (int shift = 24; shift >= 0; shift -= 8) {
            crc ^= (int) ((id >>> shift) & 0xff) << 8;
            for (int bit = 0; bit < 8; bit++) {
                crc = ((crc << 1) ^ ((crc & 0x8000) == 0 ? 0 : 0x1021)) & 0xffff;
            }
        }
        return crc;
    }
}
