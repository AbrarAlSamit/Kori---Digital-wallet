import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Password hashing utility using PBKDF2-HMAC-SHA256.
 *
 * Stored format: pbkdf2_sha256$<iterations>$<BASE64URL_SALT>$<BASE64URL_HASH>
 *
 * - Salt: 16 cryptographically random bytes per password (fresh on every
 * hash/reset).
 * - Derived hash: 32 bytes (256 bits).
 * - Encoding: Base64 URL-safe without padding.
 * - Verification uses a constant-time comparison (MessageDigest.isEqual).
 *
 * Hashing happens on the server side only. Hashes are never sent to clients
 * and never appear in any protocol response.
 */
public final class PasswordHasher {

    private static final String ALGORITHM_ID = "pbkdf2_sha256";
    private static final String SECRET_KEY_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 600_000;
    private static final int SALT_BYTES = 16;
    private static final int HASH_BYTES = 32;

    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordHasher() {
        // utility class, not instantiable
    }

    /** Hashes a plaintext password with a freshly generated random salt. */
    public static String hash(String plaintextPassword) {
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        byte[] derived = pbkdf2(plaintextPassword, salt, ITERATIONS);
        return encode(ITERATIONS, salt, derived);
    }

    /**
     * Verifies a plaintext password against a stored hash string.
     * Returns false (never throws) for malformed stored values.
     */
    public static boolean verify(String plaintextPassword, String storedHash) {
        if (plaintextPassword == null || storedHash == null)
            return false;

        String[] parts = storedHash.split("\\$");
        if (parts.length != 4 || !ALGORITHM_ID.equals(parts[0]))
            return false;

        int iterations;
        try {
            iterations = Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            return false;
        }
        if (iterations <= 0)
            return false;

        byte[] salt;
        byte[] expected;
        try {
            salt = Base64.getUrlDecoder().decode(parts[2]);
            expected = Base64.getUrlDecoder().decode(parts[3]);
        } catch (IllegalArgumentException e) {
            return false;
        }

        byte[] actual = pbkdf2(plaintextPassword, salt, iterations);
        return MessageDigest.isEqual(expected, actual);
    }

    private static byte[] pbkdf2(String password, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(
                password.toCharArray(), salt, iterations, HASH_BYTES * 8);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(SECRET_KEY_ALGORITHM);
            return factory.generateSecret(spec).getEncoded();
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            // PBKDF2WithHmacSHA256 is part of the standard JDK; this is fatal.
            throw new IllegalStateException("PBKDF2 unavailable: " + e.getMessage(), e);
        } finally {
            spec.clearPassword();
        }
    }

    private static String encode(int iterations, byte[] salt, byte[] hash) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return ALGORITHM_ID + "$" + iterations + "$"
                + encoder.encodeToString(salt) + "$"
                + encoder.encodeToString(hash);
    }
}
