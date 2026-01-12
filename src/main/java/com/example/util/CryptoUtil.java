package com.example.util;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.util.Base64;

public class CryptoUtil {

    // VULNERABILITY: Hardcoded encryption key
    private static final String SECRET_KEY = "MySecretKey12345";

    // VULNERABILITY: Hardcoded IV
    private static final String INIT_VECTOR = "RandomInitVector";

    // VULNERABILITY: Using weak algorithm (DES)
    public static String encryptDES(String value) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.substring(0, 8).getBytes(), "DES");
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        byte[] encrypted = cipher.doFinal(value.getBytes());
        return Base64.getEncoder().encodeToString(encrypted);
    }

    // VULNERABILITY: ECB mode is insecure
    public static String encryptAESECB(String value) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(SECRET_KEY.getBytes(), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        byte[] encrypted = cipher.doFinal(value.getBytes());
        return Base64.getEncoder().encodeToString(encrypted);
    }

    // VULNERABILITY: MD5 is cryptographically broken
    public static String hashMD5(String input) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(input.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    // VULNERABILITY: SHA1 is deprecated for security purposes
    public static String hashSHA1(String input) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] digest = md.digest(input.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    // VULNERABILITY: Insecure random number generator
    public static String generateToken() {
        java.util.Random random = new java.util.Random();
        StringBuilder token = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            token.append(Integer.toHexString(random.nextInt(16)));
        }
        return token.toString();
    }

    // VULNERABILITY: Predictable seed
    public static String generateSessionId(long userId) {
        java.util.Random random = new java.util.Random(userId);
        return String.valueOf(random.nextLong());
    }
}
