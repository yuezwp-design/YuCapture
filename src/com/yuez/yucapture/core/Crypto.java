package com.yuez.yucapture.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** AES body crypto for rewrite rules (ProxyPin request_crypto behaviour
 *  reference, Apache-2.0; independent implementation).
 *  arg2 format: "ECB" or "CBC:<iv>" optionally + "|field:<jsonField>". */
public final class Crypto {
    private Crypto() {}

    public static String validate(String key, String arg2) {
        if (key == null) return "密钥不能为空";
        int n = key.getBytes(StandardCharsets.UTF_8).length;
        if (n != 16 && n != 24 && n != 32) return "AES 密钥需 16/24/32 字节";
        String a = arg2 == null ? "" : arg2.trim();
        if (a.isEmpty() || a.equalsIgnoreCase("ECB") || a.startsWith("ECB|")) return null;
        if (a.startsWith("CBC:")) {
            String rest = a.substring(4);
            int bar = rest.indexOf('|');
            String iv = bar >= 0 ? rest.substring(0, bar) : rest;
            if (iv.getBytes(StandardCharsets.UTF_8).length != 16) return "CBC 的 IV 需 16 字节";
            return null;
        }
        return "模式只能是 ECB 或 CBC:<16字节IV>，可选 |field:<JSON字段>";
    }

    private static Cipher cipher(String key, String arg2, boolean encrypt) throws Exception {
        String a = arg2 == null ? "" : arg2.trim();
        SecretKeySpec ks = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES");
        if (a.startsWith("CBC:")) {
            String rest = a.substring(4);
            int bar = rest.indexOf('|');
            String iv = bar >= 0 ? rest.substring(0, bar) : rest;
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, ks,
                    new IvParameterSpec(iv.getBytes(StandardCharsets.UTF_8)));
            return c;
        }
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, ks);
        return c;
    }

    private static String fieldOf(String arg2) {
        if (arg2 == null) return "";
        int i = arg2.indexOf("|field:");
        return i >= 0 ? arg2.substring(i + 7).trim() : "";
    }

    /** encrypt=true: plain -> base64 ciphertext. false: base64 -> plain.
     *  Returns original body unchanged on any failure. */
    public static byte[] apply(byte[] body, String key, String arg2, boolean encrypt) {
        if (body == null || body.length == 0) return body;
        try {
            String field = fieldOf(arg2);
            if (field.isEmpty()) {
                if (encrypt) {
                    byte[] out = cipher(key, arg2, true).doFinal(body);
                    return Base64.getEncoder().encode(out);
                }
                byte[] raw = Base64.getDecoder().decode(
                        new String(body, StandardCharsets.UTF_8).trim());
                return cipher(key, arg2, false).doFinal(raw);
            }
            String text = new String(body, StandardCharsets.UTF_8);
            Pattern p = Pattern.compile(
                    "(\"" + Pattern.quote(field) + "\"\\s*:\\s*\")([^\"]*)(\")");
            Matcher m = p.matcher(text);
            if (!m.find()) return body;
            String val = m.group(2);
            String out;
            if (encrypt) {
                out = Base64.getEncoder().encodeToString(
                        cipher(key, arg2, true).doFinal(val.getBytes(StandardCharsets.UTF_8)));
            } else {
                out = new String(cipher(key, arg2, false).doFinal(
                        Base64.getDecoder().decode(val)), StandardCharsets.UTF_8);
            }
            String replaced = text.substring(0, m.start(2)) + out + text.substring(m.end(2));
            return replaced.getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            return body;
        }
    }
}
