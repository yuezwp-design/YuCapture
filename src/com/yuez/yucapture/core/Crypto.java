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
 *  arg2 format: "ECB" or "CBC:<iv>" optionally + "|field:<jsonField>".
 *  Mode names are case-insensitive; anything else is rejected at save
 *  time instead of silently never applying. */
public final class Crypto {
    private Crypto() {}

    /** Parsed arg2: mode ("ECB"/"CBC"), iv (CBC only), field (""=whole body). */
    private static final class Spec {
        String mode = "ECB", iv = "", field = "";
    }

    private static Spec parse(String arg2) {
        Spec s = new Spec();
        String a = arg2 == null ? "" : arg2.trim();
        if (a.isEmpty()) return s;
        // Split on |field: only: an IV may itself contain '|'.
        int sep = a.indexOf("|field:");
        String[] parts = sep < 0 ? new String[]{a}
                : new String[]{a.substring(0, sep), a.substring(sep + 1)};
        String head = parts[0].trim();
        if (head.equalsIgnoreCase("ECB")) {
            s.mode = "ECB";
        } else if (head.length() > 4 && head.substring(0, 4).equalsIgnoreCase("CBC:")) {
            s.mode = "CBC";
            s.iv = head.substring(4);
            if (s.iv.getBytes(StandardCharsets.UTF_8).length != 16) return null;
        } else {
            return null;
        }
        if (parts.length == 2) {
            String tail = parts[1].trim();
            if (!tail.startsWith("field:")) return null;
            s.field = tail.substring(6).trim();
            if (s.field.isEmpty()) return null;
            for (int i = 0; i < s.field.length(); i++) {
                char c = s.field.charAt(i);
                if (c == '"' || c == '\\' || c == '|' || Character.isWhitespace(c)
                        || Character.isISOControl(c)) return null;
            }
        }
        return s;
    }

    public static String validate(String key, String arg2) {
        if (key == null) return "密钥不能为空";
        int n = key.getBytes(StandardCharsets.UTF_8).length;
        if (n != 16 && n != 24 && n != 32) return "AES 密钥需 16/24/32 字节";
        if (parse(arg2) == null)
            return "模式只能是 ECB 或 CBC:<16字节IV>，可选 |field:<JSON字段>";
        return null;
    }

    private static Cipher cipher(String key, Spec spec, boolean encrypt) throws Exception {
        SecretKeySpec ks = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES");
        if ("CBC".equals(spec.mode)) {
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, ks,
                    new IvParameterSpec(spec.iv.getBytes(StandardCharsets.UTF_8)));
            return c;
        }
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, ks);
        return c;
    }

    /** Lenient Base64: MIME line breaks, URL-safe alphabet and missing
     *  padding all occur in real APIs; strict decoding silently left
     *  such bodies encrypted. */
    private static byte[] decodeB64(String text) {
        String t = text.replaceAll("\\s+", "")
                .replace('-', '+').replace('_', '/');
        int rem = t.length() % 4;
        if (rem == 1) throw new IllegalArgumentException("bad base64 length");
        if (rem > 0) t += "====".substring(0, 4 - rem);
        return Base64.getDecoder().decode(t);
    }

    /** JSON string content -> actual string (escapes decoded). */
    private static String jsonUnescape(String s) {
        if (s.indexOf('\\') < 0) return s;
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\' || i + 1 >= s.length()) { sb.append(c); continue; }
            char e = s.charAt(++i);
            switch (e) {
                case 'n': sb.append('\n'); break;
                case 't': sb.append('\t'); break;
                case 'r': sb.append('\r'); break;
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'u':
                    if (i + 4 < s.length()) {
                        try {
                            sb.append((char) Integer.parseInt(
                                    s.substring(i + 1, i + 5), 16));
                            i += 4;
                        } catch (NumberFormatException ex) { sb.append('u'); }
                    } else sb.append('u');
                    break;
                default: sb.append(e);
            }
        }
        return sb.toString();
    }

    /** Actual string -> JSON string content (escapes encoded), so a
     *  decrypted value containing quotes/backslashes/control chars
     *  cannot break out of the field and corrupt the document. */
    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }

    /** JSON key pattern for field: each char may also appear as a
     *  unicode escape (an escaped spelling of "data" is the
     *  same key);
     *  matching only the literal spelling left such values in
     *  plaintext on encrypt. */
    private static String fieldKeyPattern(String field) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < field.length(); i++) {
            char c = field.charAt(i);
            sb.append("(?:").append(Pattern.quote(String.valueOf(c)));
            if (c == '/') sb.append("|\\\\/");
            sb.append("|\\\\u");
            String hex = String.format("%04x", (int) c);
            for (int k = 0; k < 4; k++) {
                char h = hex.charAt(k);
                if (h >= 'a' && h <= 'f')
                    sb.append('[').append(h)
                      .append(Character.toUpperCase(h)).append(']');
                else sb.append(h);
            }
            sb.append(')');
        }
        return sb.toString();
    }

    /** encrypt=true: plain -> base64 ciphertext. false: base64 -> plain.
     *  Returns original body unchanged on any failure. */
    public static byte[] apply(byte[] body, String key, String arg2, boolean encrypt) {
        if (body == null || body.length == 0) return body;
        try {
            Spec spec = parse(arg2);
            if (spec == null) return body;
            if (spec.field.isEmpty()) {
                if (encrypt) {
                    byte[] out = cipher(key, spec, true).doFinal(body);
                    return Base64.getEncoder().encode(out);
                }
                byte[] raw = decodeB64(new String(body, StandardCharsets.UTF_8));
                return cipher(key, spec, false).doFinal(raw);
            }
            String text = new String(body, StandardCharsets.UTF_8);
            // Key must sit at a member position ({ or , before it) and the
            // value pattern honours \" escapes: the old [^"]* stopped at
            // an escaped quote and produced invalid JSON on encrypt.
            Pattern p = Pattern.compile(
                    "([{,]\\s*\"" + fieldKeyPattern(spec.field)
                    + "\"\\s*:\\s*\")((?:\\\\.|[^\"\\\\])*)(\")");
            Matcher m = p.matcher(text);
            // Every occurrence (nested/duplicate keys): encrypting only
            // the first left the rest in plaintext.
            StringBuilder replaced = new StringBuilder();
            int last = 0; boolean any = false;
            while (m.find()) {
                String val = jsonUnescape(m.group(2));
                String out;
                if (encrypt) {
                    out = Base64.getEncoder().encodeToString(
                            cipher(key, spec, true).doFinal(val.getBytes(StandardCharsets.UTF_8)));
                } else {
                    out = jsonEscape(new String(cipher(key, spec, false).doFinal(
                            decodeB64(val)), StandardCharsets.UTF_8));
                }
                replaced.append(text, last, m.start(2)).append(out);
                last = m.end(2); any = true;
            }
            if (!any) return body;
            replaced.append(text, last, text.length());
            return replaced.toString().getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            return body;
        }
    }
}
