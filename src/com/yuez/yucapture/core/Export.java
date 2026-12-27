package com.yuez.yucapture.core;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;

/** HAR 1.2 export, cURL and Python generation. When masking is on, sensitive
 *  headers and sensitive URL query parameters are masked in HAR. The
 *  two-arg code() is the explicit user copy for replay and stays verbatim;
 *  code(r, lang, mask) is for MCP/automation and masks like HAR. */
public final class Export {
    private Export() {}
    // Masking patterns are compiled once: HAR export runs maskBodyText /
    // maskUrl per record, and recompiling these 10 patterns per body was
    // the dominant cost on thousand-record exports.
    private static final java.util.regex.Pattern P_UNICODE_ESC =
        java.util.regex.Pattern.compile("\\\\u([0-9a-fA-F]{4})");
    private static final java.util.regex.Pattern P_MASK_JSON_NUM = java.util.regex.Pattern.compile(
        "(\"(?:[^\"]*(?:token|password|passwd|passcode|passphrase|pass|pwd|pin|phone|mobile|email|idcard|openid|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|authorization|auth|jwt|otp|cvv|private[_-]?key|access[_-]?key|sign(?:ature)?|code|cookie|bearer|csrf|xsrf|sid|appkey|ticket)[^\"]*)\"\\s*:\\s*)(-?[0-9][0-9.]*)",
        java.util.regex.Pattern.CASE_INSENSITIVE);
    private static final java.util.regex.Pattern P_MASK_JSON_ARR = java.util.regex.Pattern.compile(
        "(\"(?:[^\"]*(?:token|password|passwd|passcode|passphrase|pass|pwd|pin|phone|mobile|email|idcard|openid|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|authorization|auth|jwt|cookie|bearer|csrf|sid)[^\"]*)\"\\s*:\\s*)\\[[^\\[\\]]*\\]",
        java.util.regex.Pattern.CASE_INSENSITIVE);
    private static final java.util.regex.Pattern P_MASK_XML = java.util.regex.Pattern.compile(
        "(<((?:[A-Za-z0-9_.-]+:)?[A-Za-z0-9_.-]*(?:token|password|passwd|passcode|passphrase|pass|pwd|pin|phone|mobile|email|idcard|openid|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|authorization|auth|jwt|otp|cookie|bearer|csrf|sid|assertion|saml)[A-Za-z0-9_.-]*)[^>]*>)(?:[^<]*|<!\\[CDATA\\[[\\s\\S]*?\\]\\]>|<[A-Za-z][^>]*>[^<]*</[A-Za-z][^>]*>)(</\\2>)",
        java.util.regex.Pattern.CASE_INSENSITIVE);
    // Credentials embedded in free text / JSON string values / logs:
    // "Authorization: Bearer x", a bare JWT, or a URL/form pair inside
    // an otherwise innocent field leaked verbatim before batch6.
    private static final java.util.regex.Pattern P_MASK_BEARER = java.util.regex.Pattern.compile(
        "(?i)\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]{8,}");
    private static final java.util.regex.Pattern P_MASK_JWT = java.util.regex.Pattern.compile(
        "\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}\\b");
    private static final java.util.regex.Pattern P_MASK_EMBED_URL = java.util.regex.Pattern.compile(
        "https?://[^\\s\"'<>\\\\]+", java.util.regex.Pattern.CASE_INSENSITIVE);
    private static final java.util.regex.Pattern P_MASK_FORM_PAIR = java.util.regex.Pattern.compile(
        "(?i)(^|[&;?\\s\"'])((?:[A-Za-z0-9_.-]*(?:token|password|passwd|passcode|passphrase|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|authorization|auth|jwt|otp|cookie|bearer|csrf|xsrf|sid|ticket|verification[_-]?code|verify[_-]?code|sms[_-]?code|assertion|saml(?:response|request)?|code[_-]?verifier)[A-Za-z0-9_.-]*)=)[^&\\s\"'<>;]+");
    private static final java.util.regex.Pattern P_MASK_XML_ATTR_DQ = java.util.regex.Pattern.compile(
        "(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]*(?:token|password|passwd|passcode|passphrase|pass|pwd|pin|phone|mobile|email|idcard|openid|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|authorization|auth|jwt|otp|cookie|bearer|csrf|sid|assertion|saml)[A-Za-z0-9_.-]*\\s*=\\s*)\"[^\"]*\"",
        java.util.regex.Pattern.CASE_INSENSITIVE);
    private static final java.util.regex.Pattern P_MASK_XML_ATTR_SQ = java.util.regex.Pattern.compile(
        "(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]*(?:token|password|passwd|passcode|passphrase|pass|pwd|pin|phone|mobile|email|idcard|openid|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|authorization|auth|jwt|otp|cookie|bearer|csrf|sid|assertion|saml)[A-Za-z0-9_.-]*\\s*=\\s*)'[^']*'",
        java.util.regex.Pattern.CASE_INSENSITIVE);
    private static final java.util.regex.Pattern P_MASK_MULTIPART = java.util.regex.Pattern.compile(
        "(name\\s*=\\s*(?:\"[^\"]*(?:token|password|passwd|passcode|passphrase|pass|pwd|pin|phone|mobile|email|idcard|openid|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|auth|jwt|otp|cookie|csrf|sid)[^\"]*\"|\'[^\']*(?:token|password|passwd|passcode|passphrase|pass|pwd|pin|phone|mobile|email|idcard|openid|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|auth|jwt|otp|cookie|csrf|sid)[^\']*\'|[A-Za-z0-9_.-]*(?:token|password|passwd|passcode|passphrase|pass|pwd|pin|phone|mobile|email|idcard|openid|secret|api[_-]?key|master[_-]?key|encryption[_-]?key|private[_-]?key|credential|session|auth|jwt|otp|cookie|csrf|sid)[A-Za-z0-9_.-]*)[\\s\\S]*?\\r?\\n\\r?\\n)[\\s\\S]*?(?=\\r?\\n--|$)",
        java.util.regex.Pattern.CASE_INSENSITIVE);
    private static final java.util.regex.Pattern P_MASK_URL_PATH =
        java.util.regex.Pattern.compile("(?i)(/(?:reset|reset-password|password-reset|password|passwd|verify|verification|token|key|auth|invite|activate|secret|session|magic-link|login-link)/)[^?#]+");
    // Bare sensitive names (refresh/access/captcha/sms/answer/private):
    // whole-word or separator-suffixed only, so accessCount and
    // answeredCount stay visible. privateData is the exception
    // (private prefix is credential-shaped in practice).
    private static final String BARE_SENSITIVE =
        "(?:refresh|access|captcha|sms|answer|private[A-Za-z0-9_.-]*)";
    private static final java.util.regex.Pattern P_MASK_FORM_PAIR_BARE =
        java.util.regex.Pattern.compile(
        "(?i)(^|[&;?\\s\"'])((?:[A-Za-z0-9_.-]*[_.-])?" + BARE_SENSITIVE
        + "(?:[_.-][A-Za-z0-9_.-]*)?=)[^&\\s\"'<>;]+");
    private static final java.util.regex.Pattern P_MASK_FORM_PAIR_CAMEL =
        java.util.regex.Pattern.compile(
        "(^|[&;?\\s\"'])([A-Za-z0-9_.-]*(?:Refresh|Access|Captcha|Sms|Answer)=)"
        + "[^&\\s\"'<>;]+");
    private static final java.util.regex.Pattern P_MASK_XML_BARE =
        java.util.regex.Pattern.compile(
        "(?i)(<((?:[A-Za-z0-9_.-]*[_.-])?" + BARE_SENSITIVE
        + "(?:[_.-][A-Za-z0-9_.-]*)?)[^>]*>)(?:[^<]*|<!\\[CDATA\\[[\\s\\S]*?\\]\\]>)(</\\2>)");
    private static final java.util.regex.Pattern P_MASK_XML_ATTR_BARE_DQ =
        java.util.regex.Pattern.compile(
        "(?i)(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9_.-]*[_.-])?" + BARE_SENSITIVE
        + "(?:[_.-][A-Za-z0-9_.-]*)?\\s*=\\s*)\"[^\"]*\"");
    private static final java.util.regex.Pattern P_MASK_XML_ATTR_BARE_SQ =
        java.util.regex.Pattern.compile(
        "(?i)(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9_.-]*[_.-])?" + BARE_SENSITIVE
        + "(?:[_.-][A-Za-z0-9_.-]*)?\\s*=\\s*)'[^']*'");
    private static final java.util.regex.Pattern P_MASK_MULTIPART_BARE =
        java.util.regex.Pattern.compile(
        "(?i)(name\\s*=\\s*\"(?:[A-Za-z0-9_.-]*[_.-])?" + BARE_SENSITIVE
        + "(?:[_.-][A-Za-z0-9_.-]*)?\"[\\s\\S]*?\\r?\\n\\r?\\n)[\\s\\S]*?(?=\\r?\\n--|$)");
    // Truncation at 262144 can cut a sensitive XML value before its
    // closing tag/quote; the closed-form patterns above then miss
    // and the head leaks. These end-anchored variants run only on
    // truncated bodies (vc855 H1).
    private static final String UNCLOSED_SENSITIVE =
        "(?:refresh|access|captcha|sms|answer|private[A-Za-z0-9_.-]*|token|password"
        + "|passwd|passcode|passphrase|secret|api[_-]?key|master[_-]?key"
        + "|encryption[_-]?key|credential|session|authorization|auth|jwt|otp"
        + "|cookie|bearer|csrf|xsrf|sid|ticket|assertion|saml|sign|code|pass|pwd|pin)";
    private static final java.util.regex.Pattern P_MASK_XML_UNCLOSED =
        java.util.regex.Pattern.compile(
        "(?i)(<(?:[A-Za-z0-9_.-]*[_.-])?" + UNCLOSED_SENSITIVE
        + "[A-Za-z0-9_.-]*[^>]*>)[^<]*$");
    private static final java.util.regex.Pattern P_MASK_XML_ATTR_UNCLOSED_DQ =
        java.util.regex.Pattern.compile(
        "(?i)(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9_.-]*[_.-])?" + UNCLOSED_SENSITIVE
        + "[A-Za-z0-9_.-]*\\s*=\\s*)\"[^\"]*$");
    private static final java.util.regex.Pattern P_MASK_XML_ATTR_UNCLOSED_SQ =
        java.util.regex.Pattern.compile(
        "(?i)(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9_.-]*[_.-])?" + UNCLOSED_SENSITIVE
        + "[A-Za-z0-9_.-]*\\s*=\\s*)'[^']*$");
    private static final java.util.regex.Pattern P_MASK_JWT_FRAGMENT =
        java.util.regex.Pattern.compile(
        "\\beyJ[A-Za-z0-9_-]{8,}(?:\\.[A-Za-z0-9_-]*)?$");
    // Malformed-record guards: imported / restored records can carry null
    // header entries, one-element header rows, null names/values/bodies.
    static String hName(String[] h){return h==null||h.length==0||h[0]==null?"":h[0];}
    static String hVal(String[] h){return h==null||h.length<2||h[1]==null?"":h[1];}
    static int bodyLen(byte[] b){return b==null?0:b.length;}

    public static String har(List<Record> records, boolean maskSensitive) {
        StringWriter w = new StringWriter();
        try { writeHar(w, records, maskSensitive); } catch (IOException ignored) {}
        return w.toString();
    }
    /** Streaming HAR: one entry in memory at a time (large record sets). */
    public static void writeHar(Writer out, List<Record> records, boolean maskSensitive) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"YuCapture\",\"version\":\"0.1.0\"},\"entries\":[");
        out.write(sb.toString()); sb.setLength(0);
        boolean first = true;
        SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", Locale.ROOT);
        if (records != null) for (Record r : records) {
            if (r == null) continue;
            if (!first) sb.append(',');
            first = false;
            sb.append('{');
            sb.append("\"startedDateTime\":").append(q(df.format(new Date(r.reqStart)))).append(',');
            sb.append("\"time\":").append(r.durationMs()).append(',');
            if (!r.serverIp().isEmpty())
                sb.append("\"serverIPAddress\":").append(q(r.serverIp())).append(',');
            if (r.connectionId > 0)
                sb.append("\"connection\":").append(q(String.valueOf(r.connectionId))).append(',');
            sb.append("\"request\":{");
            sb.append("\"method\":").append(q(r.method)).append(',');
            sb.append("\"url\":").append(q(maskUrl(r.url,maskSensitive))).append(',');
            sb.append("\"httpVersion\":").append(q(r.protocol==null||r.protocol.isEmpty()?"HTTP/1.1":r.protocol)).append(",\"headers\":").append(headersJson(r.reqHeaders, maskSensitive)).append(',');
            sb.append("\"queryString\":").append(queryJson(r.url,maskSensitive)).append(',');
            sb.append("\"cookies\":").append(cookiesJson(r.reqHeaders,"Cookie",maskSensitive)).append(",\"headersSize\":").append(r.reqHeaderSize() > 0 ? r.reqHeaderSize() : -1).append(",\"bodySize\":").append(r.reqBodyTotal > bodyLen(r.reqBody) ? r.reqBodyTotal : bodyLen(r.reqBody));
            if (bodyLen(r.reqBody) > 0) {
                String reqCt = headerOf(r.reqHeaders, "Content-Type");
                sb.append(",\"postData\":{\"mimeType\":").append(q(reqCt));
                // HAR consumers (and our own importer fallback) read
                // postData.params for form bodies; text alone lost the
                // field split. Masked values stay masked here too.
                if (reqCt.toLowerCase(Locale.ROOT)
                        .startsWith("application/x-www-form-urlencoded")
                        && !isBinaryBody(r.reqBody)) {
                    sb.append(",\"params\":[");
                    String form = new String(r.reqBody, StandardCharsets.UTF_8);
                    boolean pf = true;
                    for (String pair : form.split("[&;]", -1)) {
                        if (pair.isEmpty()) continue;
                        int eq = pair.indexOf('=');
                        String k = eq >= 0 ? pair.substring(0, eq) : pair;
                        String v = eq >= 0 ? pair.substring(eq + 1) : "";
                        if (!pf) sb.append(',');
                        pf = false;
                        sb.append("{\"name\":").append(q(urlDecode(k)))
                          .append(",\"value\":").append(q(maskSensitive
                              && isSensitiveQueryParam(k) ? "***" : urlDecode(v)))
                          .append('}');
                    }
                    sb.append(']');
                }
                appendBodyText(sb, r.reqBody, maskSensitive);
                sb.append('}');
            }
            sb.append("},");
            sb.append("\"response\":{");
            sb.append("\"status\":").append(r.statusCode).append(',');
            sb.append("\"statusText\":").append(q(r.statusText)).append(',');
            sb.append("\"httpVersion\":").append(q(r.protocol==null||r.protocol.isEmpty()?"HTTP/1.1":r.protocol)).append(",\"headers\":").append(headersJson(r.respHeaders, maskSensitive)).append(',');
            sb.append("\"cookies\":").append(cookiesJson(r.respHeaders,"Set-Cookie",maskSensitive)).append(",\"headersSize\":").append(r.respHeaderSize() > 0 ? r.respHeaderSize() : -1).append(",\"bodySize\":").append(r.respBodyTotal > bodyLen(r.respBody) ? r.respBodyTotal : bodyLen(r.respBody))
              .append(",\"redirectURL\":").append(q(maskUrl(headerOf(r.respHeaders, "Location"), maskSensitive))).append(',');
            sb.append("\"content\":{\"size\":").append(r.respBodyTotal > bodyLen(r.respBody) ? r.respBodyTotal : bodyLen(r.respBody))
              .append(",\"mimeType\":").append(q(r.contentType()));
            appendBodyText(sb, r.respBody, maskSensitive);
            sb.append('}');
            if(r.respTrailers!=null&&!r.respTrailers.isEmpty())
                sb.append(",\"_trailers\":").append(headersJson(r.respTrailers, maskSensitive));
            sb.append("},");
            sb.append("\"cache\":{},\"timings\":{\"send\":").append(r.reqDurationMs())
              .append(",\"wait\":").append(r.waitMs() > 0 ? r.waitMs() : Math.max(0, r.durationMs() - r.reqDurationMs() - r.respDurationMs()))
              .append(",\"receive\":").append(r.respDurationMs()).append('}');
            sb.append('}');
            out.write(sb.toString()); sb.setLength(0);
        }
        out.write("]}}"); out.flush();
    }

    static String cookiesJson(List<String[]> headers,String name,boolean mask){
        StringBuilder sb=new StringBuilder("[");
        boolean first=true;
        if(headers!=null)for(String[] h:headers){
            if(!hName(h).equalsIgnoreCase(name))continue;
            String v=hVal(h);
            if(name.equalsIgnoreCase("Set-Cookie")){
                int semi=v.indexOf(';');
                if(semi>=0)v=v.substring(0,semi);
            }
            for(String pair:v.split(";")){
                int eq=pair.indexOf('=');
                if(eq<=0)continue;
                if(!first)sb.append(',');
                first=false;
                sb.append("{\"name\":").append(q(pair.substring(0,eq).trim()))
                  .append(",\"value\":").append(q(mask?"***":pair.substring(eq+1).trim()))
                  .append('}');
            }
        }
        return sb.append(']').toString();
    }
    public static String curl(Record r) {
        if (r == null) r = new Record();
        StringBuilder sb = new StringBuilder("curl -X ").append(safeMethod(r.method)).append(' ').append(sq(r.url));
        for (String[] h : codeHeaders(r)) {
            sb.append(" \\\n  -H ").append(sq(h[0] + ": " + h[1]));
        }
        if (bodyLen(r.reqBody) > 0 && isBinaryBody(r.reqBody))
            // Decode BEFORE curl: the old pipeline fed base64 text to
            // curl as the body and decoded curl's stdout instead.
            sb.append(" \\\n  --data-binary @- < <(base64 -d <<'YC_B64')\n")
              .append(java.util.Base64.getEncoder().encodeToString(r.reqBody)).append("\nYC_B64");
        else if (bodyLen(r.reqBody) > 0)
            sb.append(" \\\n  --data-raw ").append(sq(new String(r.reqBody, StandardCharsets.UTF_8)));
        return sb.toString();
    }

    public static String python(Record r) {
        if (r == null) r = new Record();
        StringBuilder sb = new StringBuilder("import requests\n\nheaders = {\n");
        for (String[] h : codeHeaders(r)) {
            sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
        }
        sb.append("}\nresp = requests.request(").append(pq(safeMethod(r.method)))
          .append(", ").append(pq(r.url)).append(", headers=headers");
        if (bodyLen(r.reqBody) > 0 && isBinaryBody(r.reqBody))
            sb.append(", data=__import__('base64').b64decode(")
              .append(pq(java.util.Base64.getEncoder().encodeToString(r.reqBody))).append(")");
        else if (bodyLen(r.reqBody) > 0)
            sb.append(", data=").append(pq(new String(r.reqBody, StandardCharsets.UTF_8)));
        sb.append(")\nprint(resp.status_code)\nprint(resp.text)\n");
        return sb.toString();
    }

    public static String fetch(Record r) {
        if (r == null) r = new Record();
        StringBuilder sb = new StringBuilder("const resp = await fetch(").append(pq(r.url)).append(", {\n");
        sb.append("  method: ").append(pq(safeMethod(r.method))).append(",\n  headers: {\n");
        for (String[] h : codeHeaders(r)) {
            sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
        }
        sb.append("  }");
        if (bodyLen(r.reqBody) > 0 && (safeMethod(r.method).equals("GET") || safeMethod(r.method).equals("HEAD")))
            sb.append(",\n  // note: fetch forbids a body on GET/HEAD; original body omitted");
        else if (bodyLen(r.reqBody) > 0)
            sb.append(",\n  body: ").append(isBinaryBody(r.reqBody)
                ? "Uint8Array.from(atob("+pq(java.util.Base64.getEncoder().encodeToString(r.reqBody))+"), c => c.charCodeAt(0))"
                : pq(new String(r.reqBody, StandardCharsets.UTF_8)));
        sb.append("\n});\nconsole.log(resp.status);\nconsole.log(await resp.text());\n");
        return sb.toString();
    }
    public static String okhttp(Record r) { return okhttp(r, false); }
    static String okhttp(Record r, boolean kotlin) {
        if (r == null) r = new Record();
        if (kotlin) {
            StringBuilder kb = new StringBuilder(
                "import okhttp3.OkHttpClient\nimport okhttp3.Request\n"
                + "import okhttp3.RequestBody.Companion.toRequestBody\n\n"
                + "val client = OkHttpClient()\nval req = Request.Builder()\n    .url(")
                .append(pqKotlin(r.url)).append(")\n");
            for (String[] h : codeHeaders(r))
                kb.append("    .addHeader(").append(pqKotlin(h[0]))
                  .append(", ").append(pqKotlin(h[1])).append(")\n");
            String km = safeMethod(r.method);
            if (bodyLen(r.reqBody) > 0 && (km.equals("GET") || km.equals("HEAD")))
                kb.append("    // note: OkHttp forbids a body on GET/HEAD; original body omitted\n")
                  .append("    .method(").append(pqKotlin(km)).append(", null)\n");
            else if (bodyLen(r.reqBody) > 0)
                kb.append("    .method(").append(pqKotlin(km)).append(", ")
                  .append(isBinaryBody(r.reqBody)
                      ? "java.util.Base64.getDecoder().decode("
                        + pqKotlin(java.util.Base64.getEncoder().encodeToString(r.reqBody))
                        + ").toRequestBody()"
                      : pqKotlin(new String(r.reqBody, StandardCharsets.UTF_8)) + ".toRequestBody()")
                  .append(")\n");
            else kb.append("    .method(").append(pqKotlin(km)).append(", null)\n");
            kb.append("    .build()\nclient.newCall(req).execute().use { resp ->\n"
                + "    println(resp.code)\n    println(resp.body?.string())\n}\n");
            return kb.toString();
        }
        StringBuilder sb = new StringBuilder("OkHttpClient client = new OkHttpClient();\nRequest.Builder b = new Request.Builder()\n    .url(")
            .append(pqLang(kotlin, r.url)).append(")\n");
        for (String[] h : codeHeaders(r)) {
            sb.append("    .addHeader(").append(pqLang(kotlin, h[0])).append(", ").append(pqLang(kotlin, h[1])).append(")\n");
        }
        if (bodyLen(r.reqBody) > 0 && (safeMethod(r.method).equals("GET") || safeMethod(r.method).equals("HEAD")))
            // OkHttp method("GET", body) throws at runtime.
            sb.append("    // note: OkHttp forbids a body on GET/HEAD; original body omitted\n")
              .append("    .method(").append(pqLang(kotlin, safeMethod(r.method))).append(", null)\n");
        else if (bodyLen(r.reqBody) > 0)
            sb.append("    .method(").append(pqLang(kotlin, safeMethod(r.method)))
              .append(", RequestBody.create(").append(isBinaryBody(r.reqBody)
                ? "java.util.Base64.getDecoder().decode("+pqLang(kotlin, java.util.Base64.getEncoder().encodeToString(r.reqBody))+")"
                : pqLang(kotlin, new String(r.reqBody, StandardCharsets.UTF_8))).append(", null))\n");
        else sb.append("    .method(").append(pqLang(kotlin, safeMethod(r.method))).append(", null)\n");
        sb.append("    ;\ntry (Response resp = client.newCall(b.build()).execute()) {\n    System.out.println(resp.code());\n    System.out.println(resp.body().string());\n}\n");
        return sb.toString();
    }

    public static final String[] CODE_LANGS = {
        "Shell - cURL","Python - Requests","Python - http.client",
        "JavaScript - Fetch","JavaScript - XHR","JavaScript - jQuery",
        "Node - Fetch","Node - Axios","Node - Native","Node - Request","Node - Unirest",
        "Kotlin - OkHttp","Java - OkHttp","PHP - cURL","PHP - Guzzle",
        "Go - net/http","Rust - reqwest","C# - HttpClient","Swift - URLSession",
        "Ruby - Net::HTTP","Dart - http"
    };
    private static java.util.List<String[]> codeHeaders(Record r) {
        java.util.List<String[]> out = new java.util.ArrayList<>();
        java.util.Map<String, Integer> seen = new java.util.HashMap<>();
        if (r.reqHeaders != null) for (String[] h : r.reqHeaders) {
            if (hName(h).isEmpty()) continue;
            String n = hName(h).toLowerCase(Locale.ROOT);
            if (n.equals("host") || n.equals("content-length") || n.equals("connection")
                    || n.equals("transfer-encoding") || n.startsWith(":")) continue;
            Integer idx = seen.get(n);
            if (idx == null) {
                seen.put(n, out.size());
                out.add(new String[]{hName(h), hVal(h)});
            } else {
                String[] prev = out.get(idx);
                String sep = n.equals("cookie") ? "; " : ", ";
                // Exact segment dedup: substring contains dropped a
                // value that happened to appear inside a longer one.
                boolean dup = false;
                for (String seg : prev[1].split(java.util.regex.Pattern.quote(sep), -1))
                    if (seg.equals(hVal(h))) dup = true;
                if (!dup) prev[1] = prev[1] + sep + hVal(h);
            }
        }
        return out;
    }
    /** Code generation honoring the masking switch (MCP generate_code):
     *  mask on = generate from a masked copy (URL query/userinfo, sensitive
     *  headers, sensitive body keys; binary body omitted like HAR), so an
     *  AI client never receives credentials the user asked to mask. The
     *  original record is never mutated. */
    public static String code(Record r, String lang, boolean mask) {
        if (!mask || r == null) return code(r, lang);
        Record c = r.copy();
        c.url = maskUrl(c.url, true);
        c.note = maskBodyText(c.note == null ? "" : c.note);
        c.remark = maskBodyText(c.remark == null ? "" : c.remark);
        for (java.util.List<String[]> hs
                : java.util.Arrays.asList(c.reqHeaders, c.respHeaders, c.respTrailers)) {
            if (hs == null) continue;
            for (String[] h : hs)
                if (h != null && h.length > 1)
                    h[1] = maskHeaderValue(hName(h), hVal(h), true);
        }
        if (bodyLen(c.reqBody) > 0)
            c.reqBody = isBinaryBody(c.reqBody)
                ? ("[二进制内容已脱敏省略 " + c.reqBody.length + " 字节]")
                    .getBytes(StandardCharsets.UTF_8)
                : maskBodyText(new String(c.reqBody, StandardCharsets.UTF_8))
                    .getBytes(StandardCharsets.UTF_8);
        return code(c, lang);
    }
    public static String code(Record r, String lang) {
        if (r == null) r = new Record();
        if (lang == null) lang = "";
        String m = safeMethod(r.method), url = r.url;
        boolean binaryBody = bodyLen(r.reqBody) > 0 && isBinaryBody(r.reqBody);
        String body = bodyLen(r.reqBody) == 0 ? "" : binaryBody
            ? java.util.Base64.getEncoder().encodeToString(r.reqBody)
            : new String(r.reqBody, StandardCharsets.UTF_8);
        // Binary bodies must decode inline in every language: the old
        // generic branches sent the base64 TEXT as the body.
        java.util.List<String[]> hs = codeHeaders(r);
        boolean getHead = m.equals("GET") || m.equals("HEAD");
        String b64 = binaryBody ? body : "";
        // JS binary expression (browser + Node fetch/XHR/jQuery)
        String jsBody = binaryBody
            ? "Uint8Array.from(atob(" + pq(b64) + "), c => c.charCodeAt(0))"
            : pq(body);
        // Node binary expression
        String nodeBody = binaryBody
            ? "Buffer.from(" + pq(b64) + ", 'base64')" : pq(body);
        StringBuilder sb = new StringBuilder();
        switch (lang) {
            case "Shell - cURL": return curl(r);
            case "Python - Requests": return python(r);
            case "JavaScript - Fetch": case "Node - Fetch": return fetch(r);
            case "Kotlin - OkHttp": return okhttp(r, true);
            case "Java - OkHttp": return okhttp(r);
            case "Python - http.client": {
                String scheme = schemeOf(r), host = hostOf(r);
                int port = portOf(r, "https".equals(scheme) ? 443 : 80);
                sb.append("import http.client\nconn = http.client.")
                  .append("https".equals(scheme) ? "HTTPSConnection" : "HTTPConnection")
                  .append("(").append(pq(host)).append(", ").append(port).append(")\nheaders = {\n");
                for (String[] h : hs) sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                // Userinfo in the URL is dropped by http.client (it is
                // not part of host/path); carry it as Basic auth.
                String ui = userinfoOf(r);
                boolean hasAuth = false;
                for (String[] h : hs) if (h[0].equalsIgnoreCase("Authorization")) hasAuth = true;
                if (!ui.isEmpty() && !hasAuth)
                    sb.append("headers[\"Authorization\"] = \"Basic \" + __import__('base64').b64encode(")
                      .append(pq(ui)).append(".encode()).decode()\n");
                sb.append("conn.request(").append(pq(m)).append(", ").append(pq(r.path()))
                  .append(", body=").append(body.isEmpty() ? "None"
                      : binaryBody ? "__import__('base64').b64decode(" + pq(b64) + ")"
                      : pq(body))
                  .append(", headers=headers)\nresp = conn.getresponse()\nprint(resp.status)\nprint(resp.read().decode())\n");
                return sb.toString();
            }
            case "JavaScript - XHR": {
                sb.append("const xhr = new XMLHttpRequest();\nxhr.open(").append(pq(m)).append(", ").append(pq(url)).append(");\n");
                for (String[] h : hs) sb.append("xhr.setRequestHeader(").append(pq(h[0])).append(", ").append(pq(h[1])).append(");\n");
                sb.append("xhr.onload = () => console.log(xhr.status, xhr.responseText);\n");
                if (!body.isEmpty() && getHead)
                    sb.append("// note: XHR ignores a body on GET/HEAD; original body omitted\nxhr.send(null);\n");
                else sb.append("xhr.send(").append(body.isEmpty() ? "null" : jsBody).append(");\n");
                return sb.toString();
            }
            case "JavaScript - jQuery": {
                sb.append("$.ajax({\n  url: ").append(pq(url)).append(",\n  method: ").append(pq(m)).append(",\n  headers: {\n");
                for (String[] h : hs) sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                sb.append("  }");
                if (!body.isEmpty() && getHead)
                    // jQuery appends data to the query string on GET.
                    sb.append(",\n  // note: jQuery would move data into the query on GET/HEAD; original body omitted");
                else if (!body.isEmpty())
                    sb.append(",\n  processData: false,\n  data: ").append(jsBody);
                sb.append("\n}).done((d, s, x) => console.log(x.status, d));\n");
                return sb.toString();
            }
            case "Node - Axios": {
                sb.append("const axios = require('axios');\naxios({\n  method: ").append(pq(m.toLowerCase(Locale.ROOT)))
                  .append(",\n  url: ").append(pq(url)).append(",\n  headers: {\n");
                for (String[] h : hs) sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                sb.append("  }");
                if (!body.isEmpty()) sb.append(",\n  data: ").append(nodeBody);
                sb.append("\n}).then(r => console.log(r.status, r.data));\n");
                return sb.toString();
            }
            case "Node - Native": {
                String mod = "https".equals(schemeOf(r)) ? "https" : "http";
                sb.append("const ").append(mod).append(" = require('").append(mod)
                  .append("');\nconst req = ").append(mod).append(".request(").append(pq(url))
                  .append(", { method: ").append(pq(m)).append(", headers: {\n");
                for (String[] h : hs) sb.append("  ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                sb.append("} }, res => { console.log(res.statusCode); res.on('data', d => process.stdout.write(d)); });\n");
                if (!body.isEmpty()) sb.append("req.write(").append(nodeBody).append(");\n");
                sb.append("req.end();\n");
                return sb.toString();
            }
            case "Node - Request": {
                sb.append("const request = require('request');\nrequest({\n  method: ").append(pq(m))
                  .append(",\n  url: ").append(pq(url)).append(",\n  headers: {\n");
                for (String[] h : hs) sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                sb.append("  }");
                if (!body.isEmpty()) sb.append(",\n  body: ").append(nodeBody);
                sb.append("\n}, (e, r, b) => console.log(r.statusCode, b));\n");
                return sb.toString();
            }
            case "Node - Unirest": {
                sb.append("const unirest = require('unirest');\nunirest(").append(pq(m)).append(", ").append(pq(url)).append(")\n");
                for (String[] h : hs) sb.append("  .header(").append(pq(h[0])).append(", ").append(pq(h[1])).append(")\n");
                if (!body.isEmpty()) sb.append("  .send(").append(nodeBody).append(")\n");
                sb.append("  .end(r => console.log(r.status, r.body));\n");
                return sb.toString();
            }
            case "PHP - cURL": {
                sb.append("<?php\n$ch = curl_init(").append(sqPhp(url)).append(");\ncurl_setopt($ch, CURLOPT_CUSTOMREQUEST, ").append(sqPhp(m)).append(");\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\ncurl_setopt($ch, CURLOPT_HTTPHEADER, [\n");
                for (String[] h : hs) sb.append("  ").append(sqPhp(h[0] + ": " + h[1])).append(",\n");
                sb.append("]);\n");
                if (!body.isEmpty()) sb.append("curl_setopt($ch, CURLOPT_POSTFIELDS, ")
                    .append(binaryBody ? "base64_decode(" + sqPhp(b64) + ")" : sqPhp(body)).append(");\n");
                sb.append("echo curl_exec($ch);\n");
                return sb.toString();
            }
            case "PHP - Guzzle": {
                sb.append("<?php\n$client = new \\GuzzleHttp\\Client();\n$resp = $client->request(")
                  .append(sqPhp(m)).append(", ").append(sqPhp(url)).append(", [\n  'headers' => [\n");
                for (String[] h : hs) sb.append("    ").append(sqPhp(h[0])).append(" => ").append(sqPhp(h[1])).append(",\n");
                sb.append("  ]");
                if (!body.isEmpty()) sb.append(",\n  'body' => ")
                    .append(binaryBody ? "base64_decode(" + sqPhp(b64) + ")" : sqPhp(body));
                sb.append("\n]);\necho $resp->getBody();\n");
                return sb.toString();
            }
            case "Go - net/http": {
                sb.append("package main\n\nimport (\"fmt\";\"io\";\"net/http\"")
                  .append(binaryBody ? ";\"bytes\";\"encoding/base64\"" : ";\"strings\"")
                  .append(")\nfunc main(){\n");
                if (binaryBody)
                    sb.append("bodyBytes,_:=base64.StdEncoding.DecodeString(").append(pq(b64)).append(")\n");
                sb.append("req,_:=http.NewRequest(")
                  .append(pq(m)).append(", ").append(pq(url)).append(", ")
                  .append(body.isEmpty() ? "nil" : binaryBody
                      ? "bytes.NewReader(bodyBytes)"
                      : "strings.NewReader(" + pq(body) + ")").append(")\n");
                for (String[] h : hs) sb.append("req.Header.Set(").append(pq(h[0])).append(", ").append(pq(h[1])).append(")\n");
                sb.append("resp,_:=http.DefaultClient.Do(req)\nb,_:=io.ReadAll(resp.Body)\nfmt.Println(resp.Status,string(b))\n}\n");
                return sb.toString();
            }
            case "Rust - reqwest": {
                boolean stdM = m.matches("GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT");
                sb.append("let client = reqwest::Client::new();\nlet resp = client.request(")
                  .append(stdM ? "reqwest::Method::" + m
                               : "reqwest::Method::from_bytes(" + pqRust(m) + ".as_bytes()).unwrap()")
                  .append(", ").append(pqRust(url)).append(")\n");
                for (String[] h : hs) sb.append("    .header(").append(pqRust(h[0])).append(", ").append(pqRust(h[1])).append(")\n");
                if (!body.isEmpty() && binaryBody)
                    sb.append("    // binary body: needs the base64 crate (engine decode)\n")
                      .append("    .body(base64::Engine::decode(&base64::engine::general_purpose::STANDARD, ")
                      .append(pqRust(b64)).append(").unwrap())\n");
                else if (!body.isEmpty()) sb.append("    .body(").append(pqRust(body)).append(")\n");
                sb.append("    .send().await?;\nprintln!(\"{}\", resp.status());\n");
                return sb.toString();
            }
            case "C# - HttpClient": {
                boolean stdCs = m.matches("GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE");
                sb.append("using var client = new HttpClient();\nvar req = new HttpRequestMessage(")
                  .append(stdCs ? "HttpMethod." + m.charAt(0) + m.substring(1).toLowerCase(Locale.ROOT)
                                : "new HttpMethod(" + pq(m) + ")")
                  .append(", ").append(pq(url)).append(");\n");
                // Content-* headers belong on req.Content in .NET;
                // TryAddWithoutValidation on req.Headers silently
                // returns false for them, and StringContent then
                // overwrote Content-Type with text/plain.
                java.util.List<String[]> contentHs = new ArrayList<>();
                for (String[] h : hs) {
                    String hn = h[0].toLowerCase(Locale.ROOT);
                    if (hn.startsWith("content-") || hn.equals("expires")
                            || hn.equals("last-modified")) contentHs.add(h);
                    else sb.append("req.Headers.TryAddWithoutValidation(")
                        .append(pq(h[0])).append(", ").append(pq(h[1])).append(");\n");
                }
                if (!body.isEmpty()) {
                    sb.append("req.Content = new ByteArrayContent(")
                      .append(binaryBody ? "Convert.FromBase64String(" + pq(b64) + ")"
                          : "System.Text.Encoding.UTF8.GetBytes(" + pq(body) + ")")
                      .append(");\n");
                    for (String[] h : contentHs)
                        sb.append("req.Content.Headers.TryAddWithoutValidation(")
                          .append(pq(h[0])).append(", ").append(pq(h[1])).append(");\n");
                } else if (!contentHs.isEmpty()) {
                    sb.append("// note: content headers omitted (no body to attach them to):");
                    for (String[] h : contentHs) sb.append(' ').append(h[0]);
                    sb.append("\n");
                }
                sb.append("var resp = await client.SendAsync(req);\nConsole.WriteLine(await resp.Content.ReadAsStringAsync());\n");
                return sb.toString();
            }
            case "Swift - URLSession": {
                sb.append("var req = URLRequest(url: URL(string: ").append(pqSwift(url)).append(")!)\nreq.httpMethod = ").append(pqSwift(m)).append("\n");
                for (String[] h : hs) sb.append("req.setValue(").append(pqSwift(h[1])).append(", forHTTPHeaderField: ").append(pqSwift(h[0])).append(")\n");
                if (!body.isEmpty() && binaryBody)
                    sb.append("req.httpBody = Data(base64Encoded: ").append(pqSwift(b64)).append(")\n");
                else if (!body.isEmpty())
                    sb.append("req.httpBody = ").append(pqSwift(body)).append(".data(using: .utf8)\n");
                sb.append("let (data, resp) = try await URLSession.shared.data(for: req)\nprint(String(data: data, encoding: .utf8) ?? \"\")\n");
                return sb.toString();
            }
            case "Ruby - Net::HTTP": {
                boolean stdRb = m.matches("GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE");
                sb.append("require 'net/http'\nuri = URI(").append(pqRuby(url)).append(")\nreq = ")
                  .append(stdRb ? "Net::HTTP::" + m.charAt(0) + m.substring(1).toLowerCase(Locale.ROOT) + ".new(uri)"
                                : "Net::HTTPGenericRequest.new(" + pqRuby(m) + ", true, true, uri)")
                  .append("\n");
                for (String[] h : hs) sb.append("req[").append(pqRuby(h[0])).append("] = ").append(pqRuby(h[1])).append("\n");
                if (!body.isEmpty() && binaryBody)
                    sb.append("require 'base64'\nreq.body = Base64.decode64(").append(pqRuby(b64)).append(")\n");
                else if (!body.isEmpty())
                    sb.append("req.body = ").append(pqRuby(body)).append("\n");
                sb.append("resp = Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == 'https') { |h| h.request(req) }\nputs resp.body\n");
                return sb.toString();
            }
            case "Dart - http": {
                boolean helper = m.matches("GET|POST|PUT|PATCH|DELETE|HEAD")
                        && !(body.length() > 0 && (m.equals("GET") || m.equals("HEAD")))
                        && !binaryBody;
                sb.append("import 'package:http/http.dart' as http;\n");
                if (binaryBody) sb.append("import 'dart:convert' show base64Decode;\n");
                if (helper) {
                    sb.append("final resp = await http.").append(m.toLowerCase(Locale.ROOT))
                      .append("(Uri.parse(").append(pqDollar(url)).append("), headers: {\n");
                    for (String[] h : hs) sb.append("  ").append(pqDollar(h[0])).append(": ").append(pqDollar(h[1])).append(",\n");
                    sb.append("}");
                    if (!body.isEmpty()) sb.append(", body: ").append(pqDollar(body));
                    sb.append(");\nprint(resp.body);\n");
                } else {
                    sb.append("final req = http.Request(").append(pqDollar(m))
                      .append(", Uri.parse(").append(pqDollar(url)).append("));\nreq.headers.addAll({\n");
                    for (String[] h : hs) sb.append("  ").append(pqDollar(h[0])).append(": ").append(pqDollar(h[1])).append(",\n");
                    sb.append("});\n");
                    if (!body.isEmpty() && binaryBody)
                        sb.append("req.bodyBytes = base64Decode(").append(pqDollar(b64)).append(");\n");
                    else if (!body.isEmpty())
                        sb.append("req.body = ").append(pqDollar(body)).append(";\n");
                    sb.append("final resp = await http.Response.fromStream(await req.send());\nprint(resp.body);\n");
                }
                return sb.toString();
            }
            default: return curl(r);
        }
    }
    /** Decoded userinfo ("user:pass") from the record URL, or "". */
    static String userinfoOf(Record r) {
        if (r == null || r.url == null) return "";
        try {
            String ui = new java.net.URI(r.url).getUserInfo();
            return ui == null ? "" : ui;
        } catch (Exception e) { return ""; }
    }
    static String schemeOf(Record r) {
        // URL wins: Record.scheme defaults to "http", so a stale field
        // generated plaintext http.client/Node code for an https URL.
        if (r.url != null) {
            String u = r.url.toLowerCase(Locale.ROOT);
            if (u.startsWith("https://") || u.startsWith("wss://")) return "https";
            if (u.startsWith("http://") || u.startsWith("ws://")) return "http";
        }
        if (r.scheme != null && (r.scheme.equals("https") || r.scheme.equals("http"))) return r.scheme;
        return "http";
    }
    static String hostOf(Record r) {
        if (r.host != null && !r.host.isEmpty()) return r.host;
        try {
            String h = new java.net.URI(r.url).getHost();
            return h == null ? "" : h;
        } catch (Exception e) { return ""; }
    }
    static int portOf(Record r, int dflt) {
        try {
            int p = new java.net.URI(r.url).getPort();
            return p > 0 ? p : dflt;
        } catch (Exception e) { return dflt; }
    }
    static boolean isBinaryBody(byte[] b) {
        if (b == null || b.length == 0) return false;
        int n = Math.min(b.length, 4096);
        for (int i = 0; i < n; i++) if (b[i] == 0) return true;
        try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(b));
            return false;
        } catch (Exception e) { return true; }
    }
    /** Append ,"text":... (+,"encoding":"base64" for binary). Masked text
     *  bodies get sensitive form/JSON keys masked. */
    private static void appendBodyText(StringBuilder sb, byte[] body, boolean mask) {
        if (body == null) body = new byte[0];
        if (isBinaryBody(body)) {
            if (mask) {
                // Masking on: binary bodies may embed credentials; omit.
                sb.append(",\"text\":").append(q("[二进制内容已脱敏省略 " + body.length + " 字节]"));
            } else {
                sb.append(",\"text\":").append(q(java.util.Base64.getEncoder().encodeToString(body)))
                  .append(",\"encoding\":\"base64\"");
            }
        } else {
            String t = new String(body, StandardCharsets.UTF_8);
            if (mask) t = maskBodyText(t);
            sb.append(",\"text\":").append(q(t));
        }
    }
    private static final String[] SENSITIVE_KEY_WORDS = {
        "token","password","passwd","secret","api-key","api_key","apikey",
        "credential","session","authorization","auth","jwt","otp","cvv",
        "private-key","private_key","privatekey","access-key","access_key",
        "accesskey","signature","sign","code","cookie","bearer","csrf",
        "xsrf","sid","appkey","ticket","passcode","passphrase",
        "assertion","saml","code_verifier","codeverifier",
        "master-key","master_key","masterkey","encryption-key","encryption_key","encryptionkey"};
    /** Bare OAuth/verification names: refresh/access/captcha/sms/
     *  answer as whole word, separator suffix/prefix, or camelCase
     *  suffix (userRefresh) / prefix (smsCode) — never as a plain
     *  substring, so accessCount/answeredCount stay visible.
     *  access is suffix-only (accessCount, accessLevel are not
     *  credentials; access_token already matches via token).
     *  private matches anywhere (privateData/private_key/...). */
    static boolean sensitiveBareKey(String key) {
        if (key == null) return false;
        String raw = key.trim();
        String k = raw.toLowerCase(Locale.ROOT);
        if (k.contains("private")) return true;
        for (String w : new String[]{"refresh", "captcha", "sms", "answer"}) {
            if (k.equals(w) || k.endsWith("_" + w) || k.endsWith("-" + w)
                    || k.endsWith("." + w) || k.startsWith(w + "_")
                    || k.startsWith(w + "-") || k.startsWith(w + "."))
                return true;
            String cap = Character.toUpperCase(w.charAt(0)) + w.substring(1);
            if (raw.length() > w.length() && raw.endsWith(cap)) return true;
            if (raw.length() > w.length() && k.startsWith(w)
                    && Character.isUpperCase(raw.charAt(w.length())))
                return true;
        }
        return k.equals("access") || k.endsWith("_access")
                || k.endsWith("-access") || k.endsWith(".access")
                || (raw.length() > 6 && raw.endsWith("Access"));
    }
    static boolean sensitiveJsonKey(String key) {
        String k = key.toLowerCase(Locale.ROOT);
        for (String w : SENSITIVE_KEY_WORDS) if (k.contains(w)) return true;
        return sensitiveBareKey(key) || isSensitiveQueryParam(key);
    }
    /** Index just past the closing quote, or -1 if unterminated. */
    static int jsonStringEnd(String s, int start) {
        for (int i = start + 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') i++;
            else if (c == '"') return i + 1;
        }
        return -1;
    }
    /** Index just past the matching '}' (string-aware), or -1. */
    static int jsonObjectEnd(String s, int start) {
        int depth = 0;
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') {
                int e = jsonStringEnd(s, i);
                if (e < 0) return -1;
                i = e - 1;
            } else if (c == '{') depth++;
            else if (c == '}' && --depth == 0) return i + 1;
        }
        return -1;
    }
    /** Index just past the matching ']' (string/nesting-aware), or -1.
     *  The old regex array mask [^\[\]]* leaked nested arrays/objects
     *  under a sensitive key: {"token":[[...]]} / {"token":[{...}]}. */
    static int jsonArrayEnd(String s, int start) {
        int depth = 0;
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') {
                int e = jsonStringEnd(s, i);
                if (e < 0) return -1;
                i = e - 1;
            } else if (c == '[' || c == '{') depth++;
            else if ((c == ']' || c == '}') && --depth == 0) return i + 1;
        }
        return -1;
    }
    /** Mask string/object/array values under sensitive JSON keys, linear scan. */
    static String maskJsonSensitive(String s) {
        StringBuilder out = null;
        int i = 0, last = 0, n = s.length();
        while (i < n) {
            if (s.charAt(i) != '"') { i++; continue; }
            int keyEnd = jsonStringEnd(s, i);
            if (keyEnd < 0) break;
            int j = keyEnd;
            while (j < n && (s.charAt(j) == ' ' || s.charAt(j) == '\t'
                    || s.charAt(j) == '\n' || s.charAt(j) == '\r')) j++;
            if (j >= n || s.charAt(j) != ':') { i = keyEnd; continue; }
            j++;
            while (j < n && (s.charAt(j) == ' ' || s.charAt(j) == '\t'
                    || s.charAt(j) == '\n' || s.charAt(j) == '\r')) j++;
            if (j >= n) break;
            char v = s.charAt(j);
            if (!sensitiveJsonKey(s.substring(i + 1, keyEnd - 1))) {
                i = keyEnd; continue;
            }
            int valEnd;
            String masked;
            if (v == '"' || v == '{' || v == '[') {
                valEnd = v == '"' ? jsonStringEnd(s, j)
                        : v == '{' ? jsonObjectEnd(s, j) : jsonArrayEnd(s, j);
                masked = v == '"' ? "\"***\""
                        : v == '{' ? "\"{***}\"" : "\"[***]\"";
            } else {
                // Numeric/boolean/null literal under a sensitive key
                // ({"captcha":1234}): mask the whole token here so
                // bare-name keys the numeric regex does not list are
                // covered without substring overmasking.
                int e = j;
                while (e < n) {
                    char c = s.charAt(e);
                    if (c == ',' || c == '}' || c == ']' || c == ' '
                            || c == '\t' || c == '\n' || c == '\r') break;
                    e++;
                }
                if (e == j) { i = keyEnd; continue; }
                valEnd = e; masked = "\"***\"";
            }
            if (out == null) out = new StringBuilder(n);
            if (valEnd < 0) {
                // Unterminated sensitive value: the 262144 head cut
                // (or a malformed body) removed the closing quote/
                // brace. Mask everything to the end instead of
                // leaking the head of a long token/password (H1).
                out.append(s, last, j).append(masked);
                last = n; i = n; break;
            }
            out.append(s, last, j).append(masked);
            last = valEnd; i = valEnd;
        }
        if (out == null) return s;
        return out.append(s, last, n).toString();
    }
    /** Mask sensitive keys in form-encoded and JSON-ish bodies. */
    public static String maskBodyText(String t) {
        if (t == null || t.isEmpty()) return t == null ? "" : t;
        // Cap regex work: oversized bodies are masked on the head only
        // and explicitly marked, never scanned whole.
        boolean truncated=false;
        if(t.length()>262144){t=t.substring(0,262144);truncated=true;}
        String low=t.toLowerCase(java.util.Locale.ROOT);
        boolean maybeSensitive=low.contains("\\u")||low.contains("token")||low.contains("password")
            ||low.contains("passwd")||low.contains("secret")||low.contains("api")
            ||low.contains("credential")||low.contains("session")
            ||low.contains("authorization")||low.contains("auth")
            ||low.contains("jwt")||low.contains("otp")||low.contains("cookie")
            ||low.contains("bearer")||low.contains("csrf")||low.contains("xsrf")
            ||low.contains("sid")||low.contains("ticket")||low.contains("code")
            ||low.contains("key")||low.contains("sign")||low.contains("cvv")
            ||low.contains("pass")||low.contains("pwd")||low.contains("pin")
            ||low.contains("phone")||low.contains("mobile")||low.contains("email")
            ||low.contains("idcard")||low.contains("openid")||low.contains("private")
            ||low.contains("master")||low.contains("encryption")||low.contains("appkey")
            ||low.contains("basic")||low.contains("eyj")||low.contains("http")
            ||low.contains("verification")||low.contains("ticket")
            ||low.contains("assertion")||low.contains("saml")||low.contains("verifier")
            ||low.contains("refresh")||low.contains("access")
            ||low.contains("captcha")||low.contains("sms")
            ||low.contains("answer");
        if(!maybeSensitive)return truncated?t+"\n...[脱敏截断]":t;
        String out = t;
        // Decode unicode escapes first so escaped keys cannot evade masking.
        if(out.contains("\\u")){
            java.util.regex.Matcher um=P_UNICODE_ESC.matcher(out);
            StringBuffer ub=new StringBuffer();
            while(um.find())um.appendReplacement(ub,java.util.regex.Matcher.quoteReplacement(
                String.valueOf((char)Integer.parseInt(um.group(1),16))));
            um.appendTail(ub);out=ub.toString();
        }
        // form: key=value&...
        if (out.contains("=") && !out.trim().startsWith("{") && !out.trim().startsWith("[")) {
            String[] pairs = out.split("[&;]", -1);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < pairs.length; i++) {
                if (i > 0) sb.append('&');
                int eq = pairs[i].indexOf('=');
                String fk = eq > 0 ? pairs[i].substring(0, eq)
                        .replace('[', '.').replace("]", "") : "";
                if (eq > 0 && (isSensitiveQueryParam(pairs[i].substring(0, eq))
                        || isSensitiveQueryParam(fk)))
                    sb.append(pairs[i], 0, eq + 1).append("***");
                else sb.append(pairs[i]);
            }
            out = sb.toString();
        }
        // JSON: "key":"value" / "key":{...} via manual linear scan.
        // The regex form ((?:\\.|[^"\\])*) recursed per character in
        // java.util.regex and StackOverflowed on sensitive values over
        // a few KB (long tokens/JWTs) - proven in vc811 tests.
        out = maskJsonSensitive(out);
        out = P_MASK_JSON_NUM.matcher(out).replaceAll("$1\"***\"");
        out = P_MASK_JSON_ARR.matcher(out).replaceAll("$1\"[***]\"");
        // XML: <password>...</password> etc.
        out = P_MASK_XML.matcher(out).replaceAll("$1***$3");
        out = P_MASK_XML_BARE.matcher(out).replaceAll("$1***$3");
        // XML attributes: password="x" / token='x'
        out = P_MASK_XML_ATTR_DQ.matcher(out).replaceAll("$1\"***\"");
        out = P_MASK_XML_ATTR_SQ.matcher(out).replaceAll("$1'***'");
        out = P_MASK_XML_ATTR_BARE_DQ.matcher(out).replaceAll("$1\"***\"");
        out = P_MASK_XML_ATTR_BARE_SQ.matcher(out).replaceAll("$1'***'");
        // multipart: name="password" blank-line value
        out = P_MASK_MULTIPART.matcher(out).replaceAll("$1***");
        out = P_MASK_MULTIPART_BARE.matcher(out).replaceAll("$1***");
        // Embedded credentials in free text / string values / logs.
        out = P_MASK_BEARER.matcher(out).replaceAll("$1 ***");
        out = P_MASK_JWT.matcher(out).replaceAll("***");
        out = P_MASK_FORM_PAIR.matcher(out).replaceAll("$1$2***");
        out = P_MASK_FORM_PAIR_BARE.matcher(out).replaceAll("$1$2***");
        out = P_MASK_FORM_PAIR_CAMEL.matcher(out).replaceAll("$1$2***");
        if (truncated) {
            // Head cut removed the closing tag/quote/JWT tail.
            out = P_MASK_XML_UNCLOSED.matcher(out).replaceAll("$1***");
            out = P_MASK_XML_ATTR_UNCLOSED_DQ.matcher(out).replaceAll("$1\"***\"");
            out = P_MASK_XML_ATTR_UNCLOSED_SQ.matcher(out).replaceAll("$1'***'");
            out = P_MASK_JWT_FRAGMENT.matcher(out).replaceAll("***");
        }
        java.util.regex.Matcher um2 = P_MASK_EMBED_URL.matcher(out);
        StringBuffer ub2 = new StringBuffer();
        while (um2.find()) {
            String u = um2.group(), trail = "";
            while (!u.isEmpty() && ".,;:!?)]}\"".indexOf(u.charAt(u.length() - 1)) >= 0) {
                trail = u.charAt(u.length() - 1) + trail;
                u = u.substring(0, u.length() - 1);
            }
            um2.appendReplacement(ub2, java.util.regex.Matcher
                    .quoteReplacement(maskUrl(u, true) + trail));
        }
        um2.appendTail(ub2);
        out = ub2.toString();
        return truncated?out+"\n...[脱敏截断]":out;
    }
    /** MCP body preview: at most 20000 chars, truncating the byte array
     *  BEFORE decoding / base64-encoding. Decoding an 8MB body (or
     *  base64-encoding it) only to keep 20000 chars wasted memory and
     *  time on every get_record. Masking still sees the same first
     *  262144 chars maskBodyText would scan (786432 bytes guarantee
     *  that many UTF-8 chars), so a sensitive value crossing the
     *  20000-char cut is still masked, never leaked in part. */
    public static String bodyTextPreview(byte[] b, boolean mask) {
        if (b == null || b.length == 0) return "";
        for (int i = 0; i < Math.min(b.length, 4096); i++) {
            if (b[i] == 0) {
                // Masking on: binary may embed credentials; omit like HAR
                // instead of handing MCP clients a base64 copy.
                if (mask) return "[二进制内容已脱敏省略 " + b.length + " 字节]";
                long totalB64 = ((b.length + 2L) / 3L) * 4L;
                String head = java.util.Base64.getEncoder()
                    .encodeToString(java.util.Arrays.copyOf(b, Math.min(b.length, 15000)));
                String body = totalB64 > 20000
                    ? head + "\n[truncated: showing 20000 of " + totalB64 + " chars]" : head;
                return "[binary " + b.length + " bytes, base64] " + body;
            }
        }
        int headBytes = mask ? Math.min(b.length, 786432) : Math.min(b.length, 65536);
        String t = new String(b, 0, headBytes, StandardCharsets.UTF_8);
        if (mask) t = maskBodyText(t);
        if (t.length() > 20000)
            return t.substring(0, 20000)
                + "\n[truncated: showing 20000 chars of " + b.length + " bytes]";
        return t;
    }
    static String safeMethod(String m) {
        String up = m == null ? "GET" : m.trim().toUpperCase(Locale.ROOT);
        if (up.equals("CONNECT")) return "GET"; // tunnel record: generate the inner https GET
        return up.matches("[A-Z][A-Z0-9_-]{0,19}") ? up : "GET";
    }
    private static String headersJson(List<String[]> hs, boolean mask) {
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        if (hs != null) for (String[] h : hs) {
            if (hName(h).isEmpty()) continue;
            if (!first) sb.append(',');
            first = false;
            String v = maskHeaderValue(hName(h), hVal(h), mask);
            sb.append("{\"name\":").append(q(hName(h))).append(",\"value\":").append(q(v)).append('}');
        }
        return sb.append(']').toString();
    }

    // ---- shared masking logic (HAR export, report upload, MCP) ----
    public static boolean isSensitiveHeader(String name) {
        if (name == null) return false;
        String n = name.trim().toLowerCase(Locale.ROOT);
        return n.equals("authorization") || n.equals("proxy-authorization")
                || n.equals("cookie") || n.equals("set-cookie")
                || n.contains("token") || n.contains("api-key") || n.contains("apikey")
                || n.contains("api_key") || n.contains("secret") || n.contains("password")
                || n.contains("passwd") || n.contains("credential") || n.contains("session")
                || n.equals("x-auth") || n.contains("access-key") || n.contains("private-key")
                || n.contains("auth") || n.contains("jwt") || n.contains("bearer")
                || n.contains("csrf") || n.contains("xsrf") || n.equals("key")
                || n.contains("private") || n.contains("signature")
                || n.contains("otp") || n.contains("pin-code")
                || n.contains("passcode") || n.contains("passphrase")
                || n.equals("pwd") || n.equals("x-pwd") || n.equals("x-pin")
                || n.contains("phone") || n.contains("mobile") || n.contains("email")
                || n.contains("idcard") || n.contains("openid")
                || n.equals("x-key") || n.equals("x-sign") || n.contains("subscription-key")
                || n.contains("master-key") || n.contains("master_key")
                || n.contains("encryption-key") || n.contains("encryption_key")
                || n.equals("sign") || n.contains("ticket") || n.equals("sid")
                || n.contains("verification") || n.contains("id-card")
                || n.contains("id_card")
                || n.equals("x-cookie") || n.equals("cookie2") || n.equals("set-cookie2")
                || n.contains("device-id") || n.contains("deviceid")
                || n.contains("assertion") || n.contains("saml")
                || n.contains("encryption") || n.equals("pass")
                || n.endsWith("-pass") || n.contains("pass-word")
                || n.contains("pass_word")
                // Device / client-IP / location / bare OAuth headers
                // (X-Device, X-IMEI, X-Fingerprint, X-Forwarded-For,
                // X-Real-IP, X-Location, X-Refresh, X-Access,
                // X-User-Id). Exact Location/Content-Location stay
                // URL-masked in maskHeaderValue, and Access-Control-*
                // CORS headers are not credentials.
                || n.contains("device") || n.contains("imei")
                || n.contains("fingerprint") || n.contains("forwarded-for")
                || n.contains("real-ip") || n.contains("client-ip")
                || (n.contains("location") && !n.equals("location")
                    && !n.equals("content-location"))
                || n.contains("refresh")
                || n.equals("access") || n.endsWith("-access")
                || (n.contains("-access-") && !n.startsWith("access-control"))
                || n.contains("user-id") || n.contains("userid")
                || n.contains("user_id") || n.contains("installation");
    }
    public static String maskHeaderValue(String name, String value, boolean mask) {
        if (value == null) value = "";
        if (!mask) return value;
        if (isSensitiveHeader(name)) return "***";
        String n = name == null ? "" : name.trim().toLowerCase(Locale.ROOT);
        if (n.equals("location") || n.equals("referer") || n.equals("referrer")
                || n.equals("content-location") || n.equals("link") || n.equals("refresh")
                || n.equals(":path") || n.contains("url") || n.contains("uri")
                || n.contains("redirect") || n.contains("referer"))
            return maskUrl(value, true);
        // Credentials ride in innocent-named headers too
        // (X-Custom: Bearer ..., X-Callback: https://h/?token=...);
        // masking only URL-named headers leaked those verbatim.
        String v = P_MASK_BEARER.matcher(value).replaceAll("$1 ***");
        v = P_MASK_JWT.matcher(v).replaceAll("***");
        if (v.contains("://")) {
            java.util.regex.Matcher um = P_MASK_EMBED_URL.matcher(v);
            StringBuffer ub = new StringBuffer();
            while (um.find())
                um.appendReplacement(ub, java.util.regex.Matcher
                        .quoteReplacement(maskUrl(um.group(), true)));
            um.appendTail(ub);
            v = ub.toString();
        }
        return v;
    }
    public static boolean isSensitiveQueryParam(String name) {
        if (name == null) return false;
        String raw = urlDecode(name).trim();
        String n = raw.toLowerCase(Locale.ROOT);
        // *_key / *-key / camelCase *Key (master_key, encryptionKey)
        // carry credentials; plain "keyword" must stay visible.
        if (n.endsWith("_key") || n.endsWith("-key")
                || (raw.endsWith("Key") && raw.length() > 3)) return true;
        // camelCase credential suffixes: userPass / loginPwd / userPin
        if (raw.endsWith("Pass") || raw.endsWith("Pwd") || raw.endsWith("Pin")) return true;
        if (n.endsWith("_pass") || n.endsWith("-pass") || n.endsWith("_pwd")
                || n.endsWith("_pin") || n.endsWith("-pin")) return true;
        // Bare refresh/access/captcha/sms/answer/privateData
        // (whole-word/suffix; accessCount stays visible).
        if (sensitiveBareKey(raw)) return true;
        return n.equals("auth") || n.equals("key") || n.equals("pwd") || n.equals("sig")
                || n.equals("pass") || n.contains("passcode")
                || n.contains("passphrase") || n.equals("private")
                || n.contains("token") || n.contains("password") || n.contains("passwd")
                || n.contains("secret") || n.contains("api_key") || n.contains("apikey")
                || n.contains("api-key") || n.contains("access_key")
                || n.contains("private_key") || n.contains("session")
                || n.contains("cookie") || n.contains("authorization")
                || n.contains("signature") || n.contains("credential")
                || n.equals("code") || n.contains("authcode") || n.equals("ticket")
                || n.equals("jwt") || n.contains("otp") || n.equals("pin")
                || n.contains("appkey") || n.contains("app_key") || n.equals("sid")
                || n.equals("sign") || n.contains("verify_code") || n.contains("sms_code")
                || n.contains("csrf") || n.contains("xsrf") || n.contains("ticket")
                || n.contains("bearer") || n.contains("phone") || n.contains("mobile")
                || n.contains("email") || n.contains("idcard") || n.contains("openid")
                || n.contains("verification") || n.contains("verifycode")
                || n.contains("assertion") || n.contains("saml")
                || n.contains("code_verifier") || n.contains("codeverifier")
                || n.contains("id_card") || n.contains("id-card")
                || n.contains("accesskey") || n.contains("privatekey")
                || n.contains("encryptionkey") || n.contains("masterkey")
                || n.contains("pass_word") || n.contains("pass-word")
                || n.equals("tel") || n.contains("msisdn")
                || n.endsWith("_code") || n.endsWith("-code")
                || (raw.endsWith("Code") && raw.length() > 4);
    }
    /** Mask sensitive query parameter values (and any userinfo password). */
    public static String maskUrl(String url, boolean mask) {
        if (!mask || url == null) return url == null ? "" : url;
        String out = url;
        int scheme = out.indexOf("://");
        if (scheme >= 0) {
            int authStart = scheme + 3;
            int authEnd = out.length();
            for (char c : new char[]{'/', '?', '#'}) {
                int i = out.indexOf(c, authStart);
                if (i >= 0 && i < authEnd) authEnd = i;
            }
            int at = out.lastIndexOf('@', authEnd - 1);
            if (at >= authStart) {
                int colon = out.indexOf(':', authStart);
                if (colon >= 0 && colon < at)
                    out = out.substring(0, colon + 1) + "***" + out.substring(at);
                else
                    // Token-only userinfo (https://<token>@host, git
                    // style) is itself the credential.
                    out = out.substring(0, authStart) + "***" + out.substring(at);
            }
        }
        out = P_MASK_URL_PATH.matcher(out).replaceAll("$1***");
        int qi = out.indexOf('?');
        if (qi < 0) {
            int fi0 = out.indexOf('#');
            if (fi0 < 0) return out;
            // fragment-only URL (OAuth implicit flow): mask #access_token=...
            StringBuilder fb = new StringBuilder(out.substring(0, fi0 + 1));
            String[] fpairs = out.substring(fi0 + 1).split("[&;]", -1);
            for (int i = 0; i < fpairs.length; i++) {
                if (i > 0) fb.append('&');
                String pair = fpairs[i];
                int eq = pair.indexOf('=');
                if (eq > 0 && isSensitiveQueryParam(pair.substring(0, eq)))
                    fb.append(pair, 0, eq + 1).append("***");
                else fb.append(pair);
            }
            return fb.toString();
        }
        int fi = out.indexOf('#', qi);
        String query = fi >= 0 ? out.substring(qi + 1, fi) : out.substring(qi + 1);
        String frag = fi >= 0 ? out.substring(fi) : "";
        StringBuilder sb = new StringBuilder(out.substring(0, qi + 1));
        String[] pairs = query.split("[&;]", -1);
        for (int i = 0; i < pairs.length; i++) {
            if (i > 0) sb.append('&');
            String pair = pairs[i];
            int eq = pair.indexOf('=');
            if (eq > 0 && isSensitiveQueryParam(pair.substring(0, eq)))
                sb.append(pair, 0, eq + 1).append("***");
            else sb.append(pair);
        }
        if (frag.length() > 1) {
            sb.append('#');
            String[] fpairs = frag.substring(1).split("[&;]", -1);
            for (int i = 0; i < fpairs.length; i++) {
                if (i > 0) sb.append('&');
                String pair = fpairs[i];
                int eq = pair.indexOf('=');
                if (eq > 0 && isSensitiveQueryParam(pair.substring(0, eq)))
                    sb.append(pair, 0, eq + 1).append("***");
                else sb.append(pair);
            }
            return sb.toString();
        }
        return sb.append(frag).toString();
    }

    private static String queryJson(String url, boolean mask) {
        StringBuilder sb = new StringBuilder("[");
        int qi = url == null ? -1 : url.indexOf('?');
        if (qi >= 0) {
            boolean first = true;
            String qstr = url.substring(qi + 1);
            int fi2 = qstr.indexOf('#');
            if (fi2 >= 0) qstr = qstr.substring(0, fi2);
            for (String pair : qstr.split("[&;]")) {
                if (pair.isEmpty()) continue;
                int eq = pair.indexOf('=');
                String k = eq >= 0 ? pair.substring(0, eq) : pair;
                String v = eq >= 0 ? pair.substring(eq + 1) : "";
                if (!first) sb.append(',');
                first = false;
                sb.append("{\"name\":").append(q(urlDecode(k)))
                  .append(",\"value\":").append(q(mask && isSensitiveQueryParam(k) ? "***" : urlDecode(v))).append('}');
            }
        }
        return sb.append(']').toString();
    }

    public static String urlDecode(String s) {
        if(s==null)return "";
        StringBuilder out=new StringBuilder(); java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(c=='%'&&i+2<s.length()){
                int hi=Character.digit(s.charAt(i+1),16),lo=Character.digit(s.charAt(i+2),16);
                if(hi>=0&&lo>=0){bytes.write((hi<<4)|lo);i+=2;continue;}
            }
            if(bytes.size()>0){out.append(new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8));bytes.reset();}
            out.append(c=='+'?' ':c);
        }
        if(bytes.size()>0)out.append(new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8));
        return out.toString();
    }

    private static String headerOf(List<String[]> hs, String name) {
        if (hs != null) for (String[] h : hs) if (hName(h).equalsIgnoreCase(name)) return hVal(h);
        return "";
    }

    static String q(String s) {
        if (s == null) s = "";
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        int start = 0, n = s.length();
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            String esc = null;
            switch (c) {
                case '"': esc = "\\\""; break;
                case '\\': esc = "\\\\"; break;
                case '\n': esc = "\\n"; break;
                case '\r': esc = "\\r"; break;
                case '\t': esc = "\\t"; break;
                default:
                    if (c < 0x20) esc = "\\u00" + "0123456789abcdef".charAt((c >> 4) & 15)
                            + "0123456789abcdef".charAt(c & 15);
                    else if ((Character.isHighSurrogate(c)
                            && (i + 1 >= n || !Character.isLowSurrogate(s.charAt(i + 1))))
                        || (Character.isLowSurrogate(c)
                            && (i == 0 || !Character.isHighSurrogate(s.charAt(i - 1)))))
                        // Lone surrogate (imported HAR "\ud800" in a
                        // URL/header) written raw becomes U+FFFD in the
                        // UTF-8 file; escape it so it round-trips.
                        esc = String.format("\\u%04x", (int) c);
            }
            if (esc != null) {
                if (i > start) sb.append(s, start, i);
                sb.append(esc);
                start = i + 1;
            }
        }
        if (n > start) sb.append(s, start, n);
        return sb.append('"').toString();
    }

    private static String sq(String s) { if (s == null) s = ""; return "'" + s.replace("'", "'\\''") + "'"; }
    /** Generic double-quoted literal (Java/JS/Python/Go/C#/Dart/Ruby):
     *  control chars must be escaped, raw C0 bytes are illegal or
     *  silently altered in most of those languages. */
    private static String pq(String s) { return pqMode(s, 0); }
    private static String pqLang(boolean kotlin, String s) {
        return kotlin ? pqKotlin(s) : pq(s);
    }
    /** Kotlin: $ starts a template, and \\f is not a Kotlin escape. */
    private static String pqKotlin(String s) { return pqMode(s, 1); }
    /** Dart: $ starts interpolation. */
    private static String pqDollar(String s) { return pqMode(s, 2); }
    /** Ruby: #{, #@ and #$ all interpolate. */
    private static String pqRuby(String s) { return pqMode(s, 3); }
    /** Swift/Rust: unicode escape is \\u{XX}, not \\uXXXX; Swift also
     *  interpolates \\( . The old replace-after-escape turned a literal
     *  backslash+paren into a live Swift interpolation. */
    private static String pqSwift(String s) { return pqMode(s, 4); }
    private static String pqRust(String s) { return pqMode(s, 5); }
    private static String pqMode(String s, int mode) {
        if (s == null) s = "";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"': sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f':
                    // Kotlin has no \\f escape; use the unicode form.
                    sb.append(mode == 1 ? "\\u000c" : "\\f"); break;
                case '$':
                    sb.append(mode == 1 || mode == 2 ? "\\$" : "$"); break;
                case '#':
                    if (mode == 3 && i + 1 < s.length()
                            && "{@$".indexOf(s.charAt(i + 1)) >= 0)
                        sb.append("\\#");
                    else sb.append('#');
                    break;
                case '(':
                    // Swift interpolation is backslash+paren; the
                    // backslash was already doubled above when literal,
                    // so a bare '(' here needs no escape. Kept explicit.
                    sb.append('('); break;
                default:
                    boolean lone = (Character.isHighSurrogate(c)
                            && (i + 1 >= s.length()
                                || !Character.isLowSurrogate(s.charAt(i + 1))))
                        || (Character.isLowSurrogate(c)
                            && (i == 0 || !Character.isHighSurrogate(s.charAt(i - 1))));
                    if (c < 0x20 || c == 0x7f || lone) {
                        // Lone surrogate raw becomes U+FFFD when the
                        // generated code is saved as UTF-8.
                        if (mode == 4 || mode == 5)
                            sb.append(String.format("\\u{%x}", (int) c));
                        else sb.append(String.format("\\u%04x", (int) c));
                    } else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
    /** PHP single-quoted: only \\ and \' are escapes, no interpolation. */
    private static String sqPhp(String s) {
        if (s == null) s = "";
        return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'";
    }

    /** Delete files in dir older than maxAgeMs (share-cache hygiene:
     *  exported HAR/CA copies must not linger in cache forever).
     *  Returns count deleted; never follows into subdirectories. */
    public static int pruneOldFiles(java.io.File dir, long maxAgeMs, long nowMs) {
        if (dir == null || !dir.isDirectory()) return 0;
        java.io.File[] fs = dir.listFiles();
        if (fs == null) return 0;
        int n = 0;
        for (java.io.File f : fs) {
            if (f.isFile() && nowMs - f.lastModified() > maxAgeMs && f.delete()) n++;
        }
        return n;
    }
}
