package com.yuez.yucapture.core;

import java.util.*;

/** One captured HTTP exchange (or a bypassed TLS connection). */
public final class Record {
    public long id;
    public long sessionId;
    public String appName = "";
    public String appId = "";
    public String method = "";
    public String url = "";
    public String host = "";
    public String scheme = "http";
    public String protocol = "";          // HTTP/1.1, TLS tunnel...
    public int statusCode = 0;
    public String statusText = "";
    public String state = "等待响应";       // 等待响应/完成/失败/直通
    public String note = "";               // bypass / failure reason
    public long reqStart, reqEnd, respStart, respEnd;
    public String serverAddr = "";
    public String clientAddr = "";
    public String tlsVersion = "";
    public String tlsSni = "";
    public String tlsAlpn = "";
    public String tlsCipher = "";
    public String certSubject = "", certIssuer = "", certValidity = "";
    public String certSha1 = "", certSerial = "";
    public String certSha256 = "", certVersion = "", certSigAlg = "";
    public String certNotBefore = "", certNotAfter = "";
    public List<String[]> reqHeaders = new ArrayList<>();
    public List<String[]> respHeaders = new ArrayList<>();
    public List<String[]> respTrailers = new ArrayList<>(); // chunked/h2 trailers (gRPC status etc.)
    public List<String[]> reqTrailers = new ArrayList<>();  // request trailers, kept apart from reqHeaders
    public boolean respBodyTruncated = false;
    public boolean reqBodyTruncated = false;
    public long reqBodyTotal = 0; // streamed large body: record keeps head cap only
    public long respBodyTotal = 0;            // full streamed body bytes when truncated
    public byte[] reqBody = new byte[0];
    public byte[] respBody = new byte[0];
    public long reqRawSize, respRawSize;
    public boolean favorite = false;
    public boolean resent = false; // resent copy: badge shown, original app kept
    public boolean read = false; // opened in detail: list row greys out
    public String remark = "";
    // parity detail/sort fields (persisted from file format v3;
    // older files load with 0/"" and the helpers below fall back to
    // values derived from headers/addresses).
    public long streamId = 0;        // h2 stream id; HTTP/1.1: per-connection sequence
    public long connectionId = 0;    // client connection sequence within the process
    public String proxyProtocol = ""; // HTTP CONNECT / HTTP 代理 / SOCKS5 / VPN 直通 / 直连发送
    public long reqHeadSize = 0;     // exact request head bytes when captured
    public long respHeadSize = 0;    // exact response head bytes when captured
    public String rewriteHits = "";  // names of rewrite rules that hit (v4 tail)

    /** Deep copy for session snapshots: in-flight records keep mutating
     *  after the snapshot is taken, the saved file must not tear. */
    public Record copy() {
        Record r = new Record();
        r.id=id;r.sessionId=sessionId;r.appName=appName;r.appId=appId;
        r.method=method;r.url=url;r.host=host;r.scheme=scheme;r.protocol=protocol;
        r.statusCode=statusCode;r.statusText=statusText;r.state=state;r.note=note;
        r.reqStart=reqStart;r.reqEnd=reqEnd;r.respStart=respStart;r.respEnd=respEnd;
        r.serverAddr=serverAddr;r.clientAddr=clientAddr;
        r.tlsVersion=tlsVersion;r.tlsSni=tlsSni;r.tlsAlpn=tlsAlpn;r.tlsCipher=tlsCipher;
        r.certSubject=certSubject;r.certIssuer=certIssuer;r.certValidity=certValidity;
        r.certSha1=certSha1;r.certSerial=certSerial;r.certSha256=certSha256;
        r.certVersion=certVersion;r.certSigAlg=certSigAlg;
        r.certNotBefore=certNotBefore;r.certNotAfter=certNotAfter;
        r.reqHeaders=copyHeaders(reqHeaders);r.respHeaders=copyHeaders(respHeaders);
        r.respTrailers=copyHeaders(respTrailers);r.reqTrailers=copyHeaders(reqTrailers);
        r.respBodyTruncated=respBodyTruncated;r.respBodyTotal=respBodyTotal;
        r.reqBodyTruncated=reqBodyTruncated;r.reqBodyTotal=reqBodyTotal;
        r.reqBody=reqBody==null?new byte[0]:reqBody.clone();
        r.respBody=respBody==null?new byte[0]:respBody.clone();
        r.reqRawSize=reqRawSize;r.respRawSize=respRawSize;
        r.favorite=favorite;r.resent=resent;r.read=read;r.remark=remark;
        r.streamId=streamId;r.connectionId=connectionId;r.proxyProtocol=proxyProtocol;
        r.reqHeadSize=reqHeadSize;r.respHeadSize=respHeadSize;r.rewriteHits=rewriteHits;
        return r;
    }
    private static List<String[]> copyHeaders(List<String[]> hs) {
        List<String[]> out = new ArrayList<>();
        if (hs != null) for (String[] h : hs) out.add(h == null ? null : h.clone());
        return out;
    }
    public String contentType() {
        if (respHeaders != null) for (String[] h : respHeaders)
            if (h != null && h.length > 1 && h[0] != null
                    && h[0].equalsIgnoreCase("Content-Type"))
                return h[1] == null ? "" : h[1];
        return "";
    }
    public long durationMs() {
        return respEnd > 0 && reqStart > 0 && respEnd >= reqStart ? respEnd - reqStart : 0;
    }
    /** Request-send duration (reqStart -> reqEnd); 0 when unknown. */
    public long reqDurationMs() {
        return reqStart > 0 && reqEnd >= reqStart ? reqEnd - reqStart : 0;
    }
    /** Wait for first response byte (reqEnd -> respStart); 0 when unknown. */
    public long waitMs() {
        return reqEnd > 0 && respStart >= reqEnd ? respStart - reqEnd : 0;
    }
    /** Response-receive duration (respStart -> respEnd); 0 when unknown. */
    public long respDurationMs() {
        return respStart > 0 && respEnd >= respStart ? respEnd - respStart : 0;
    }
    /** URL path + query ("/api?a=1"); "/" when the URL has no path part. */
    public String path() {
        String u = url == null ? "" : url;
        int scheme = u.indexOf("://");
        if (scheme >= 0) {
            // Authority ends at the first '/', '?' or '#': a slash
            // inside the query/fragment is not the path start.
            int auth = scheme + 3, end = u.length();
            for (char c : new char[]{'/', '?', '#'}) {
                int i = u.indexOf(c, auth);
                if (i >= 0 && i < end) end = i;
            }
            if (end >= u.length()) return "/";
            char c = u.charAt(end);
            if (c == '#') return "/";
            String rest = u.substring(end);
            int frag = rest.indexOf('#');
            if (frag >= 0) rest = rest.substring(0, frag);
            return c == '?' ? "/" + rest : rest;
        }
        if (u.isEmpty()) return "/";
        int frag = u.indexOf('#');
        return frag >= 0 ? u.substring(0, frag) : u;
    }
    public String serverIp() { return ipOf(serverAddr); }
    public String clientIp() { return ipOf(clientAddr); }
    /** Extract the IP from "/1.2.3.4:443", "host/1.2.3.4:443", "[::1]:443". */
    static String ipOf(String addr) {
        if (addr == null) return "";
        String a = addr.trim();
        int slash = a.lastIndexOf('/');
        if (slash >= 0) a = a.substring(slash + 1);
        if (a.startsWith("[")) {
            int close = a.indexOf(']');
            return close > 0 ? a.substring(1, close) : a;
        }
        int colon = a.lastIndexOf(':');
        // single colon => host:port; multiple colons => bare IPv6, keep whole
        if (colon > 0 && a.indexOf(':') == colon) a = a.substring(0, colon);
        return a;
    }
    /** Request head size: exact captured bytes, else estimated from headers. */
    public long reqHeaderSize() {
        if (reqHeadSize > 0) return reqHeadSize;
        if (reqHeaders == null || reqHeaders.isEmpty()) return 0;
        return estimateHeadSize(method + " " + path() + " HTTP/1.1", reqHeaders);
    }
    /** Response head size: exact captured bytes, else estimated from headers. */
    public long respHeaderSize() {
        if (respHeadSize > 0) return respHeadSize;
        if (respHeaders == null || respHeaders.isEmpty()) return 0;
        return estimateHeadSize("HTTP/1.1 " + statusCode + " " + statusText, respHeaders);
    }
    /** Start line + "Name: value" lines + blank line, CRLF counted.
     *  UTF-8 byte lengths: char counts understated non-ASCII values. */
    public static long estimateHeadSize(String startLine, List<String[]> headers) {
        long n = utf8Len(startLine) + 2;
        if (headers != null) for (String[] h : headers) {
            if (h == null || h.length == 0) continue;
            n += utf8Len(h[0]) + 2
               + (h.length > 1 ? utf8Len(h[1]) : 0) + 2;
        }
        return n + 2;
    }
    static int utf8Len(String s) {
        if (s == null) return 0;
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x80) n++;
            else if (c < 0x800) n += 2;
            else if (Character.isHighSurrogate(c)
                    && i + 1 < s.length()
                    && Character.isLowSurrogate(s.charAt(i + 1))) { n += 4; i++; }
            else n += 3;
        }
        return n;
    }
    private static Boolean keepAliveOf(List<String[]> headers, boolean isRequest,
                                       String method, String protocol, int statusCode) {
        boolean sawKeepAlive = false;
        if (headers != null) for (String[] h : headers)
            if (h != null && h.length > 1 && h[0] != null && h[1] != null
                    && h[0].equalsIgnoreCase("Connection")) {
                // All Connection lines count, close anywhere wins:
                // keeping only the last line read a close+keep-alive
                // pair as keep-alive.
                for (String tok : h[1].toLowerCase(Locale.ROOT).split(",")) {
                    tok = tok.trim();
                    if (tok.equals("close")) return Boolean.FALSE;
                    if (tok.equals("keep-alive")) sawKeepAlive = true;
                }
            }
        if (sawKeepAlive) return Boolean.TRUE;
        // HTTP/1.0 closes by default; only an explicit keep-alive
        // token (handled above) keeps it open.
        if (protocol != null && protocol.trim().equalsIgnoreCase("HTTP/1.0"))
            return Boolean.FALSE;
        if (isRequest) {
            // Tunnel records carry no request headers: keep-alive unknown.
            if (headers == null || headers.isEmpty() || "CONNECT".equalsIgnoreCase(method)) return null;
            return Boolean.TRUE; // HTTP/1.1 / h2 default
        }
        if ((headers == null || headers.isEmpty()) && statusCode <= 0) return null;
        return Boolean.TRUE;
    }
    /** Request keep-alive; null when unknown (tunnel / no headers). */
    public Boolean reqKeepAlive() {
        return keepAliveOf(reqHeaders, true, method, protocol, statusCode);
    }
    /** Response keep-alive; null when unknown (no response captured). */
    public Boolean respKeepAlive() {
        return keepAliveOf(respHeaders, false, method, protocol, statusCode);
    }
    static String sniffKind(byte[] b) {
        if (b == null || b.length == 0) return null;
        int i = 0;
        if (b.length >= 3 && (b[0] & 0xff) == 0xEF && (b[1] & 0xff) == 0xBB
                && (b[2] & 0xff) == 0xBF) i = 3; // UTF-8 BOM
        while (i < b.length && i < 64 && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t')) i++;
        if (i >= b.length) return null;
        if (b[i] == '<') {
            String head = new String(b, i, Math.min(64, b.length - i), java.nio.charset.StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            if (head.startsWith("<?xml") || head.startsWith("<svg")) return "xml";
            if (head.startsWith("<!doctype") || head.startsWith("<html") || head.startsWith("<head") || head.startsWith("<body")) return "html";
            return null;
        }
        if (b[i] == '{' || b[i] == '[') return "json";
        return null;
    }
    public String typeKind() {
        String ct = contentType().toLowerCase(Locale.ROOT);
        if (ct.isEmpty() && reqHeaders != null) for (String[] h : reqHeaders)
            if (h != null && h.length > 1 && h[0] != null && h[1] != null
                    && h[0].equalsIgnoreCase("Content-Type")) { ct = h[1].toLowerCase(Locale.ROOT); break; }
        int semi = ct.indexOf(';'); if (semi >= 0) ct = ct.substring(0, semi).trim();
        if ("直通".equals(state) || "CONNECT".equals(method)) return "link";
        if (ct.startsWith("application/grpc")) return "grpc";
        if (ct.contains("event-stream")) return "SSE";
        if (ct.contains("json")) return "json";
        if (ct.startsWith("image/")) return "img"; // svg+xml is an image
        if (ct.contains("xhtml")) return "html";
        if (ct.contains("xml")) return "xml";
        if (ct.contains("javascript") || ct.contains("ecmascript") || ct.contains("css")) {
            String sniff = sniffKind(respBody);
            if (sniff != null) return sniff;
            return ct.contains("css") ? "css" : "JS";
        }
        if (ct.contains("html")) return "html";
        if (ct.startsWith("video/") || ct.startsWith("audio/")) return "media";
        if (ct.startsWith("font/") || ct.contains("font")) return "file";
        // Extension fallback: ignore query/fragment, case-insensitive.
        String u = url == null ? "" : url;
        int cut = u.length();
        for (char c : new char[]{'?', '#'}) { int i = u.indexOf(c); if (i >= 0 && i < cut) cut = i; }
        u = u.substring(0, cut).toLowerCase(Locale.ROOT);
        int dot = u.lastIndexOf('.'), slash = u.lastIndexOf('/');
        String ext = dot > slash && dot >= 0 ? u.substring(dot + 1) : "";
        switch (ext) {
            case "json": case "json5": return "json";
            case "xml": case "xsd": case "rss": case "atom": return "xml";
            case "js": case "mjs": case "cjs": case "ts": case "tsx": case "jsx": return "JS";
            case "css": case "scss": case "less": return "css";
            case "html": case "htm": case "xhtml": return "html";
            case "png": case "jpg": case "jpeg": case "gif": case "webp": case "svg":
            case "ico": case "bmp": case "avif": return "img";
            case "mp4": case "webm": case "mov": case "mp3": case "wav": case "ogg": return "media";
            case "txt": case "md": case "csv": case "log": return "text";
            case "pdf": case "zip": case "gz": case "wasm": case "apk":
            case "bin": case "exe": case "dmg": case "iso": return "file";
            default: break;
        }
        if (ct.startsWith("text/")) return "text";
        if (ct.isEmpty() || ct.equals("application/octet-stream")) {
            String sniff = sniffKind(respBody);
            if (sniff != null) return sniff;
        }
        if (ct.isEmpty() && ext.isEmpty()) return "globe";
        return "file";
    }
}
