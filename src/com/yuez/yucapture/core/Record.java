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
        r.respTrailers=copyHeaders(respTrailers);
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
        for (String[] h : respHeaders)
            if (h[0].equalsIgnoreCase("Content-Type")) return h[1];
        return "";
    }
    public long durationMs() {
        return respEnd > 0 && reqStart > 0 ? respEnd - reqStart : 0;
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
            int slash = u.indexOf('/', scheme + 3);
            if (slash < 0) {
                int q = u.indexOf('?', scheme + 3);
                return q >= 0 ? "/" + u.substring(q) : "/";
            }
            return u.substring(slash);
        }
        return u.isEmpty() ? "/" : u;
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
        if (reqHeaders.isEmpty()) return 0;
        return estimateHeadSize(method + " " + path() + " HTTP/1.1", reqHeaders);
    }
    /** Response head size: exact captured bytes, else estimated from headers. */
    public long respHeaderSize() {
        if (respHeadSize > 0) return respHeadSize;
        if (respHeaders.isEmpty()) return 0;
        return estimateHeadSize("HTTP/1.1 " + statusCode + " " + statusText, respHeaders);
    }
    /** Start line + "Name: value" lines + blank line, CRLF counted. */
    public static long estimateHeadSize(String startLine, List<String[]> headers) {
        long n = (startLine == null ? 0 : startLine.length()) + 2;
        if (headers != null) for (String[] h : headers)
            n += h[0].length() + 2 + (h.length > 1 && h[1] != null ? h[1].length() : 0) + 2;
        return n + 2;
    }
    private static Boolean keepAliveOf(List<String[]> headers, boolean isRequest,
                                       String method, String protocol, int statusCode) {
        String conn = null;
        for (String[] h : headers)
            if (h[0].equalsIgnoreCase("Connection")) conn = h[1];
        if (conn != null) {
            String c = conn.toLowerCase(Locale.ROOT);
            if (c.contains("close")) return Boolean.FALSE;
            if (c.contains("keep-alive")) return Boolean.TRUE;
        }
        if (isRequest) {
            // Tunnel records carry no request headers: keep-alive unknown.
            if (headers.isEmpty() || "CONNECT".equalsIgnoreCase(method)) return null;
            return Boolean.TRUE; // HTTP/1.1 / h2 default
        }
        if (headers.isEmpty() && statusCode <= 0) return null;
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
        if (ct.isEmpty()) for (String[] h : reqHeaders)
            if (h[0].equalsIgnoreCase("Content-Type")) { ct = h[1].toLowerCase(Locale.ROOT); break; }
        int semi = ct.indexOf(';'); if (semi >= 0) ct = ct.substring(0, semi).trim();
        if (state.equals("直通") || method.equals("CONNECT")) return "link";
        if (ct.startsWith("application/grpc")) return "grpc";
        if (ct.contains("event-stream")) return "SSE";
        if (ct.contains("json")) return "json";
        if (ct.contains("xml")) return "xml";
        if (ct.contains("javascript") || ct.contains("ecmascript") || ct.contains("css")) {
            String sniff = sniffKind(respBody);
            if (sniff != null) return sniff;
            return ct.contains("css") ? "css" : "JS";
        }
        if (ct.contains("html")) return "html";
        if (ct.startsWith("image/")) return "img";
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
            default: break;
        }
        if (ct.startsWith("text/")) return "text";
        if (ct.isEmpty() && ext.isEmpty()) return "globe";
        return "file";
    }
}
