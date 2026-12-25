package com.yuez.yucapture.core;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;

/** Minimal HTTP/1.1 message reader/writer used by the MITM proxy. */
public final class Http {
    private Http() {}

    public static final class Message {
        public String startLine = "";
        public List<String[]> headers = new ArrayList<>();
        public byte[] body = new byte[0];       // decoded (de-chunked), still content-encoded
        public List<String[]> trailers = new ArrayList<>(); // chunked trailers (gRPC over h1 etc.)
        public byte[] rawHead = new byte[0];
        public long rawSize = 0;
        public String header(String name) {
            for (String[] h : headers) if (h[0].equalsIgnoreCase(name)) return h[1];
            return null;
        }
    }

    /** Forwarding cap for one message body; larger bodies fail the read
     *  (proxy answers 502 / closes) instead of OOM-ing the app. */
    public static final int MAX_BODY_BYTES = 32 * 1024 * 1024;
    /** Cap for gzip/deflate expansion for display; past this the original
     *  (still-encoded) body is returned unchanged. */
    public static final int MAX_DECODED_BYTES = 16 * 1024 * 1024;

    /** Read one HTTP message. Returns null on clean EOF before any byte. */
    public static Message read(InputStream in, boolean isResponse, String reqMethod) throws IOException {
        return read(in, isResponse, reqMethod, null);
    }

    /** As above; when {@code continueOut} is non-null and a request carries
     *  {@code Expect: 100-continue} with a body, "100 Continue" is written
     *  there before the body is read so the client does not stall waiting.
     *  Interim 1xx responses (100/103/... except 101) are skipped and the
     *  final response is returned. */
    public static Message read(InputStream in, boolean isResponse, String reqMethod,
                               OutputStream continueOut) throws IOException {
        long interimRaw = 0;
        int interimCount = 0;
        while (true) {
            Message m = readHeadOnce(in, true);
            if (m == null) {
                if (interimRaw > 0) throw new EOFException("eof after interim response");
                return null;
            }
            if (isResponse) {
                int code = statusCode(m.startLine);
                if (code >= 100 && code < 200 && code != 101) {
                    if (++interimCount > 16) throw new IOException("too many interim responses");
                    interimRaw += m.rawHead.length; // interim: no body, keep reading
                    continue;
                }
            }
            return readBody(m, in, isResponse, reqMethod, continueOut, interimRaw);
        }
    }

    /** Read the body for an already-parsed head (auth can run in between). */
    public static Message readBody(Message m, InputStream in, boolean isResponse,
                                   String reqMethod, OutputStream continueOut,
                                   long interimRaw) throws IOException {
            long bodyRaw = 0;
            boolean noBody = false;
            if (isResponse) {
                int code = statusCode(m.startLine);
                if ((code >= 100 && code < 200) || code == 204 || code == 304
                        || "HEAD".equalsIgnoreCase(reqMethod)) noBody = true;
            }
            String te = combinedHeader(m, "Transfer-Encoding");
            String cl = m.header("Content-Length");
            // Framing validation: duplicate CL must agree; TE present but
            // not chunked-final is ambiguous -> reject instead of misparse.
            String clSeen = null;
            for (String[] h : m.headers) if (h[0].equalsIgnoreCase("Content-Length")) {
                if (clSeen != null && !clSeen.trim().equals(h[1].trim()))
                    throw new IOException("conflicting Content-Length");
                clSeen = h[1];
            }
            if (!noBody && te != null) {
                // Only exactly [chunked]: "gzip, chunked" would leave
                // transfer-coded bytes forwarded as plain body.
                String[] toks = te.toLowerCase(Locale.ROOT).split(",");
                if (toks.length != 1 || !toks[0].trim().equals("chunked"))
                    throw new IOException("unsupported Transfer-Encoding: " + te);
            }
            boolean chunked = !noBody && te != null
                    && te.toLowerCase(Locale.ROOT).contains("chunked");
            long clVal = -1;
            if (!noBody && !chunked && cl != null) {
                try { clVal = Long.parseLong(cl.trim()); }
                catch (NumberFormatException e) { throw new IOException("bad Content-Length: " + cl); }
                if (clVal < 0) throw new IOException("bad Content-Length: " + cl);
                if (clVal > MAX_BODY_BYTES)
                    throw new IOException("body too large: " + clVal + " > " + MAX_BODY_BYTES);
            }
            String expect = m.header("Expect");
            if (!isResponse && continueOut != null && expect != null
                    && expect.toLowerCase(Locale.ROOT).contains("100-continue")
                    && (chunked || clVal > 0)) {
                continueOut.write("HTTP/1.1 100 Continue\r\n\r\n"
                        .getBytes(StandardCharsets.ISO_8859_1));
                continueOut.flush();
            }
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            if (chunked) {
                while (true) {
                    String sizeLine = readLineStrict(in);
                    bodyRaw += sizeLine.length() + 2;
                    int semi = sizeLine.indexOf(';');
                    long size;
                    try {
                        size = Long.parseLong(
                                (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim(), 16);
                    } catch (NumberFormatException e) {
                        throw new IOException("bad chunk size: " + sizeLine);
                    }
                    if (size < 0 || size > MAX_BODY_BYTES - body.size())
                        throw new IOException("body too large (chunked) > " + MAX_BODY_BYTES);
                    if (size == 0) {
                        String t; long trailerBytes = 0;
                        while (!(t = readLineStrict(in)).isEmpty()) {
                            bodyRaw += t.length() + 2;
                            trailerBytes += t.length() + 2;
                            if (trailerBytes > 65536) throw new IOException("trailers too large");
                            int c = t.indexOf(':');
                            if (c > 0) m.trailers.add(new String[]{
                                    t.substring(0, c).trim(), t.substring(c + 1).trim()});
                        }
                        bodyRaw += 2;
                        break;
                    }
                    copyN(in, body, size);
                    if (!readLineStrict(in).isEmpty())
                        throw new IOException("bad chunk trailing line");
                    bodyRaw += size + 2;
                }
            } else if (clVal >= 0) {
                copyN(in, body, clVal);
                bodyRaw = clVal;
            } else if (isResponse && !noBody && cl == null && te == null) {
                // body until close
                byte[] buf = new byte[8192];
                int r;
                while ((r = in.read(buf)) != -1) {
                    if (r > MAX_BODY_BYTES - body.size())
                        throw new IOException("body too large (until-close) > " + MAX_BODY_BYTES);
                    body.write(buf, 0, r); bodyRaw += r;
                }
                m.body = body.toByteArray();
                m.rawSize = interimRaw + m.rawHead.length + bodyRaw;
                return m;
            }
            m.body = body.toByteArray();
            m.rawSize = interimRaw + m.rawHead.length + bodyRaw;
            return m;
    }

    // ---------- streaming body pump (large bodies, no full buffering) ----------
    public interface BodySink { void write(byte[] b, int off, int len) throws IOException; }
    public static final class PumpResult {
        public long bodyBytes;      // de-chunked body bytes pumped
        public long rawBytes;       // wire bytes consumed for the body part
        public List<String[]> trailers = new ArrayList<>();
    }
    /** True when this head carries no body (1xx/204/304/HEAD response). */
    public static boolean noBody(Message m, boolean isResponse, String reqMethod) {
        if (!isResponse) return false;
        int code = statusCode(m.startLine);
        return (code >= 100 && code < 200) || code == 204 || code == 304
                || "HEAD".equalsIgnoreCase(reqMethod);
    }
    /** All values of a header joined (TE may arrive as several lines;
     *  looking at only the first misframes the body). */
    public static String combinedHeader(Message m, String name) {
        StringBuilder sb = null;
        for (String[] h : m.headers) if (h[0].equalsIgnoreCase(name)) {
            if (sb == null) sb = new StringBuilder(h[1]);
            else sb.append(", ").append(h[1]);
        }
        return sb == null ? null : sb.toString();
    }
    public static boolean isChunked(Message m) {
        String te = combinedHeader(m, "Transfer-Encoding");
        return te != null && te.toLowerCase(Locale.ROOT).contains("chunked");
    }
    /** Declared Content-Length, -1 when absent/invalid. */
    public static long contentLength(Message m) {
        String cl = m.header("Content-Length");
        if (cl == null) return -1;
        try { return Long.parseLong(cl.trim()); } catch (Exception e) { return -1; }
    }
    /**
     * Pump the body of an already-parsed head to {@code sink} in bounded
     * chunks without buffering it whole (chunked / Content-Length /
     * until-close). No size cap: the caller decides policy; memory stays
     * O(chunk). Trailers are collected into the result. Framing errors
     * throw exactly like readBody (conflicting CL, non-chunked-final TE).
     */
    public static PumpResult pumpBody(Message m, InputStream in, boolean isResponse,
                                      String reqMethod, BodySink sink) throws IOException {
        PumpResult res = new PumpResult();
        if (noBody(m, isResponse, reqMethod)) return res;
        String te = combinedHeader(m, "Transfer-Encoding");
        String clSeen = null;
        for (String[] h : m.headers) if (h[0].equalsIgnoreCase("Content-Length")) {
            if (clSeen != null && !clSeen.trim().equals(h[1].trim()))
                throw new IOException("conflicting Content-Length");
            clSeen = h[1];
        }
        if (te != null) {
            String[] toks = te.toLowerCase(Locale.ROOT).split(",");
            if (toks.length != 1 || !toks[0].trim().equals("chunked"))
                throw new IOException("unsupported Transfer-Encoding: " + te);
        }
        if (!isChunked(m) && m.header("Content-Length") != null
                && contentLength(m) < 0)
            throw new IOException("bad Content-Length: " + m.header("Content-Length"));
        byte[] buf = new byte[32768];
        if (isChunked(m)) {
            while (true) {
                String sizeLine = readLineStrict(in);
                res.rawBytes += sizeLine.length() + 2;
                int semi = sizeLine.indexOf(';');
                long size;
                try {
                    size = Long.parseLong(
                            (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim(), 16);
                } catch (NumberFormatException e) {
                    throw new IOException("bad chunk size: " + sizeLine);
                }
                if (size < 0) throw new IOException("bad chunk size: " + sizeLine);
                if (size == 0) {
                    String t; long trailerBytes = 0;
                    while (!(t = readLineStrict(in)).isEmpty()) {
                        res.rawBytes += t.length() + 2;
                        trailerBytes += t.length() + 2;
                        if (trailerBytes > 65536) throw new IOException("trailers too large");
                        int c = t.indexOf(':');
                        if (c > 0) res.trailers.add(new String[]{
                                t.substring(0, c).trim(), t.substring(c + 1).trim()});
                    }
                    res.rawBytes += 2;
                    break;
                }
                long left = size;
                while (left > 0) {
                    int r = in.read(buf, 0, (int) Math.min(buf.length, left));
                    if (r == -1) throw new EOFException("eof in chunk");
                    if (sink != null) sink.write(buf, 0, r);
                    left -= r; res.bodyBytes += r; res.rawBytes += r;
                }
                if (!readLineStrict(in).isEmpty())
                    throw new IOException("bad chunk trailing line");
                res.rawBytes += 2;
            }
        } else {
            long clVal = contentLength(m);
            if (clVal >= 0) {
                long left = clVal;
                while (left > 0) {
                    int r = in.read(buf, 0, (int) Math.min(buf.length, left));
                    if (r == -1) throw new EOFException("eof in body");
                    if (sink != null) sink.write(buf, 0, r);
                    left -= r; res.bodyBytes += r; res.rawBytes += r;
                }
            } else if (isResponse && m.header("Content-Length") == null && te == null) {
                int r;
                while ((r = in.read(buf)) != -1) {
                    if (sink != null) sink.write(buf, 0, r);
                    res.bodyBytes += r; res.rawBytes += r;
                }
            }
        }
        m.trailers = res.trailers;
        return res;
    }
    /** Head bytes for a streamed response: chunked framing out, trailers
     *  declared when the origin sent a Trailer header. */
    public static byte[] buildStreamHead(String startLine, List<String[]> headers,
                                         Set<String> dropHeaders) {
        StringBuilder sb = new StringBuilder();
        sb.append(sanitizeLine(startLine)).append("\r\n");
        for (String[] h : headers) {
            String n = h[0].toLowerCase(Locale.ROOT);
            if (n.equals("content-length") || n.equals("transfer-encoding")) continue;
            if (dropHeaders != null && dropHeaders.contains(n)) continue;
            {String sn=sanitizeName(h[0]);if(sn!=null)sb.append(sn).append(": ").append(sanitizeLine(h[1])).append("\r\n");}
        }
        sb.append("Transfer-Encoding: chunked\r\n\r\n");
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }
    /** One chunk frame + optional final 0-chunk with trailers. */
    public static void writeChunk(OutputStream out, byte[] b, int off, int len)
            throws IOException {
        if (len <= 0) return;
        out.write((Integer.toHexString(len) + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
        out.write(b, off, len);
        out.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));
    }
    public static void writeLastChunk(OutputStream out, List<String[]> trailers)
            throws IOException {
        StringBuilder sb = new StringBuilder("0\r\n");
        if (trailers != null) for (String[] t : trailers)
            {String sn=sanitizeName(t[0]);if(sn!=null)sb.append(sn).append(": ").append(sanitizeLine(t[1])).append("\r\n");}
        sb.append("\r\n");
        out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    /** Read only the head (start line + headers), leaving body stream
     *  untouched. Interim 1xx heads (except 101) are skipped. */
    public static Message readHead(InputStream in) throws IOException {
        int interim = 0;
        while (true) {
            Message m = readHeadOnce(in, true);
            if (m == null) return null;
            int code = statusCode(m.startLine);
            if (m.startLine.startsWith("HTTP/") && code >= 100 && code < 200 && code != 101) {
                if (++interim > 16) throw new IOException("too many interim responses");
                continue;
            }
            return m;
        }
    }

    private static Message readHeadOnce(InputStream in, boolean strictEof) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int state = 0, b; boolean any = false; boolean done = false;
        int prev = -1;
        long deadline = System.currentTimeMillis() + 30000; // slow-drip guard
        while ((b = in.read()) != -1) {
            if (System.currentTimeMillis() > deadline)
                throw new IOException("header read deadline exceeded");
            // skip leading blank lines before start line
            if (!any && (b == '\r' || b == '\n')) continue;
            any = true; head.write(b);
            if (head.size() > 262144) throw new IOException("header too large");
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') state++;
            else if (b == '\r') state = 1;
            else state = 0;
            if (state == 4) { done = true; break; }
            if (b == '\n' && prev == '\n') { done = true; break; } // bare LF
            prev = b;
        }
        if (!any) return null;
        if (strictEof && !done) throw new EOFException("eof in header");
        Message m = new Message();
        m.rawHead = head.toByteArray();
        String text = new String(m.rawHead, StandardCharsets.ISO_8859_1);
        String[] lines = text.split("\r?\n");
        m.startLine = lines.length > 0 ? lines[0] : "";
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c > 0) m.headers.add(new String[]{lines[i].substring(0, c).trim(),
                    lines[i].substring(c + 1).trim()});
        }
        m.rawSize = m.rawHead.length;
        return m;
    }
    private static void copyN(InputStream in, OutputStream out, long n) throws IOException {
        if (n < 0) throw new IOException("negative body length: " + n);
        byte[] buf = new byte[16384];
        long left = n;
        while (left > 0) {
            int r = in.read(buf, 0, (int) Math.min(buf.length, left));
            if (r == -1) throw new EOFException("eof in body");
            out.write(buf, 0, r);
            left -= r;
        }
    }

    /** Line that must end with LF: EOF mid-line is truncation, not
     *  an empty line (chunk trailers / framing). */
    static String readLineStrict(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n')
                return new String(o.toByteArray(), StandardCharsets.ISO_8859_1);
            if (b != '\r') {
                o.write(b);
                if (o.size() > 8192) throw new IOException("line too large");
            }
        }
        throw new EOFException("eof in line");
    }
    public static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') {
                o.write(b);
                if (o.size() > 8192) throw new IOException("line too large");
            }
        }
        return new String(o.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    public static int statusCode(String startLine) {
        String[] p = startLine.split(" ");
        if (p.length >= 2) try { return Integer.parseInt(p[1]); } catch (Exception ignored) {}
        return 0;
    }

    static String sanitizeLine(String v) {
        if (v == null) return "";
        return v.replace('\r', ' ').replace('\n', ' ');
    }
    /** Valid token name or null: never "repair" an invalid name into
     *  a framing header (Content Length -> Content-Length smuggling). */
    static String sanitizeName(String v) {
        if (v == null || v.isEmpty()) return null;
        return v.matches("[A-Za-z0-9!#$%&'*+\\-.^_`|~]+") ? v : null;
    }
    /** Rebuild a message for forwarding: keep headers, fix framing to Content-Length. */
    public static byte[] build(String startLine, List<String[]> headers, byte[] body,
                               Set<String> dropHeaders) {
        return build(startLine, headers, body, dropHeaders, false);
    }
    /** preserveCl: HEAD responses keep the origin Content-Length. */
    public static byte[] build(String startLine, List<String[]> headers, byte[] body,
                               Set<String> dropHeaders, boolean preserveCl) {
        StringBuilder sb = new StringBuilder();
        sb.append(sanitizeLine(startLine)).append("\r\n");
        for (String[] h : headers) {
            String n = h[0].toLowerCase(Locale.ROOT);
            if (n.equals("content-length") || n.equals("transfer-encoding")) continue;
            if (dropHeaders != null && dropHeaders.contains(n)) continue;
            {String sn=sanitizeName(h[0]);if(sn!=null)sb.append(sn).append(": ").append(sanitizeLine(h[1])).append("\r\n");}
        }
        int code = statusCode(startLine);
        if (code == 304 || preserveCl) {
            // preserve original CL if present, no body
            for (String[] h : headers)
                if (h[0].equalsIgnoreCase("content-length")) {
                    // digits only: a crafted CL value must not inject headers
                    String v = h[1] == null ? "" : h[1].trim();
                    if (v.matches("[0-9]{1,18}"))
                        sb.append("Content-Length: ").append(v).append("\r\n");
                    break;
                }
        } else if (code == 101 || code == 204 || (code >= 100 && code < 200)) {
            // no Content-Length on 1xx/204
        } else {
            sb.append("Content-Length: ").append(body.length).append("\r\n");
        }
        sb.append("\r\n");
        byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        boolean noBody = code == 101 || code == 204 || code == 304 || (code >= 100 && code < 200) || preserveCl;
        int blen = noBody ? 0 : body.length;
        byte[] out = Arrays.copyOf(head, head.length + blen);
        if (blen > 0) System.arraycopy(body, 0, out, head.length, blen);
        return out;
    }

    /** build() variant that preserves chunked trailers (gRPC status etc.):
     *  emits chunked framing with the trailers after the 0-chunk. Falls
     *  back to build() when there are no trailers or body is forbidden. */
    public static byte[] buildWithTrailers(String startLine, List<String[]> headers,
                                           byte[] body, Set<String> dropHeaders,
                                           List<String[]> trailers) {
        int code = statusCode(startLine);
        if (trailers == null || trailers.isEmpty()
                || code == 101 || code == 204 || code == 304
                || (code >= 100 && code < 200))
            return build(startLine, headers, body, dropHeaders);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        try {
            o.write(buildStreamHead(startLine, headers, dropHeaders));
            writeChunk(o, body, 0, body.length);
            writeLastChunk(o, trailers);
        } catch (IOException ignored) {}
        return o.toByteArray();
    }

    /** Decode gzip/deflate for display; returns input unchanged if not
     *  applicable, undecodable, or expansion would exceed
     *  {@link #MAX_DECODED_BYTES} (zip-bomb guard: fall back to original). */
    /** True if encoding is one decodeContent actually reverses. */
    public static boolean canDecode(String encoding) {
        if (encoding == null) return true;
        String e = encoding.toLowerCase(Locale.ROOT).trim();
        return e.isEmpty() || e.equals("identity") || e.contains("gzip") || e.contains("deflate");
    }
    /** Strict decode: null when encoding unsupported, corrupt, or over cap.
     *  Rewrite paths must skip instead of stripping Content-Encoding. */
    public static byte[] decodeContentStrict(byte[] body, String encoding) {
        if (body == null || body.length == 0) return body;
        if (!canDecode(encoding)) return null;
        if (encoding == null || encoding.trim().isEmpty()
                || encoding.toLowerCase(Locale.ROOT).trim().equals("identity")) return body;
        String e = encoding.toLowerCase(Locale.ROOT);
        try {
            if (e.contains("gzip"))
                return readCapped(new GZIPInputStream(new ByteArrayInputStream(body)));
            if (e.contains("deflate")) {
                try { return inflate(body, false); }
                catch (Exception ex) { return inflate(body, true); }
            }
            return null;
        } catch (Exception ex) { return null; }
    }
    public static byte[] decodeContent(byte[] body, String encoding) {
        if (body == null || body.length == 0 || encoding == null) return body;
        String e = encoding.toLowerCase(Locale.ROOT);
        try {
            if (e.contains("gzip")) {
                byte[] out = readCapped(new GZIPInputStream(new ByteArrayInputStream(body)));
                return out == null ? body : out;
            } else if (e.contains("deflate")) {
                try {
                    byte[] out = inflate(body, false);
                    return out == null ? body : out;
                } catch (Exception ex) {
                    byte[] out = inflate(body, true); // raw deflate (nowrap)
                    return out == null ? body : out;
                }
            }
            return body;
        } catch (Exception ex) {
            return body;
        }
    }
    /** @return decoded bytes, or null if expansion exceeds the cap. */
    private static byte[] readCapped(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int r;
        while ((r = in.read(buf)) != -1) {
            if (r > MAX_DECODED_BYTES - o.size()) return null;
            o.write(buf, 0, r);
        }
        return o.toByteArray();
    }
    private static byte[] inflate(byte[] body, boolean nowrap) throws Exception {
        return readCapped(new InflaterInputStream(new ByteArrayInputStream(body),
                new java.util.zip.Inflater(nowrap)));
    }
}
