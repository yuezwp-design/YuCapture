package com.yuez.yucapture.core;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/**
 * Minimal HTTP/2 client for upstream connections (one stream per
 * connection; correctness + trailers first, pooling later). Sends
 * preface/SETTINGS, HEADERS + DATA with send flow control, collects
 * HEADERS/DATA/trailers. Request body can stream from a callback so
 * large uploads are not buffered. Response body is collected with a
 * cap (caller policy); trailers (gRPC status) are preserved,
 * including trailers-only responses.
 */
public final class Http2Client {
    public interface BodySource {
        /** Write body via sink; return trailers to send (may be null). */
        List<String[]> writeTo(BodySink sink) throws IOException;
    }
    public interface BodySink { void write(byte[] b, int off, int len) throws IOException; }

    public static final class Response {
        public int status;
        public List<String[]> headers = new ArrayList<>();
        public List<String[]> trailers = new ArrayList<>();
        public byte[] body = new byte[0];
        public long bodyTotal;
        public boolean truncated;
    }

    private final InputStream in;
    private final OutputStream out;
    private final Hpack decoder = new Hpack();
    private final Object writeLock = new Object();
    private final Object flowLock = new Object();
    private int peerInitialWindow = 65535;
    private int peerMaxFrame = 16384;
    private long connSendWindow = 65535;
    private long streamSendWindow = 65535;
    private volatile boolean closed = false;
    private volatile boolean endStreamSeen = false;
    private volatile long lastFrameAt = System.currentTimeMillis();
    private volatile String rstError = null;

    // response state (stream 1)
    private final CountDownLatch done = new CountDownLatch(1);
    private volatile Response response;
    private volatile Exception readError;
    private final int maxBodyBytes;

    public Http2Client(InputStream in, OutputStream out, int maxBodyBytes) {
        this.in = in;
        this.out = out;
        this.maxBodyBytes = maxBodyBytes;
    }

    public Response exchange(String method, String scheme, String authority, String path,
                             List<String[]> headers, BodySource bodySource) throws Exception {
        response = new Response();
        // client preface + SETTINGS (initial window 1MB, no push)
        synchronized (writeLock) {
            out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
        }
        ByteArrayOutputStream settings = new ByteArrayOutputStream();
        writeSetting(settings, 0x4, 1 << 20);
        writeSetting(settings, 0x5, 16384);
        writeSetting(settings, 0x2, 0);
        writeFrame(0x4, 0, 0, settings.toByteArray());
        writeFrame(0x8, 0, 0, Http2.int32(1 << 20)); // conn WINDOW_UPDATE

        Thread reader = new Thread(this::readLoop, "yc-h2client-read");
        reader.setDaemon(true);
        reader.start();

        List<String[]> hs = new ArrayList<>();
        hs.add(new String[]{":method", method});
        hs.add(new String[]{":scheme", scheme});
        hs.add(new String[]{":authority", authority});
        hs.add(new String[]{":path", path == null || path.isEmpty() ? "/" : path});
        for (String[] h : headers) {
            String n = h[0].toLowerCase(Locale.ROOT);
            if (n.equals("host") || n.equals("connection") || n.equals("keep-alive")
                    || n.equals("transfer-encoding") || n.equals("proxy-connection")
                    || n.equals("proxy-authorization") || n.equals("content-length")
                    || n.equals("upgrade")) continue;
            if (n.equals("te") && !"trailers".equalsIgnoreCase(h[1].trim())) continue;
            {String sn=Http.sanitizeName(n);if(sn!=null)hs.add(new String[]{sn, Http.sanitizeLine(h[1])});}
        }
        byte[] block = Hpack.encode(hs);
        boolean noBody = bodySource == null;
        writeHeaderBlock(1, block, noBody);
        if (!noBody) {
            List<String[]> reqTrailers = bodySource.writeTo(this::writeData);
            if (reqTrailers != null && !reqTrailers.isEmpty()) {
                List<String[]> ts = new ArrayList<>();
                for (String[] t : reqTrailers) {
                    String tn = t[0].toLowerCase(Locale.ROOT);
                    if (tn.startsWith(":") || tn.equals("host")
                            || tn.equals("content-length") || tn.equals("connection")
                            || tn.equals("transfer-encoding") || tn.equals("te"))
                        continue;
                    {String sn=Http.sanitizeName(tn);if(sn!=null)ts.add(new String[]{sn, Http.sanitizeLine(t[1])});}
                }
                writeHeaderBlock(1, Hpack.encode(ts), true);
            } else {
                writeFrame(0x0, 0x1, 1, new byte[0]); // DATA END_STREAM
            }
        }
        // Idle timeout, not total: long gRPC/SSE streams that keep
        // sending DATA must not be cut at 120s.
        while (!done.await(5, TimeUnit.SECONDS)) {
            if (System.currentTimeMillis() - lastFrameAt > 120000)
                throw new IOException("h2 upstream idle timeout");
        }
        if (readError != null) throw readError;
        if (rstError != null) throw new IOException("h2 stream reset: " + rstError);
        if (response.status == 0) throw new IOException("h2 upstream closed without response");
        if (!endStreamSeen)
            throw new IOException("h2 upstream closed mid-response (truncated)");
        return response;
    }

    private void writeData(byte[] b, int off, int len) throws IOException {
        int pos = off, end = off + len;
        while (pos < end) {
            int chunk;
            synchronized (flowLock) {
                long deadline = System.currentTimeMillis() + 60000;
                while (!closed && (connSendWindow <= 0 || streamSendWindow <= 0)) {
                    long left = deadline - System.currentTimeMillis();
                    if (left <= 0) throw new IOException("h2 send window timeout");
                    try { flowLock.wait(left); }
                    catch (InterruptedException e) { throw new IOException("interrupted"); }
                }
                if (closed) throw new IOException("h2 connection closed");
                chunk = (int) Math.min(end - pos,
                        Math.min(peerMaxFrame, Math.min(connSendWindow, streamSendWindow)));
                connSendWindow -= chunk;
                streamSendWindow -= chunk;
            }
            writeFrame(0x0, 0, 1, Arrays.copyOfRange(b, pos, pos + chunk));
            pos += chunk;
        }
    }

    private void writeHeaderBlock(int streamId, byte[] block, boolean endStream)
            throws IOException {
      synchronized (writeLock) { // HEADERS+CONTINUATION must not interleave
        int mf = Math.max(16384, peerMaxFrame);
        if (block.length <= mf) {
            writeFrame(0x1, (endStream ? 0x1 : 0) | 0x4, streamId, block);
        } else {
            writeFrame(0x1, endStream ? 0x1 : 0, streamId,
                    Arrays.copyOfRange(block, 0, mf));
            int off = mf;
            while (off < block.length) {
                int chunk = Math.min(mf, block.length - off);
                boolean last = off + chunk >= block.length;
                writeFrame(0x9, last ? 0x4 : 0, streamId,
                        Arrays.copyOfRange(block, off, off + chunk));
                off += chunk;
            }
        }
      }
    }

    private void readLoop() {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        ByteArrayOutputStream headerBlock = new ByteArrayOutputStream();
        boolean headersDone = false;
        boolean pendingEndStream = false; // END_STREAM seen, awaiting CONTINUATION
        long headerBytesTotal = 0; int interimCount = 0;
        try {
            while (true) {
                byte[] head = readN(9);
                if (head == null) break;
                int len = ((head[0] & 0xff) << 16) | ((head[1] & 0xff) << 8) | (head[2] & 0xff);
                int type = head[3] & 0xff, flags = head[4] & 0xff;
                int streamId = ((head[5] & 0x7f) << 24) | ((head[6] & 0xff) << 16)
                        | ((head[7] & 0xff) << 8) | (head[8] & 0xff);
                if (len > 16384) throw new IOException("h2 frame exceeds advertised MAX_FRAME_SIZE");
                byte[] payload = readN(len);
                if (payload == null) break;
                lastFrameAt = System.currentTimeMillis();
                switch (type) {
                    case 0x4: // SETTINGS
                        if ((flags & 0x1) == 0) {
                            synchronized (flowLock) {
                                for (int i = 0; i + 6 <= payload.length; i += 6) {
                                    int id = ((payload[i] & 0xff) << 8) | (payload[i + 1] & 0xff);
                                    int val = ((payload[i + 2] & 0xff) << 24)
                                            | ((payload[i + 3] & 0xff) << 16)
                                            | ((payload[i + 4] & 0xff) << 8) | (payload[i + 5] & 0xff);
                                    if (id == 0x4 && val >= 0) {
                                        streamSendWindow += val - peerInitialWindow;
                                        peerInitialWindow = val;
                                    } else if (id == 0x5 && val >= 16384 && val <= 16777215) {
                                        peerMaxFrame = val;
                                    }
                                }
                                flowLock.notifyAll();
                            }
                            writeFrame(0x4, 0x1, 0, new byte[0]); // ACK
                        }
                        break;
                    case 0x8: // WINDOW_UPDATE
                        if (payload.length >= 4) {
                            int inc = ((payload[0] & 0x7f) << 24) | ((payload[1] & 0xff) << 16)
                                    | ((payload[2] & 0xff) << 8) | (payload[3] & 0xff);
                            if (inc > 0) synchronized (flowLock) {
                                if (streamId == 0) connSendWindow += inc;
                                else if (streamId == 1) streamSendWindow += inc;
                                flowLock.notifyAll();
                            }
                        }
                        break;
                    case 0x6: // PING
                        if ((flags & 0x1) == 0) writeFrame(0x6, 0x1, 0, payload);
                        break;
                    case 0x1: // HEADERS
                    case 0x9: { // CONTINUATION
                        if (streamId != 1) break;
                        byte[] block = type == 0x1
                                ? stripPadding(payload, flags, true) : payload;
                        if (headerBlock.size() + block.length > 262144
                                || headerBytesTotal + block.length > 262144)
                            throw new IOException("h2 header block too large");
                        headerBytesTotal += block.length;
                        headerBlock.write(block);
                        if ((flags & 0x4) != 0) { // END_HEADERS
                            List<String[]> decoded = decoder.decode(headerBlock.toByteArray());
                            headerBlock.reset();
                            int stCode = 0;
                            for (String[] h : decoded)
                                if (h[0].equals(":status"))
                                    try { stCode = Integer.parseInt(h[1]); }
                                    catch (Exception ignored) {}
                            if (!headersDone && stCode >= 100 && stCode < 200
                                    && stCode != 101) {
                                if (++interimCount > 16)
                                    throw new IOException("too many h2 interim responses");
                                // 103 Early Hints etc: wait for final head
                            } else if (!headersDone) {
                                headersDone = true;
                                for (String[] h : decoded) {
                                    if (h[0].equals(":status")) {
                                        try { response.status = Integer.parseInt(h[1]); }
                                        catch (Exception ignored) {}
                                    } else if (h[0].startsWith("grpc-")
                                            && ((flags & 0x1) != 0 || pendingEndStream)) {
                                        // trailers-only response
                                        if(response.trailers.size()<512)response.trailers.add(h);
                                    } else if (!h[0].startsWith(":")) {
                                        if(response.headers.size()<512)response.headers.add(h);
                                    }
                                }
                            } else {
                                for (String[] h : decoded)
                                    if (!h[0].startsWith(":")) if(response.trailers.size()<512)response.trailers.add(h);
                            }
                        }
                        if ((flags & 0x1) != 0) {
                            endStreamSeen = true;
                            // Trailers may still arrive via CONTINUATION
                            // when END_HEADERS is not yet set.
                            if ((flags & 0x4) != 0) { finish(body); return; }
                            pendingEndStream = true;
                        } else if (pendingEndStream && (flags & 0x4) != 0) {
                            finish(body); return;
                        }
                        break;
                    }
                    case 0x0: { // DATA
                        if (streamId != 1) break;
                        byte[] data = stripPadding(payload, flags, false);
                        response.bodyTotal += data.length;
                        if (response.bodyTotal > maxBodyBytes) {
                            response.truncated = true;
                            throw new java.io.IOException("h2 response body too large: >" + maxBodyBytes);
                        }
                        body.write(data, 0, data.length);
                        if (len > 0) {
                            writeFrame(0x8, 0, 0, Http2.int32(len));
                            writeFrame(0x8, 0, 1, Http2.int32(len));
                        }
                        if ((flags & 0x1) != 0) {
                            endStreamSeen = true; finish(body); return;
                        }
                        break;
                    }
                    case 0x3: // RST_STREAM
                        if (streamId == 1) {
                            int code = payload.length >= 4
                                    ? ((payload[0] & 0xff) << 24) | ((payload[1] & 0xff) << 16)
                                      | ((payload[2] & 0xff) << 8) | (payload[3] & 0xff) : 0;
                            rstError = "error " + code;
                            finish(body);
                            return;
                        }
                        break;
                    case 0x7: // GOAWAY
                        finish(body);
                        return;
                    default:
                        break;
                }
            }
        } catch (Exception e) {
            readError = e;
        } finally {
            closed = true;
            synchronized (flowLock) { flowLock.notifyAll(); }
            if (response.body.length == 0) response.body = body.toByteArray();
            done.countDown();
        }
    }
    private void finish(ByteArrayOutputStream body) {
        response.body = body.toByteArray();
        if (response.bodyTotal > response.body.length) response.truncated = true;
    }
    private byte[] stripPadding(byte[] payload, int flags, boolean headers) {
        int off = 0, pad = 0;
        if ((flags & 0x8) != 0) {
            if (payload.length < 1) return new byte[0];
            pad = payload[0] & 0xff;
            off = 1;
        }
        if (headers && (flags & 0x20) != 0) off += 5;
        if (off > payload.length) return new byte[0];
        int end = Math.max(off, payload.length - pad);
        return Arrays.copyOfRange(payload, off, end);
    }
    private void writeSetting(ByteArrayOutputStream o, int id, int val) {
        o.write((id >> 8) & 0xff); o.write(id & 0xff);
        o.write((val >> 24) & 0xff); o.write((val >> 16) & 0xff);
        o.write((val >> 8) & 0xff); o.write(val & 0xff);
    }
    private void writeFrame(int type, int flags, int streamId, byte[] payload)
            throws IOException {
        synchronized (writeLock) {
            byte[] head = new byte[9];
            head[0] = (byte) (payload.length >> 16);
            head[1] = (byte) (payload.length >> 8);
            head[2] = (byte) payload.length;
            head[3] = (byte) type;
            head[4] = (byte) flags;
            head[5] = (byte) (streamId >> 24);
            head[6] = (byte) (streamId >> 16);
            head[7] = (byte) (streamId >> 8);
            head[8] = (byte) streamId;
            out.write(head);
            out.write(payload);
            out.flush();
        }
    }
    private byte[] readN(int n) throws IOException {
        byte[] b = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r == -1) {
                if (off == 0) return null;
                throw new EOFException("h2 truncated frame");
            }
            off += r;
        }
        return b;
    }
}
