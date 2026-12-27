package com.yuez.yucapture.core;

import java.nio.charset.StandardCharsets;

/** Generic protobuf wire-format decoder (no schema / reflection):
 *  lists field number, wire type and value; length-delimited fields
 *  that parse as nested messages or printable UTF-8 are shown as such.
 *  Used for gRPC body inspection where reflection is unavailable. */
public final class Proto {
    private Proto() {}

    public static String decode(byte[] body, int maxBytes) {
        if (body == null || body.length == 0) return "";
        // gRPC frame: 1 byte compressed flag + 4 byte length, repeated
        StringBuilder sb = new StringBuilder();
        int off = 0, frame = 0;
        while (off + 5 <= body.length && sb.length() < maxBytes) {
            long flen = ((body[off + 1] & 0xFFL) << 24) | ((body[off + 2] & 0xFFL) << 16)
                    | ((body[off + 3] & 0xFFL) << 8) | (body[off + 4] & 0xFFL);
            if (body[off] != 0 && body[off] != 1) break; // gRPC flag must be 0/1
            if (flen > body.length - off - 5) break; // not framed / truncated
            frame++;
            sb.append("— gRPC 帧 ").append(frame)
              .append(body[off] != 0 ? "（压缩）" : "")
              .append("，").append(flen).append(" 字节 —\n");
            if (body[off] == 0) {
                // A message that fails part-way used to show its valid
                // prefix fields as if the whole frame decoded.
                if (!decodeMessage(body, off + 5, (int) flen, 0, sb, maxBytes))
                    sb.append("  （本帧不是合法 protobuf，以上为截断/畸形前的部分字段）\n");
            }
            else
                sb.append("  （压缩帧未解压，下方 Hex 查看）\n");
            off += 5 + (int) flen;
        }
        if (frame > 0 && off < body.length)
            sb.append("— 尾随 ").append(body.length - off)
              .append(" 字节未解析（截断或非 gRPC 数据）—\n");
        if (frame == 0) {
            // raw protobuf without gRPC framing
            StringBuilder raw = new StringBuilder();
            if (decodeMessage(body, 0, body.length, 0, raw, maxBytes))
                return raw.toString();
            return "";
        }
        return sb.toString();
    }

    /** Returns false if bytes do not parse as a protobuf message. */
    static boolean decodeMessage(byte[] b, int off, int len, int depth,
                                 StringBuilder sb, int maxBytes) {
        int pos = off, end = off + len, fields = 0;
        while (pos < end) {
            long[] tag = varint(b, pos, end);
            if (tag == null) return false; // truncated tag: not a valid message
            pos = (int) tag[1];
            long field = tag[0] >>> 3;
            int wire = (int) (tag[0] & 7);
            // Max field is 2^29-1; 19000-19999 are reserved by protobuf.
            if (field <= 0 || field > (1 << 29) - 1) return false;
            if (field >= 19000 && field <= 19999) return false;
            indent(sb, depth);
            sb.append('#').append(field).append(' ');
            switch (wire) {
                case 0: { // varint
                    long[] v = varint(b, pos, end);
                    if (v == null) return false;
                    pos = (int) v[1];
                    sb.append("varint = ").append(v[0]);
                    if (v[0] > 0 && v[0] < 4102444800L && v[0] > 946684800L)
                        sb.append("（疑似秒级时间戳）");
                    sb.append('\n');
                    break;
                }
                case 1: { // 64-bit
                    if (pos + 8 > end) return false;
                    long bits = 0;
                    for (int i = 7; i >= 0; i--) bits = (bits << 8) | (b[pos + i] & 0xFFL);
                    pos += 8;
                    sb.append("fixed64 = ").append(bits)
                      .append(" / double ").append(Double.longBitsToDouble(bits)).append('\n');
                    break;
                }
                case 5: { // 32-bit
                    if (pos + 4 > end) return false;
                    int bits = 0;
                    for (int i = 3; i >= 0; i--) bits = (bits << 8) | (b[pos + i] & 0xFF);
                    pos += 4;
                    sb.append("fixed32 = ").append(bits & 0xFFFFFFFFL)
                      .append(" / float ").append(Float.intBitsToFloat(bits)).append('\n');
                    break;
                }
                case 2: { // length-delimited
                    long[] v = varint(b, pos, end);
                    if (v == null) return false;
                    pos = (int) v[1];
                    if (v[0] < 0 || v[0] > end - pos) return false;
                    int n = (int) v[0];
                    sb.append("len ").append(n);
                    String text = printable(b, pos, n);
                    if (text != null) {
                        sb.append(" = \"").append(text).append("\"\n");
                    } else if (depth < 3 && n > 0) {
                        sb.append(":\n");
                        StringBuilder nested = new StringBuilder();
                        if (decodeMessage(b, pos, n, depth + 1, nested, maxBytes)
                                && nested.length() > 0)
                            sb.append(nested);
                        else {
                            indent(sb, depth + 1);
                            sb.append("（二进制 ").append(n).append(" 字节）\n");
                        }
                    } else {
                        sb.append("（二进制）\n");
                    }
                    pos += n;
                    break;
                }
                default:
                    return false; // groups / invalid wire type
            }
            fields++;
            if (sb.length() > maxBytes) {
                sb.append("…（过长截断）\n");
                return true;
            }
        }
        return fields > 0;
    }

    private static void indent(StringBuilder sb, int depth) {
        for (int i = 0; i < depth; i++) sb.append("  ");
    }

    /** {value, nextPos} or null on truncation/overflow. */
    private static long[] varint(byte[] b, int pos, int end) {
        long result = 0;
        int shift = 0;
        while (pos < end && shift < 70) {
            int cur = b[pos++] & 0xFF;
            if (shift == 63 && (cur & 0x7E) != 0) return null; // overflow bits
            result |= (long) (cur & 0x7F) << shift;
            if ((cur & 0x80) == 0) return new long[]{result, pos};
            shift += 7;
        }
        return null;
    }

    private static String printable(byte[] b, int off, int len) {
        if (len == 0) return "";
        if (len > 512) return null;
        try {
            String s;
            try {
                s = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                        .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                        .decode(java.nio.ByteBuffer.wrap(b, off, len)).toString();
            } catch (Exception e) { return null; }
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') return null;
                if (c == 0x7F || (c >= 0x80 && c <= 0x9F)) return null;
            }
            String esc = s.replace("\\", "\\\\").replace("\"", "\\\"")
                    .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
            return esc.length() > 200 ? esc.substring(0, 200) + "…" : esc;
        } catch (Exception e) {
            return null;
        }
    }
}
