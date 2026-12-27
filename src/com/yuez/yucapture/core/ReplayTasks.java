package com.yuez.yucapture.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Persisted batch-replay tasks (stored in SharedPreferences).
 *
 *  v2 entry format (control-char separators, fields base64 so URLs /
 *  header values containing separators or newlines cannot corrupt
 *  neighbouring records):
 *    head \u0001 count \u0001 ok \u0001 skipped
 *    (\u0003 method \u0004 urlB64 \u0004 headersB64 \u0004 bodyB64|!OVERSIZE)*
 *  headersB64 decodes to lines "name\u0005value".
 *  Legacy v1 entries (raw method/url, "Name: value" header lines)
 *  still decode.
 *
 *  Caps: one task keeps at most MAX_RECORDS records and the whole
 *  stored set at most MAX_TOTAL_CHARS; excess is counted as skipped
 *  instead of silently ballooning SharedPreferences (20 tasks x
 *  5000 records x 256KB bodies was unbounded). Corrupt base64 is
 *  reported as a skipped record at rerun, never sent as an empty
 *  body/headers. */
public final class ReplayTasks {
    private ReplayTasks() {}

    public static final int MAX_TASKS = 20;
    public static final int MAX_RECORDS = 200;
    public static final int MAX_BODY_BYTES = 262144;
    public static final int MAX_TOTAL_CHARS = 4 * 1024 * 1024;
    public static final String OVERSIZE = "!OVERSIZE";

    public static final class Task {
        public String label = "";
        public int count, ok, skipped;
        public final List<Req> reqs = new ArrayList<>();
    }
    public static final class Req {
        public String method = "", url = "";
        public final List<String[]> headers = new ArrayList<>();
        public byte[] body = new byte[0];
        public boolean oversize, corrupt;
    }

    /** Encode one task entry. dateLabel is display text ("MM-dd HH:mm").
     *  Head skipped counts records NOT retained (caps/null), so
     *  count == kept reqs + skipped always; retained-but-unreplayable
     *  records (oversize body, bad method) carry their own flags and
     *  are counted as skipped at rerun, not double-counted here. */
    public static String encode(List<Record> src, int ok, String dateLabel) {
        int total = src == null ? 0 : src.size();
        StringBuilder e = new StringBuilder();
        // Head counts are patched in after the body is built.
        StringBuilder body = new StringBuilder();
        int kept = 0;
        if (src != null) for (Record r : src) {
            if (r == null) continue;
            if (kept >= MAX_RECORDS) continue;
            StringBuilder hd = new StringBuilder();
            if (r.reqHeaders != null) for (String[] h : r.reqHeaders) {
                // Empty-name header decoded as corrupt and the whole
                // request was skipped at rerun; drop just the row.
                if (h == null || h.length < 1 || h[0] == null
                        || h[0].trim().isEmpty()) continue;
                if (hd.length() > 0) hd.append('\n');
                hd.append(esc(h[0])).append('\u0005')
                  .append(esc(h.length > 1 && h[1] != null ? h[1] : ""));
            }
            byte[] b = r.reqBody == null ? new byte[0] : r.reqBody;
            String bodyField = b.length <= MAX_BODY_BYTES
                    ? Base64.getEncoder().encodeToString(b) : OVERSIZE;
            String rec = "\u0003" + encodeMethod(r.method) + "\u0004"
                    + b64(r.url == null ? "" : r.url) + "\u0004"
                    + b64(hd.toString()) + "\u0004" + bodyField;
            if (body.length() + rec.length() > MAX_TOTAL_CHARS / 2) {
                continue;
            }
            body.append(rec);
            kept++;
        }
        e.append("v2:").append(dateLabel == null ? "" : dateLabel)
         .append('\u0001').append(total)
         .append('\u0001').append(ok)
         .append('\u0001').append(total - kept)
         .append(body);
        return e.toString();
    }

    /** Valid methods normalize to upper case. An over-long/illegal
     *  method is preserved (base64, so separators/CRLF in it cannot
     *  corrupt the entry) behind a !BAD: marker that decode flags
     *  corrupt — never silently rewritten to GET, which would send
     *  a different request than the one captured (vc855 M8). */
    private static String encodeMethod(String m) {
        String up = m == null ? "" : m.trim().toUpperCase(java.util.Locale.ROOT);
        if (up.matches("[A-Z][A-Z0-9_-]{0,19}")) return up;
        return "!BAD:" + b64(m == null ? "" : m);
    }
    static boolean validMethod(String m) {
        return m != null && m.matches("[A-Za-z][A-Za-z0-9_-]{0,19}");
    }
    // Header names/values may contain newlines or the separator;
    // escape them so one header stays one line.
    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\n", "\\n")
                .replace("\r", "\\r").replace("\u0005", "\\u0005");
    }
    private static String unesc(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char n = s.charAt(++i);
                if (n == 'n') sb.append('\n');
                else if (n == 'r') sb.append('\r');
                else if (n == 'u' && s.startsWith("0005", i + 1)) {
                    sb.append('\u0005'); i += 4;
                } else sb.append(n);
            } else sb.append(c);
        }
        return sb.toString();
    }
    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    /** Prepend a new entry, dropping oldest beyond task/total caps. */
    public static String prepend(String all, String entry) {
        List<String> parts = new ArrayList<>();
        if (entry != null && !entry.isEmpty()) parts.add(entry);
        int chars = entry == null ? 0 : entry.length();
        if (all != null) for (String q : all.split("\u0002", -1)) {
            if (q.isEmpty() || parts.size() >= MAX_TASKS) continue;
            if (chars + q.length() > MAX_TOTAL_CHARS) continue;
            parts.add(q);
            chars += q.length();
        }
        return String.join("\u0002", parts);
    }

    public static List<String> entries(String all) {
        List<String> out = new ArrayList<>();
        if (all != null) for (String q : all.split("\u0002", -1))
            if (!q.isEmpty()) out.add(q);
        return out;
    }

    /** Decode one entry (v2 or legacy v1). Never throws. */
    public static Task decode(String entry) {
        Task t = new Task();
        if (entry == null || entry.isEmpty()) return t;
        String[] reqs = entry.split("\u0003", -1);
        String[] head = reqs[0].split("\u0001", -1);
        boolean v2 = head[0].startsWith("v2:");
        t.label = v2 ? head[0].substring(3) : head[0];
        t.count = parseInt(head, 1);
        t.ok = parseInt(head, 2);
        t.skipped = parseInt(head, 3);
        for (int i = 1; i < reqs.length; i++) {
            Req q = new Req();
            String[] f = reqs[i].split("\u0004", -1);
            if (f.length < 4) { q.corrupt = true; t.reqs.add(q); continue; }
            q.method = f[0];
            if (OVERSIZE.equals(f[3])) q.oversize = true;
            try {
                if (v2) {
                    q.url = unb64(f[1]);
                    String hs = unb64(f[2]);
                    if (!hs.isEmpty()) for (String line : hs.split("\n", -1)) {
                        int c = line.indexOf('\u0005');
                        if (c > 0) q.headers.add(new String[]{
                                unesc(line.substring(0, c)),
                                unesc(line.substring(c + 1))});
                        else if (!line.isEmpty() && c != 0)
                            q.corrupt = true;
                        // c==0: legacy empty-name row, skip it only.
                    }
                } else {
                    q.url = f[1];
                    String hs = unb64(f[2]);
                    if (!hs.isEmpty()) for (String line : hs.split("\n", -1)) {
                        int c = line.indexOf(": ");
                        if (c > 0) q.headers.add(new String[]{
                                line.substring(0, c), line.substring(c + 2)});
                    }
                }
                if (!q.oversize && !f[3].isEmpty())
                    q.body = Base64.getDecoder().decode(f[3]);
            } catch (Exception e) {
                // Corrupt base64 used to rerun as an empty body/headers
                // and count as a send; mark it so rerun skips+counts.
                q.corrupt = true;
            }
            if (q.url == null || q.url.isEmpty()) q.corrupt = true;
            // Crafted/corrupt entries: an illegal method (CRLF
            // injection, over-long custom verb) or a CRLF/NUL in
            // the URL must be skipped at rerun, not sent and not
            // counted as an ordinary failure (vc855 M8). Other
            // control chars in the URL round-trip as before.
            if (q.method != null && q.method.startsWith("!BAD:")) {
                q.corrupt = true;
                try { q.method = unb64(q.method.substring(5)); }
                catch (Exception e) { q.method = "!BAD"; }
            } else if (!validMethod(q.method)) {
                q.corrupt = true;
            }
            if (q.corrupt && q.method != null)
                // Display only (rerun skips corrupt): no raw CRLF in
                // the toolbox first-line label.
                q.method = q.method.replace('\r', ' ').replace('\n', ' ');
            if (q.url != null && (q.url.indexOf('\r') >= 0
                    || q.url.indexOf('\n') >= 0
                    || q.url.indexOf('\0') >= 0))
                q.corrupt = true;
            t.reqs.add(q);
        }
        // Skipped口径: records not retained. Recompute from the
        // actual reqs so entries written before vc855 (oversize
        // double-counted) display honestly too.
        if (t.count > 0)
            t.skipped = Math.max(0, t.count - t.reqs.size());
        return t;
    }

    private static int parseInt(String[] a, int i) {
        if (i >= a.length) return 0;
        try { return Integer.parseInt(a[i].trim()); }
        catch (Exception e) { return 0; }
    }
    private static String unb64(String s) {
        return new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8);
    }
}
