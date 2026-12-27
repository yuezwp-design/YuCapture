package com.yuez.yucapture.core;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Postman Collection v2.0/v2.1 import -> API collection items.
 * Nested folders become "collection/sub" folder names; {{variables}}
 * are kept verbatim (the collection editor substitutes them at send
 * time) and collection variables are returned for the env store.
 * Scripts (event) are never executed; skipped pieces are counted in
 * the report so the UI can say exactly what did not come over.
 */
public final class PostmanImport {
    private PostmanImport() {}

    public static final class Result {
        public final List<Store.ApiItem> items = new ArrayList<>();
        public final Map<String, String> variables = new LinkedHashMap<>();
        public int skippedScripts, skippedFiles, skippedDisabled, skippedNoUrl;
        public int skippedAuth, skippedDeep, skippedOversize, skippedVars;
        public String collectionName = "";
        // Import timestamp base (millis): items get base+index so
        // import order is preserved without stamping them in the
        // future. Set by parse() before walking.
        long importBaseMs;
    }

    public static Result parse(String json) {
        Object root = Json.parse(json);
        Map<String, Object> col = Json.obj(root);
        if (col.isEmpty()) throw new IllegalArgumentException("不是 Postman Collection JSON");
        Result res = new Result();
        Map<String, Object> info = Json.obj(col.get("info"));
        res.collectionName = cleanFolder(Json.str(info.get("name")));
        // Postman environment export ({name, values:[...]}) is not a
        // collection; its variables still import into the env store
        // instead of reporting "no requests".
        if (col.get("item") == null && col.get("values") instanceof List) {
            if (res.collectionName.isEmpty())
                res.collectionName = cleanFolder(Json.str(col.get("name")));
            if (res.collectionName.isEmpty()) res.collectionName = "Postman 环境";
            for (Object v : Json.arr(col.get("values"))) {
                if (res.variables.size() >= 200) break;
                Map<String, Object> vm = Json.obj(v);
                if (Boolean.FALSE.equals(vm.get("enabled"))) continue;
                putVar(res, Json.str(vm.get("key")), Json.str(vm.get("value")));
            }
            return res;
        }
        if (res.collectionName.isEmpty()) res.collectionName = "Postman 导入";
        for (Object v : Json.arr(col.get("variable"))) {
            if (res.variables.size() >= 200) break;
            Map<String, Object> vm = Json.obj(v);
            String k = Json.str(vm.get("key")).trim();
            // Env keys with separators/newlines would corrupt the env
            // store format; values capped.
            if (!Boolean.TRUE.equals(vm.get("disabled")))
                putVar(res, k, Json.str(vm.get("value")));
        }
        Map<String, Object> colAuth = Json.obj(col.get("auth"));
        // Our own mixed-root export marks folders as already
        // root-relative (see exportCollection): walk with no
        // collection-name prefix or every round-trip grows one.
        boolean flatFolders = Boolean.TRUE.equals(
                info.get("x-yucapture-flat-folders"));
        // Items are capped at 10000, so base+index stays <= now.
        res.importBaseMs = System.currentTimeMillis() - 20000L;
        walk(Json.arr(col.get("item")),
                flatFolders ? "" : res.collectionName, colAuth, res, 0);
        return res;
    }

    private static void walk(List<Object> items, String folder,
                             Map<String, Object> inheritedAuth, Result res, int depth) {
        if (depth > 16) { res.skippedDeep += items.size(); return; }
        for (Object o : items) {
            Map<String, Object> it = Json.obj(o);
            if (it.isEmpty()) continue;
            String name = Json.str(it.get("name")).trim();
            List<Object> sub = Json.arr(it.get("item"));
            Map<String, Object> auth = Json.obj(it.get("auth"));
            if (auth.isEmpty()) auth = inheritedAuth;
            countScripts(it, res);
            if (!sub.isEmpty()) {
                String seg = name.isEmpty() ? "未命名" : cleanFolder(name);
                walk(sub, folder.isEmpty() ? seg : folder + "/" + seg,
                        auth, res, depth + 1);
                continue;
            }
            Object reqObj = it.get("request");
            if (reqObj == null) continue;
            Store.ApiItem a = new Store.ApiItem();
            // Reserved name "全部" (collection or folder) must not
            // become an item folder; normalizeFolder suffixes it.
            a.folder = Store.ApiItem.normalizeFolder(folder);
            // Millis, not millis*1000 (that stamped items ~year
            // 56000 and wrecked every updatedAt ordering).
            a.updatedAt = res.importBaseMs + res.items.size();
            if (reqObj instanceof String) { // v2.0 shorthand: bare URL string
                a.method = "GET";
                a.url = ((String) reqObj).trim();
            } else {
                Map<String, Object> req = Json.obj(reqObj);
                a.method = Json.str(req.get("method")).trim().toUpperCase(Locale.ROOT);
                if (!a.method.matches("[A-Z][A-Z0-9_-]{0,19}")) a.method = "GET";
                a.url = urlOf(req.get("url"), res);
                a.headers = headersOf(req, res);
                String[] bodyRes = bodyOf(req, res);
                a.body = bodyRes[0];
                applyBinaryBody(a, req, res);
                Map<String, Object> bodyObj = Json.obj(req.get("body"));
                String rawLang = Json.str(Json.obj(
                        Json.obj(bodyObj.get("options")).get("raw"))
                        .get("language")).trim();
                // bodyOf reports the Content-Type matching the body
                // it actually built (multipart for formdata, not
                // urlencoded); raw-json still gets its default.
                String needCt = !bodyRes[1].isEmpty() ? bodyRes[1]
                        : rawLang.equals("json") ? "application/json" : "";
                if (!needCt.isEmpty() && !a.headers.toLowerCase(Locale.ROOT)
                        .contains("content-type:"))
                    a.headers += "Content-Type: " + needCt + "\n";
                Map<String, Object> reqAuth = Json.obj(req.get("auth"));
                applyAuth(a, reqAuth.isEmpty() ? auth : reqAuth, res);
                Object desc = req.get("description");
                if (desc == null || Json.str(desc instanceof Map
                        ? Json.obj(desc).get("content") : desc).isEmpty())
                    desc = it.get("description");
                String doc = desc instanceof Map
                        ? Json.str(Json.obj(desc).get("content"))
                        : Json.str(desc);
                if (doc.length() > 65536) doc = doc.substring(0, 65536);
                a.doc = doc;
            }
            if (res.items.size()>=10000) { res.skippedOversize++; continue; }
            if (a.url.isEmpty()) { res.skippedNoUrl++; continue; }
            if (a.url.length() > 8192
                    || (a.bodyBytes == null && a.body != null && a.body.length() > 1024 * 1024)
                    || (a.bodyBytes != null && a.bodyBytes.length > 16 * 1024 * 1024)
                    || (a.headers != null && a.headers.length() > 65536)) {
                res.skippedOversize++; continue;
            }
            a.name = name.isEmpty() ? a.method + " " + a.url : name;
            if (a.name.length() > 256) a.name = a.name.substring(0, 256);
            res.items.add(a);
        }
    }

    private static void countScripts(Map<String, Object> it, Result res) {
        for (Object e : Json.arr(it.get("event"))) {
            Map<String, Object> ev = Json.obj(e);
            Map<String, Object> script = Json.obj(ev.get("script"));
            Object exec = script.get("exec");
            boolean has = exec instanceof List ? !((List<?>) exec).isEmpty()
                    : exec instanceof String && !((String) exec).trim().isEmpty();
            if (has) res.skippedScripts++;
        }
    }

    private static String urlOf(Object url, Result res) {
        if (url instanceof String) return ((String) url).trim();
        Map<String, Object> u = Json.obj(url);
        String raw = Json.str(u.get("raw")).trim();
        if (!raw.isEmpty())
            return applyPathVars(stripDisabledQuery(raw, u, res), u, res);
        StringBuilder sb = new StringBuilder();
        String protocol = Json.str(u.get("protocol")).trim();
        sb.append(protocol.isEmpty() ? "https" : protocol).append("://");
        // v2.0 exports may carry host/path as plain strings; treating
        // them as arrays dropped the whole request as "no URL".
        Object hostObj = u.get("host");
        if (hostObj instanceof String) sb.append(((String) hostObj).trim());
        else {
            List<Object> host = Json.arr(hostObj);
            for (int i = 0; i < host.size(); i++) {
                if (i > 0) sb.append('.');
                sb.append(Json.str(host.get(i)));
            }
        }
        String port = Json.str(u.get("port")).trim();
        if (!port.isEmpty()) sb.append(':').append(port);
        Object pathObj = u.get("path");
        if (pathObj instanceof String) {
            String pp = ((String) pathObj).trim();
            if (!pp.isEmpty()) sb.append(pp.startsWith("/") ? pp : "/" + pp);
        } else for (Object p : Json.arr(pathObj))
            sb.append('/').append(encPath(Json.str(p)));
        StringBuilder q = new StringBuilder();
        for (Object qo : Json.arr(u.get("query"))) {
            Map<String, Object> qm = Json.obj(qo);
            if (Boolean.TRUE.equals(qm.get("disabled"))) {
                res.skippedDisabled++;
                continue;
            }
            if (q.length() > 0) q.append('&');
            // Unencoded & / # / space in a value corrupted the URL;
            // {{variables}} must survive for send-time substitution.
            q.append(enc(Json.str(qm.get("key"))));
            if (qm.containsKey("value"))
                q.append('=').append(enc(Json.str(qm.get("value"))));
        }
        if (q.length() > 0) sb.append('?').append(q);
        // Structured URLs carry the fragment in "hash"; dropping it
        // silently changed the imported URL.
        String hash = Json.str(u.get("hash")).trim();
        if (hash.startsWith("#")) hash = hash.substring(1);
        if (!hash.isEmpty()) sb.append('#').append(hash);
        String out = sb.toString();
        if (out.equals("https://") || out.equals("http://")) return "";
        return applyPathVars(out, u, res);
    }

    /** Remove disabled query params that the raw URL still carries
     *  (Postman keeps them in url.query with disabled:true; sending
     *  them anyway was the bug). Matching is on decoded key/value,
     *  one raw occurrence per disabled entry, other params keep
     *  their original encoding and order. */
    private static String stripDisabledQuery(String raw,
            Map<String, Object> u, Result res) {
        List<String[]> disabled = new ArrayList<>(); // [key, value|null]
        for (Object qo : Json.arr(u.get("query"))) {
            Map<String, Object> qm = Json.obj(qo);
            if (!Boolean.TRUE.equals(qm.get("disabled"))) continue;
            disabled.add(new String[]{Json.str(qm.get("key")),
                    qm.containsKey("value") ? Json.str(qm.get("value")) : null});
        }
        if (disabled.isEmpty()) return raw;
        int hashIdx = raw.indexOf('#');
        String base = hashIdx >= 0 ? raw.substring(0, hashIdx) : raw;
        String tail = hashIdx >= 0 ? raw.substring(hashIdx) : "";
        int qIdx = base.indexOf('?');
        if (qIdx < 0) return raw;
        String[] params = base.substring(qIdx + 1).split("&", -1);
        List<String> kept = new ArrayList<>();
        int dropped = 0;
        for (String p : params) {
            int eq = p.indexOf('=');
            String pk = decQuery(eq >= 0 ? p.substring(0, eq) : p);
            String pv = eq >= 0 ? decQuery(p.substring(eq + 1)) : null;
            int hit = -1;
            for (int i = 0; i < disabled.size(); i++) {
                String[] d = disabled.get(i);
                if (d[0].equals(pk) && java.util.Objects.equals(d[1], pv)) {
                    hit = i; break;
                }
            }
            if (hit < 0) for (int i = 0; i < disabled.size(); i++) {
                String[] d = disabled.get(i);
                if (d[0].equals(pk) && d[1] == null) { hit = i; break; }
            }
            if (hit >= 0) { disabled.remove(hit); dropped++; }
            else kept.add(p);
        }
        if (dropped == 0) return raw;
        res.skippedDisabled += dropped;
        StringBuilder sb = new StringBuilder(base.substring(0, qIdx));
        if (!kept.isEmpty()) sb.append('?').append(String.join("&", kept));
        return sb.append(tail).toString();
    }
    private static String decQuery(String s) {
        try { return java.net.URLDecoder.decode(s, "UTF-8"); }
        catch (Exception e) { return s; }
    }

    private static String headersOf(Map<String, Object> req, Result res) {
        StringBuilder sb = new StringBuilder();
        if (req.get("header") instanceof Map) {
            for (Map.Entry<String, Object> e
                    : Json.obj(req.get("header")).entrySet()) {
                String k = cleanName(e.getKey().trim());
                if (!k.isEmpty()) sb.append(k).append(": ")
                        .append(cleanValue(Json.str(e.getValue()))).append('\n');
            }
            return sb.toString();
        }
        for (Object h : Json.arr(req.get("header"))) {
            Map<String, Object> hm = Json.obj(h);
            String k = cleanName(Json.str(hm.get("key")).trim());
            if (k.isEmpty()) continue;
            // Disabled headers keep their state as "#Key: value"
            // (the editor's convention) instead of being dropped;
            // export writes them back with disabled:true.
            if (Boolean.TRUE.equals(hm.get("disabled"))) sb.append('#');
            sb.append(k).append(": ").append(cleanValue(Json.str(hm.get("value")))).append('\n');
        }
        return sb.toString();
    }

    /** vc850: YuCapture exports binary bodies as base64 raw text plus an
     *  "x-yucapture-body":"base64" marker (Postman has no inline binary
     *  raw body). Re-importing decodes it back to the original bytes;
     *  a malformed marker payload is counted, never silently mangled. */
    private static void applyBinaryBody(Store.ApiItem a,
                                        Map<String, Object> req, Result res) {
        Map<String, Object> body = Json.obj(req.get("body"));
        if (!"base64".equals(Json.str(body.get("x-yucapture-body")).trim()))
            return;
        try {
            byte[] raw = Base64.getDecoder().decode(
                    Json.str(body.get("raw")).trim());
            a.body = new String(raw, StandardCharsets.UTF_8);
            a.bodyBytes = Store.ApiItem.rawBodyOrNull(raw);
        } catch (Exception e) {
            res.skippedFiles++;
            a.body = "";
            a.bodyBytes = null;
        }
    }

    /** @return {body, contentType} — contentType matches the body
     *  actually built ("" when the caller should apply defaults). */
    private static String[] bodyOf(Map<String, Object> req, Result res) {
        Map<String, Object> body = Json.obj(req.get("body"));
        if (body.isEmpty()) return new String[]{"", ""};
        String mode = Json.str(body.get("mode")).trim();
        switch (mode) {
            case "raw":
                return new String[]{Json.str(body.get("raw")), ""};
            case "urlencoded": {
                StringBuilder sb = new StringBuilder();
                for (Object f : Json.arr(body.get("urlencoded"))) {
                    Map<String, Object> fm = Json.obj(f);
                    if (Boolean.TRUE.equals(fm.get("disabled"))) { res.skippedDisabled++; continue; }
                    if (sb.length() > 0) sb.append('&');
                    sb.append(enc(Json.str(fm.get("key"))))
                      .append('=').append(enc(Json.str(fm.get("value"))));
                }
                return new String[]{sb.toString(),
                        "application/x-www-form-urlencoded"};
            }
            case "formdata": {
                // Build a real multipart/form-data body: converting
                // text fields to urlencoded (the old behaviour)
                // meant multipart-expecting servers saw no fields.
                // File fields cannot come over (no file content in
                // the export) and are counted.
                List<String[]> fields = new ArrayList<>();
                for (Object f : Json.arr(body.get("formdata"))) {
                    Map<String, Object> fm = Json.obj(f);
                    if (Boolean.TRUE.equals(fm.get("disabled"))) { res.skippedDisabled++; continue; }
                    if ("file".equals(Json.str(fm.get("type")))) { res.skippedFiles++; continue; }
                    fields.add(new String[]{Json.str(fm.get("key")),
                            Json.str(fm.get("value"))});
                }
                if (fields.isEmpty()) return new String[]{"", ""};
                int bh = 0;
                for (String[] f : fields)
                    bh = bh * 31 + f[0].hashCode() * 31 + f[1].hashCode();
                String boundary = "----YuCaptureFormBoundary"
                        + Integer.toHexString(bh & 0x7fffffff);
                boolean clash = true;
                while (clash) {
                    clash = false;
                    for (String[] f : fields)
                        if (f[0].contains(boundary) || f[1].contains(boundary)) {
                            boundary += "X"; clash = true; break;
                        }
                }
                StringBuilder sb = new StringBuilder();
                for (String[] f : fields) {
                    String name = f[0].replace('"', '_')
                            .replace('\r', '_').replace('\n', '_');
                    sb.append("--").append(boundary).append("\r\n")
                      .append("Content-Disposition: form-data; name=\"")
                      .append(name).append("\"\r\n\r\n")
                      .append(f[1]).append("\r\n");
                }
                sb.append("--").append(boundary).append("--\r\n");
                return new String[]{sb.toString(),
                        "multipart/form-data; boundary=" + boundary};
            }
            case "graphql": {
                Map<String, Object> g = Json.obj(body.get("graphql"));
                String query = Json.str(g.get("query"));
                String vars = Json.str(g.get("variables")).trim();
                // Invalid variables JSON inserted raw made the whole
                // body invalid JSON; validate, fall back to {}.
                if (!vars.isEmpty()) {
                    try {
                        if (!(Json.parse(vars) instanceof Map)) vars = "{}";
                    } catch (Exception e) { vars = "{}"; }
                }
                return new String[]{"{\"query\":" + Rules.jq(query)
                        + ",\"variables\":" + (vars.isEmpty() ? "{}" : vars) + "}",
                        "application/json"};
            }
            case "file":
            case "binary":
                // File content is not in the export; count it instead
                // of silently sending an empty body.
                res.skippedFiles++;
                return new String[]{"", ""};
            default:
                return new String[]{"", ""};
        }
    }

    /** Header name/value from an untrusted collection must not inject
     *  extra header lines when the item is later sent. */
    private static String cleanName(String k) {
        return k == null ? "" : k.replaceAll("[^A-Za-z0-9!#$%&'*+\\-.^_`|~]", "-");
    }
    private static String cleanValue(String v) {
        return v == null ? "" : v.replace('\r', ' ').replace('\n', ' ');
    }

    private static void applyAuth(Store.ApiItem a, Map<String, Object> auth, Result res) {
        if (auth == null || auth.isEmpty()) return;
        String type = Json.str(auth.get("type")).trim();
        Map<String, String> kv = new HashMap<>();
        Object attrs = auth.get(type);
        if (attrs instanceof Map) {
            // v2.0 object form: {"bearer": {"token": "..."}} was read
            // as an empty array and the token vanished silently.
            for (Map.Entry<String, Object> e : Json.obj(attrs).entrySet())
                kv.put(e.getKey(), Json.str(e.getValue()));
        } else for (Object o : Json.arr(attrs)) {
            Map<String, Object> m = Json.obj(o);
            kv.put(Json.str(m.get("key")), Json.str(m.get("value")));
        }
        String value = null;
        if (type.equals("bearer")) {
            String t = kv.getOrDefault("token", "").trim();
            if (!t.isEmpty()) value = "Bearer " + t;
        } else if (type.equals("basic")) {
            String u = kv.getOrDefault("username", "");
            String p = kv.getOrDefault("password", "");
            if (!u.isEmpty() || !p.isEmpty())
                value = "Basic " + Base64.getEncoder().encodeToString(
                        (u + ":" + p).getBytes(StandardCharsets.UTF_8));
        } else if (type.equals("apikey")) {
            String k = kv.getOrDefault("key", "").trim();
            String v = kv.getOrDefault("value", "");
            if ("query".equals(kv.getOrDefault("in", "header"))) {
                // Was counted as skipped although it maps cleanly onto
                // the URL; append before any fragment, vars preserved.
                if (!k.isEmpty() && a.url != null && !a.url.isEmpty()) {
                    int frag = a.url.indexOf('#');
                    String base = frag >= 0 ? a.url.substring(0, frag) : a.url;
                    String tail = frag >= 0 ? a.url.substring(frag) : "";
                    a.url = base + (base.contains("?") ? "&" : "?")
                            + enc(k) + "=" + enc(v) + tail;
                    return;
                }
                res.skippedAuth++;
            } else {
                k = cleanName(k);
                if (!k.isEmpty()) {
                    a.headers += k + ": " + cleanValue(v) + "\n";
                    return;
                }
            }
        }
        if (value != null && !a.headers.toLowerCase(Locale.ROOT)
                .contains("\nauthorization:")
                && !a.headers.toLowerCase(Locale.ROOT)
                        .startsWith("authorization:"))
            a.headers += "Authorization: " + cleanValue(value) + "\n";
        else if (!type.isEmpty() && !type.equals("noauth")
                && !type.equals("bearer") && !type.equals("basic")
                && !type.equals("apikey"))
            res.skippedAuth++; // digest/oauth/etc not carried over: say so
    }

    /** Export API items as a Postman Collection v2.1 JSON grouped by
     *  folder (round-trips through parse()). */
    public static String exportCollection(List<Store.ApiItem> items, String name) {
        if (items == null) items = Collections.emptyList();
        List<Store.ApiItem> clean = new ArrayList<>();
        for (Store.ApiItem a : items) if (a != null) clean.add(a);
        // Folder round-trip stability: parse() prefixes the collection
        // name onto folder paths, so a flat "A/B" folder re-imported as
        // "Name/A/B" and grew on every cycle. When all folders share a
        // first segment it becomes the collection name and the rest is
        // emitted as real nested folders; re-import then reproduces
        // the original folder paths exactly. Entry order follows first
        // appearance so grouped export does not reshuffle the list.
        String common = null;
        for (Store.ApiItem a : clean) {
            String f = folderOf(a);
            String first = f.split("/", 2)[0];
            if (common == null) common = first;
            else if (!common.equals(first)) { common = null; break; }
        }
        String colName = common != null && !common.isEmpty() ? common
                : (name == null || name.isEmpty() ? "YuCapture 集合" : name);
        // Tree node: [entries, children]; entry = [item|null, childName, childNode]
        Object[] root = newNode();
        for (Store.ApiItem a : clean) {
            String f = folderOf(a);
            String rel = common != null
                    ? (f.equals(common) ? "" : f.substring(common.length() + 1))
                    : f;
            Object[] node = root;
            if (!rel.isEmpty()) for (String seg : rel.split("/")) {
                if (seg.isEmpty()) continue;
                @SuppressWarnings("unchecked")
                Map<String, Object[]> kids = (Map<String, Object[]>) node[1];
                Object[] child = kids.get(seg);
                if (child == null) {
                    child = newNode();
                    kids.put(seg, child);
                    entriesOf(node).add(new Object[]{null, seg, child});
                }
                node = child;
            }
            entriesOf(node).add(new Object[]{a, null, null});
        }
        StringBuilder sb = new StringBuilder();
        sb.append("{\"info\":{\"name\":").append(jq(colName));
        // Mixed roots (A/B and C/D) are emitted as full folder
        // paths; without this marker parse() prefixed the
        // collection name and folders grew a layer per round-trip.
        // Postman ignores the unknown info field.
        if (common == null && !clean.isEmpty())
            sb.append(",\"x-yucapture-flat-folders\":true");
        sb.append(",\"schema\":\"https://schema.getpostman.com/json/collection/v2.1.0/collection.json\"},\"item\":[");
        writeNodeItems(sb, root);
        sb.append("]}");
        return sb.toString();
    }
    private static Object[] newNode() {
        return new Object[]{new ArrayList<Object[]>(),
                new LinkedHashMap<String, Object[]>()};
    }
    @SuppressWarnings("unchecked")
    private static List<Object[]> entriesOf(Object[] node) {
        return (List<Object[]>) node[0];
    }
    private static String folderOf(Store.ApiItem a) {
        // Reserved "全部" exports as "全部（集合）" so re-import
        // cannot recreate the unreachable reserved folder.
        return Store.ApiItem.normalizeFolder(a.folder);
    }
    private static void writeNodeItems(StringBuilder sb, Object[] node) {
        boolean first = true;
        for (Object[] e : entriesOf(node)) {
            if (!first) sb.append(',');
            first = false;
            if (e[0] == null) {
                sb.append("{\"name\":").append(jq((String) e[1]))
                  .append(",\"item\":[");
                writeNodeItems(sb, (Object[]) e[2]);
                sb.append("]}");
                continue;
            }
            Store.ApiItem a = (Store.ApiItem) e[0];
            sb.append("{\"name\":").append(jq(a.name == null || a.name.isEmpty()
                    ? (a.method == null ? "GET" : a.method) + " "
                      + (a.url == null ? "" : a.url) : a.name))
              .append(",\"request\":{\"method\":")
              .append(jq(a.method == null || a.method.isEmpty() ? "GET" : a.method))
              .append(",\"header\":[");
            boolean fh = true;
            if (a.headers != null) for (String line : a.headers.split("\n")) {
                String ln = line.trim();
                boolean disabled = ln.startsWith("#");
                if (disabled) ln = ln.substring(1).trim();
                int c = ln.indexOf(':');
                if (c <= 0) continue;
                if (!fh) sb.append(',');
                fh = false;
                sb.append("{\"key\":").append(jq(ln.substring(0, c).trim()))
                  .append(",\"value\":").append(jq(ln.substring(c + 1).trim()));
                if (disabled) sb.append(",\"disabled\":true");
                sb.append('}');
            }
            sb.append("],\"url\":{\"raw\":").append(jq(a.url)).append('}');
            byte[] rawBody = a.validRawBody();
            if (rawBody != null) {
                // Binary body: base64 raw + vendor marker so re-import
                // restores the exact bytes instead of U+FFFD mojibake.
                // (Postman itself would send the base64 text as-is.)
                sb.append(",\"body\":{\"mode\":\"raw\",\"raw\":")
                  .append(jq(Base64.getEncoder().encodeToString(rawBody)))
                  .append(",\"x-yucapture-body\":\"base64\"}");
            } else if (a.body != null && !a.body.isEmpty())
                sb.append(",\"body\":{\"mode\":\"raw\",\"raw\":")
                  .append(jq(a.body)).append('}');
            // Auth used to be dropped on export entirely: a Bearer
            // item came back with no auth. Locked items hold cipher
            // text in authVal and must never be exported as a secret.
            String authJson = authJsonOf(a);
            if (!authJson.isEmpty()) sb.append(",\"auth\":").append(authJson);
            if (a.doc != null && !a.doc.isEmpty())
                sb.append(",\"description\":").append(jq(a.doc));
            sb.append("}}");
        }
    }

    /** Postman auth object for an item, or "" for none/inherit/locked. */
    private static String authJsonOf(Store.ApiItem a) {
        if (a.authValLocked || a.authVal == null || a.authVal.trim().isEmpty())
            return "";
        String v = a.authVal.trim();
        if ("Bearer".equals(a.authType))
            return "{\"type\":\"bearer\",\"bearer\":[{\"key\":\"token\",\"value\":"
                + jq(v) + ",\"type\":\"string\"}]}";
        if ("Basic".equals(a.authType)) {
            int c = v.indexOf(':');
            String u = c >= 0 ? v.substring(0, c) : v;
            String pw = c >= 0 ? v.substring(c + 1) : "";
            return "{\"type\":\"basic\",\"basic\":[{\"key\":\"username\",\"value\":"
                + jq(u) + ",\"type\":\"string\"},{\"key\":\"password\",\"value\":"
                + jq(pw) + ",\"type\":\"string\"}]}";
        }
        if ("API Key".equals(a.authType)) {
            int c = v.indexOf(':');
            if (c <= 0) return "";
            return "{\"type\":\"apikey\",\"apikey\":[{\"key\":\"key\",\"value\":"
                + jq(v.substring(0, c).trim()) + ",\"type\":\"string\"},"
                + "{\"key\":\"value\",\"value\":" + jq(v.substring(c + 1).trim())
                + ",\"type\":\"string\"},{\"key\":\"in\",\"value\":\"header\","
                + "\"type\":\"string\"}]}";
        }
        return "";
    }

    private static String jq(String s) {
        if (s == null) s = "";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }

    /** Folder/collection segment: '/' would create phantom nesting
     *  on re-export; unbounded names bloat storage and the UI. */
    private static String cleanFolder(String name) {
        String n = name == null ? "" : name.trim().replace('/', '／')
                .replace('\r', ' ').replace('\n', ' ').trim();
        return n.length() > 128 ? n.substring(0, 128) : n;
    }
    private static void putVar(Result res, String key, String val) {
        String k = key == null ? "" : key.trim();
        if (k.isEmpty() || k.length() > 128 || k.indexOf('=') >= 0
                || k.indexOf('\n') >= 0 || k.indexOf('\r') >= 0
                || k.startsWith("#")) { res.skippedVars++; return; }
        String v = val == null ? "" : val;
        // A newline in a value would corrupt the line-based env store
        // into phantom variables; skip and count it.
        if (v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0) {
            res.skippedVars++; return;
        }
        if (v.length() > 8192) v = v.substring(0, 8192);
        res.variables.put(k, v);
    }
    /** Substitute Postman path variables (:id) from url.variable;
     *  Empty values keep the :key placeholder visible. */
    private static String applyPathVars(String url, Map<String, Object> u,
                                        Result res) {
        String out = url;
        for (Object vo : Json.arr(u.get("variable"))) {
            Map<String, Object> vm = Json.obj(vo);
            String k = Json.str(vm.get("key")).trim();
            String v = Json.str(vm.get("value"));
            if (k.isEmpty() || v.isEmpty()) continue;
            // Replace whole ":key" segments only (":id" must not eat
            // the head of ":identity" or a port).
            String needle = ":" + k;
            StringBuilder sb = null;
            int i = 0, last = 0;
            while (true) {
                int at = out.indexOf(needle, i);
                if (at < 0) break;
                int after = at + needle.length();
                if (after == out.length() || "/?#".indexOf(out.charAt(after)) >= 0) {
                    if (sb == null) sb = new StringBuilder();
                    sb.append(out, last, at).append(encPath(v));
                    last = after;
                    i = after;
                } else i = at + 1;
            }
            if (sb != null) out = sb.append(out, last, out.length()).toString();
        }
        return out;
    }
    private static String enc(String s) {
        if (s == null) return "";
        // {{variable}} placeholders must reach the editor verbatim;
        // URLEncoder turned {{token}} into %7B%7Btoken%7D%7D and
        // send-time substitution never fired.
        StringBuilder out = new StringBuilder();
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\\{\\{[^}]*\\}\\}").matcher(s);
        int last = 0;
        try {
            while (m.find()) {
                out.append(URLEncoder.encode(s.substring(last, m.start()), "UTF-8"));
                out.append(m.group());
                last = m.end();
            }
            out.append(URLEncoder.encode(s.substring(last), "UTF-8"));
        } catch (UnsupportedEncodingException e) { return s; }
        return out.toString();
    }
    /** Path segment: percent-encode breakers, keep {{vars}}, :params
     *  and existing %XX triplets intact. */
    private static String encPath(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length();) {
            if (s.startsWith("{{", i)) {
                int e = s.indexOf("}}", i);
                if (e >= 0) { out.append(s, i, e + 2); i = e + 2; continue; }
            }
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()
                    && Character.digit(s.charAt(i + 1), 16) >= 0
                    && Character.digit(s.charAt(i + 2), 16) >= 0) {
                out.append(s, i, i + 3); i += 3; continue;
            }
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || "-._~!$&'()*+,;=:@".indexOf(c) >= 0) {
                out.append(c); i++;
            } else {
                int cp = s.codePointAt(i);
                for (byte b : new String(Character.toChars(cp))
                        .getBytes(StandardCharsets.UTF_8))
                    out.append(String.format("%%%02X", b & 0xff));
                i += Character.charCount(cp);
            }
        }
        return out.toString();
    }
}
