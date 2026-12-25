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
        public String collectionName = "";
    }

    public static Result parse(String json) {
        Object root = Json.parse(json);
        Map<String, Object> col = Json.obj(root);
        if (col.isEmpty()) throw new IllegalArgumentException("不是 Postman Collection JSON");
        Result res = new Result();
        Map<String, Object> info = Json.obj(col.get("info"));
        res.collectionName = Json.str(info.get("name")).trim();
        if (res.collectionName.isEmpty()) res.collectionName = "Postman 导入";
        for (Object v : Json.arr(col.get("variable"))) {
            Map<String, Object> vm = Json.obj(v);
            String k = Json.str(vm.get("key")).trim();
            if (!k.isEmpty() && !Boolean.TRUE.equals(vm.get("disabled")))
                res.variables.put(k, Json.str(vm.get("value")));
        }
        Map<String, Object> colAuth = Json.obj(col.get("auth"));
        walk(Json.arr(col.get("item")), res.collectionName, colAuth, res, 0);
        return res;
    }

    private static void walk(List<Object> items, String folder,
                             Map<String, Object> inheritedAuth, Result res, int depth) {
        if (depth > 16) return;
        for (Object o : items) {
            Map<String, Object> it = Json.obj(o);
            if (it.isEmpty()) continue;
            String name = Json.str(it.get("name")).trim();
            List<Object> sub = Json.arr(it.get("item"));
            Map<String, Object> auth = Json.obj(it.get("auth"));
            if (auth.isEmpty()) auth = inheritedAuth;
            countScripts(it, res);
            if (!sub.isEmpty()) {
                walk(sub, folder + "/" + (name.isEmpty() ? "未命名" : name), auth, res, depth + 1);
                continue;
            }
            Object reqObj = it.get("request");
            if (reqObj == null) continue;
            Store.ApiItem a = new Store.ApiItem();
            a.folder = folder;
            a.updatedAt = System.currentTimeMillis() * 1000 + (res.items.size() % 1000);
            if (reqObj instanceof String) { // v2.0 shorthand: bare URL string
                a.method = "GET";
                a.url = ((String) reqObj).trim();
            } else {
                Map<String, Object> req = Json.obj(reqObj);
                a.method = Json.str(req.get("method")).trim().toUpperCase(Locale.ROOT);
                if (!a.method.matches("[A-Z][A-Z0-9_-]{0,19}")) a.method = "GET";
                a.url = urlOf(req.get("url"));
                a.headers = headersOf(req, res);
                a.body = bodyOf(req, res);
                Map<String, Object> bodyObj = Json.obj(req.get("body"));
                String mode = Json.str(bodyObj.get("mode"));
                String needCt = mode.equals("urlencoded") || mode.equals("formdata")
                        ? "application/x-www-form-urlencoded"
                        : mode.equals("graphql") ? "application/json" : "";
                if (!needCt.isEmpty() && !a.headers.toLowerCase(Locale.ROOT)
                        .contains("content-type:"))
                    a.headers += "Content-Type: " + needCt + "\n";
                Map<String, Object> reqAuth = Json.obj(req.get("auth"));
                applyAuth(a, reqAuth.isEmpty() ? auth : reqAuth);
            }
            if (res.items.size()>=10000) { res.skippedNoUrl++; continue; }
            if (a.url.isEmpty()) { res.skippedNoUrl++; continue; }
            a.name = name.isEmpty() ? a.method + " " + a.url : name;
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

    private static String urlOf(Object url) {
        if (url instanceof String) return ((String) url).trim();
        Map<String, Object> u = Json.obj(url);
        String raw = Json.str(u.get("raw")).trim();
        if (!raw.isEmpty()) return raw;
        StringBuilder sb = new StringBuilder();
        String protocol = Json.str(u.get("protocol")).trim();
        sb.append(protocol.isEmpty() ? "https" : protocol).append("://");
        List<Object> host = Json.arr(u.get("host"));
        for (int i = 0; i < host.size(); i++) {
            if (i > 0) sb.append('.');
            sb.append(Json.str(host.get(i)));
        }
        String port = Json.str(u.get("port")).trim();
        if (!port.isEmpty()) sb.append(':').append(port);
        for (Object p : Json.arr(u.get("path")))
            sb.append('/').append(Json.str(p));
        StringBuilder q = new StringBuilder();
        for (Object qo : Json.arr(u.get("query"))) {
            Map<String, Object> qm = Json.obj(qo);
            if (Boolean.TRUE.equals(qm.get("disabled"))) continue;
            if (q.length() > 0) q.append('&');
            q.append(Json.str(qm.get("key")));
            String v = Json.str(qm.get("value"));
            if (!v.isEmpty()) q.append('=').append(v);
        }
        if (q.length() > 0) sb.append('?').append(q);
        String out = sb.toString();
        return out.equals("https://") ? "" : out;
    }

    private static String headersOf(Map<String, Object> req, Result res) {
        StringBuilder sb = new StringBuilder();
        for (Object h : Json.arr(req.get("header"))) {
            Map<String, Object> hm = Json.obj(h);
            if (Boolean.TRUE.equals(hm.get("disabled"))) { res.skippedDisabled++; continue; }
            String k = cleanName(Json.str(hm.get("key")).trim());
            if (k.isEmpty()) continue;
            sb.append(k).append(": ").append(cleanValue(Json.str(hm.get("value")))).append('\n');
        }
        return sb.toString();
    }

    private static String bodyOf(Map<String, Object> req, Result res) {
        Map<String, Object> body = Json.obj(req.get("body"));
        if (body.isEmpty()) return "";
        String mode = Json.str(body.get("mode")).trim();
        switch (mode) {
            case "raw":
                return Json.str(body.get("raw"));
            case "urlencoded": {
                StringBuilder sb = new StringBuilder();
                for (Object f : Json.arr(body.get("urlencoded"))) {
                    Map<String, Object> fm = Json.obj(f);
                    if (Boolean.TRUE.equals(fm.get("disabled"))) { res.skippedDisabled++; continue; }
                    if (sb.length() > 0) sb.append('&');
                    sb.append(enc(Json.str(fm.get("key"))))
                      .append('=').append(enc(Json.str(fm.get("value"))));
                }
                return sb.toString();
            }
            case "formdata": {
                // Text fields become urlencoded pairs; file fields cannot
                // come over (no file content in the export) and are counted.
                StringBuilder sb = new StringBuilder();
                for (Object f : Json.arr(body.get("formdata"))) {
                    Map<String, Object> fm = Json.obj(f);
                    if (Boolean.TRUE.equals(fm.get("disabled"))) { res.skippedDisabled++; continue; }
                    if ("file".equals(Json.str(fm.get("type")))) { res.skippedFiles++; continue; }
                    if (sb.length() > 0) sb.append('&');
                    sb.append(enc(Json.str(fm.get("key"))))
                      .append('=').append(enc(Json.str(fm.get("value"))));
                }
                return sb.toString();
            }
            case "graphql": {
                Map<String, Object> g = Json.obj(body.get("graphql"));
                String query = Json.str(g.get("query"));
                String vars = Json.str(g.get("variables")).trim();
                return "{\"query\":" + Rules.jq(query)
                        + ",\"variables\":" + (vars.isEmpty() ? "{}" : vars) + "}";
            }
            default:
                return "";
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

    private static void applyAuth(Store.ApiItem a, Map<String, Object> auth) {
        if (auth == null || auth.isEmpty()) return;
        if (a.headers.toLowerCase(Locale.ROOT).contains("authorization:")) return;
        String type = Json.str(auth.get("type")).trim();
        Map<String, String> kv = new HashMap<>();
        for (Object o : Json.arr(auth.get(type))) {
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
            k = cleanName(k);
            if (!k.isEmpty() && !"query".equals(kv.getOrDefault("in", "header"))) {
                a.headers += k + ": " + cleanValue(v) + "\n";
                return;
            }
        }
        if (value != null) a.headers += "Authorization: " + cleanValue(value) + "\n";
    }

    /** Export API items as a Postman Collection v2.1 JSON grouped by
     *  folder (round-trips through parse()). */
    public static String exportCollection(List<Store.ApiItem> items, String name) {
        Map<String, List<Store.ApiItem>> byFolder = new LinkedHashMap<>();
        for (Store.ApiItem a : items)
            byFolder.computeIfAbsent(a.folder == null || a.folder.isEmpty()
                    ? "默认集合" : a.folder, k -> new ArrayList<>()).add(a);
        StringBuilder sb = new StringBuilder();
        sb.append("{\"info\":{\"name\":").append(jq(name == null || name.isEmpty()
                ? "YuCapture 集合" : name))
          .append(",\"schema\":\"https://schema.getpostman.com/json/collection/v2.1.0/collection.json\"},\"item\":[");
        boolean firstFolder = true;
        for (Map.Entry<String, List<Store.ApiItem>> e : byFolder.entrySet()) {
            if (!firstFolder) sb.append(',');
            firstFolder = false;
            sb.append("{\"name\":").append(jq(e.getKey())).append(",\"item\":[");
            boolean first = true;
            for (Store.ApiItem a : e.getValue()) {
                if (!first) sb.append(',');
                first = false;
                sb.append("{\"name\":").append(jq(a.name == null || a.name.isEmpty()
                        ? a.method + " " + a.url : a.name))
                  .append(",\"request\":{\"method\":").append(jq(a.method))
                  .append(",\"header\":[");
                boolean fh = true;
                if (a.headers != null) for (String line : a.headers.split("\n")) {
                    int c = line.indexOf(':');
                    if (c <= 0) continue;
                    if (!fh) sb.append(',');
                    fh = false;
                    sb.append("{\"key\":").append(jq(line.substring(0, c).trim()))
                      .append(",\"value\":").append(jq(line.substring(c + 1).trim()))
                      .append('}');
                }
                sb.append("],\"url\":{\"raw\":").append(jq(a.url)).append('}');
                if (a.body != null && !a.body.isEmpty())
                    sb.append(",\"body\":{\"mode\":\"raw\",\"raw\":")
                      .append(jq(a.body)).append('}');
                sb.append("}}");
            }
            sb.append("]}");
        }
        sb.append("]}");
        return sb.toString();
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

    private static String enc(String s) {
        try { return URLEncoder.encode(s == null ? "" : s, "UTF-8"); }
        catch (UnsupportedEncodingException e) { return s == null ? "" : s; }
    }
}
