package com.yuez.yucapture.core;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;

/** HAR 1.2 export, cURL and Python generation. When masking is on, sensitive
 *  headers and sensitive URL query parameters are masked in HAR (cURL/Python
 *  are explicit user copies for replay and stay verbatim). */
public final class Export {
    private Export() {}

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
        for (Record r : records) {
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
            sb.append("\"cookies\":").append(cookiesJson(r.reqHeaders,"Cookie",maskSensitive)).append(",\"headersSize\":").append(r.reqHeaderSize() > 0 ? r.reqHeaderSize() : -1).append(",\"bodySize\":").append(r.reqBody.length);
            if (r.reqBody.length > 0) {
                sb.append(",\"postData\":{\"mimeType\":").append(q(headerOf(r.reqHeaders, "Content-Type")));
                appendBodyText(sb, r.reqBody, maskSensitive);
                sb.append('}');
            }
            sb.append("},");
            sb.append("\"response\":{");
            sb.append("\"status\":").append(r.statusCode).append(',');
            sb.append("\"statusText\":").append(q(r.statusText)).append(',');
            sb.append("\"httpVersion\":").append(q(r.protocol==null||r.protocol.isEmpty()?"HTTP/1.1":r.protocol)).append(",\"headers\":").append(headersJson(r.respHeaders, maskSensitive)).append(',');
            sb.append("\"cookies\":").append(cookiesJson(r.respHeaders,"Set-Cookie",maskSensitive)).append(",\"headersSize\":").append(r.respHeaderSize() > 0 ? r.respHeaderSize() : -1).append(",\"bodySize\":").append(r.respBody.length).append(',');
            sb.append("\"content\":{\"size\":").append(r.respBody.length)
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
        for(String[] h:headers){
            if(!h[0].equalsIgnoreCase(name))continue;
            String v=h.length>1?h[1]:"";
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
        StringBuilder sb = new StringBuilder("curl -X ").append(safeMethod(r.method)).append(' ').append(sq(r.url));
        for (String[] h : codeHeaders(r)) {
            sb.append(" \\\n  -H ").append(sq(h[0] + ": " + h[1]));
        }
        if (r.reqBody.length > 0 && isBinaryBody(r.reqBody))
            sb.append(" \\\n  --data-binary @- <<'YC_B64' | base64 -d\n")
              .append(java.util.Base64.getEncoder().encodeToString(r.reqBody)).append("\nYC_B64");
        else if (r.reqBody.length > 0)
            sb.append(" \\\n  --data-raw ").append(sq(new String(r.reqBody, StandardCharsets.UTF_8)));
        return sb.toString();
    }

    public static String python(Record r) {
        StringBuilder sb = new StringBuilder("import requests\n\nheaders = {\n");
        for (String[] h : codeHeaders(r)) {
            sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
        }
        sb.append("}\nresp = requests.request(").append(pq(safeMethod(r.method)))
          .append(", ").append(pq(r.url)).append(", headers=headers");
        if (r.reqBody.length > 0 && isBinaryBody(r.reqBody))
            sb.append(", data=__import__('base64').b64decode(")
              .append(pq(java.util.Base64.getEncoder().encodeToString(r.reqBody))).append(")");
        else if (r.reqBody.length > 0)
            sb.append(", data=").append(pq(new String(r.reqBody, StandardCharsets.UTF_8)));
        sb.append(")\nprint(resp.status_code)\nprint(resp.text)\n");
        return sb.toString();
    }

    public static String fetch(Record r) {
        StringBuilder sb = new StringBuilder("const resp = await fetch(").append(pq(r.url)).append(", {\n");
        sb.append("  method: ").append(pq(safeMethod(r.method))).append(",\n  headers: {\n");
        for (String[] h : codeHeaders(r)) {
            sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
        }
        sb.append("  }");
        if (r.reqBody.length > 0 && !safeMethod(r.method).equals("GET") && !safeMethod(r.method).equals("HEAD"))
            sb.append(",\n  body: ").append(isBinaryBody(r.reqBody)
                ? "Uint8Array.from(atob("+pq(java.util.Base64.getEncoder().encodeToString(r.reqBody))+"), c => c.charCodeAt(0))"
                : pq(new String(r.reqBody, StandardCharsets.UTF_8)));
        sb.append("\n});\nconsole.log(resp.status);\nconsole.log(await resp.text());\n");
        return sb.toString();
    }
    public static String okhttp(Record r) {
        StringBuilder sb = new StringBuilder("OkHttpClient client = new OkHttpClient();\nRequest.Builder b = new Request.Builder()\n    .url(")
            .append(pq(r.url)).append(")\n");
        for (String[] h : codeHeaders(r)) {
            sb.append("    .addHeader(").append(pq(h[0])).append(", ").append(pq(h[1])).append(")\n");
        }
        if (r.reqBody.length > 0)
            sb.append("    .method(").append(pq(safeMethod(r.method)))
              .append(", RequestBody.create(").append(isBinaryBody(r.reqBody)
                ? "java.util.Base64.getDecoder().decode("+pq(java.util.Base64.getEncoder().encodeToString(r.reqBody))+")"
                : pq(new String(r.reqBody, StandardCharsets.UTF_8))).append(", null))\n");
        else sb.append("    .method(").append(pq(safeMethod(r.method))).append(", null)\n");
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
        for (String[] h : r.reqHeaders) {
            String n = h[0].toLowerCase(Locale.ROOT);
            if (n.equals("host") || n.equals("content-length") || n.equals("connection")
                    || n.equals("transfer-encoding") || n.startsWith(":")) continue;
            Integer idx = seen.get(n);
            if (idx == null) {
                seen.put(n, out.size());
                out.add(new String[]{h[0], h[1]});
            } else {
                String[] prev = out.get(idx);
                String sep = n.equals("cookie") ? "; " : ", ";
                if (!prev[1].contains(h[1])) prev[1] = prev[1] + sep + h[1];
            }
        }
        return out;
    }
    public static String code(Record r, String lang) {
        String m = safeMethod(r.method), url = r.url;
        boolean binaryBody = r.reqBody.length > 0 && isBinaryBody(r.reqBody);
        String body = r.reqBody.length == 0 ? "" : binaryBody
            ? java.util.Base64.getEncoder().encodeToString(r.reqBody)
            : new String(r.reqBody, StandardCharsets.UTF_8);
        // Binary bodies in generic languages below are base64 text; decode
        // before sending (cURL/Python/Fetch/OkHttp above decode inline).
        java.util.List<String[]> hs = codeHeaders(r);
        StringBuilder sb = new StringBuilder();
        switch (lang) {
            case "Shell - cURL": return curl(r);
            case "Python - Requests": return python(r);
            case "JavaScript - Fetch": case "Node - Fetch": return fetch(r);
            case "Kotlin - OkHttp": case "Java - OkHttp": return okhttp(r);
            case "Python - http.client": {
                String scheme = schemeOf(r), host = hostOf(r);
                int port = portOf(r, "https".equals(scheme) ? 443 : 80);
                sb.append("import http.client\nconn = http.client.")
                  .append("https".equals(scheme) ? "HTTPSConnection" : "HTTPConnection")
                  .append("(").append(pq(host)).append(", ").append(port).append(")\nheaders = {\n");
                for (String[] h : hs) sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                sb.append("}\nconn.request(").append(pq(m)).append(", ").append(pq(r.path()))
                  .append(", body=").append(body.isEmpty() ? "None" : pq(body))
                  .append(", headers=headers)\nresp = conn.getresponse()\nprint(resp.status)\nprint(resp.read().decode())\n");
                return sb.toString();
            }
            case "JavaScript - XHR": {
                sb.append("const xhr = new XMLHttpRequest();\nxhr.open(").append(pq(m)).append(", ").append(pq(url)).append(");\n");
                for (String[] h : hs) sb.append("xhr.setRequestHeader(").append(pq(h[0])).append(", ").append(pq(h[1])).append(");\n");
                sb.append("xhr.onload = () => console.log(xhr.status, xhr.responseText);\nxhr.send(")
                  .append(body.isEmpty() ? "null" : pq(body)).append(");\n");
                return sb.toString();
            }
            case "JavaScript - jQuery": {
                sb.append("$.ajax({\n  url: ").append(pq(url)).append(",\n  method: ").append(pq(m)).append(",\n  headers: {\n");
                for (String[] h : hs) sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                sb.append("  }");
                if (!body.isEmpty()) sb.append(",\n  data: ").append(pq(body));
                sb.append("\n}).done((d, s, x) => console.log(x.status, d));\n");
                return sb.toString();
            }
            case "Node - Axios": {
                sb.append("const axios = require('axios');\naxios({\n  method: ").append(pq(m.toLowerCase(Locale.ROOT)))
                  .append(",\n  url: ").append(pq(url)).append(",\n  headers: {\n");
                for (String[] h : hs) sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                sb.append("  }");
                if (!body.isEmpty()) sb.append(",\n  data: ").append(pq(body));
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
                if (!body.isEmpty()) sb.append("req.write(").append(pq(body)).append(");\n");
                sb.append("req.end();\n");
                return sb.toString();
            }
            case "Node - Request": {
                sb.append("const request = require('request');\nrequest({\n  method: ").append(pq(m))
                  .append(",\n  url: ").append(pq(url)).append(",\n  headers: {\n");
                for (String[] h : hs) sb.append("    ").append(pq(h[0])).append(": ").append(pq(h[1])).append(",\n");
                sb.append("  }");
                if (!body.isEmpty()) sb.append(",\n  body: ").append(pq(body));
                sb.append("\n}, (e, r, b) => console.log(r.statusCode, b));\n");
                return sb.toString();
            }
            case "Node - Unirest": {
                sb.append("const unirest = require('unirest');\nunirest(").append(pq(m)).append(", ").append(pq(url)).append(")\n");
                for (String[] h : hs) sb.append("  .header(").append(pq(h[0])).append(", ").append(pq(h[1])).append(")\n");
                if (!body.isEmpty()) sb.append("  .send(").append(pq(body)).append(")\n");
                sb.append("  .end(r => console.log(r.status, r.body));\n");
                return sb.toString();
            }
            case "PHP - cURL": {
                sb.append("<?php\n$ch = curl_init(").append(sqPhp(url)).append(");\ncurl_setopt($ch, CURLOPT_CUSTOMREQUEST, ").append(sqPhp(m)).append(");\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\ncurl_setopt($ch, CURLOPT_HTTPHEADER, [\n");
                for (String[] h : hs) sb.append("  ").append(sqPhp(h[0] + ": " + h[1])).append(",\n");
                sb.append("]);\n");
                if (!body.isEmpty()) sb.append("curl_setopt($ch, CURLOPT_POSTFIELDS, ").append(sqPhp(body)).append(");\n");
                sb.append("echo curl_exec($ch);\n");
                return sb.toString();
            }
            case "PHP - Guzzle": {
                sb.append("<?php\n$client = new \\GuzzleHttp\\Client();\n$resp = $client->request(")
                  .append(sqPhp(m)).append(", ").append(sqPhp(url)).append(", [\n  'headers' => [\n");
                for (String[] h : hs) sb.append("    ").append(sqPhp(h[0])).append(" => ").append(sqPhp(h[1])).append(",\n");
                sb.append("  ]");
                if (!body.isEmpty()) sb.append(",\n  'body' => ").append(sqPhp(body));
                sb.append("\n]);\necho $resp->getBody();\n");
                return sb.toString();
            }
            case "Go - net/http": {
                sb.append("package main\n\nimport (\"fmt\";\"io\";\"net/http\";\"strings\")\nfunc main(){\nreq,_:=http.NewRequest(")
                  .append(pq(m)).append(", ").append(pq(url)).append(", ")
                  .append(body.isEmpty() ? "nil" : "strings.NewReader(" + pq(body) + ")").append(")\n");
                for (String[] h : hs) sb.append("req.Header.Set(").append(pq(h[0])).append(", ").append(pq(h[1])).append(")\n");
                sb.append("resp,_:=http.DefaultClient.Do(req)\nb,_:=io.ReadAll(resp.Body)\nfmt.Println(resp.Status,string(b))\n}\n");
                return sb.toString();
            }
            case "Rust - reqwest": {
                boolean stdM = m.matches("GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT");
                sb.append("let client = reqwest::Client::new();\nlet resp = client.request(")
                  .append(stdM ? "reqwest::Method::" + m
                               : "reqwest::Method::from_bytes(" + pq(m) + ".as_bytes()).unwrap()")
                  .append(", ").append(pq(url)).append(")\n");
                for (String[] h : hs) sb.append("    .header(").append(pq(h[0])).append(", ").append(pq(h[1])).append(")\n");
                if (!body.isEmpty()) sb.append("    .body(").append(pq(body)).append(")\n");
                sb.append("    .send().await?;\nprintln!(\"{}\", resp.status());\n");
                return sb.toString();
            }
            case "C# - HttpClient": {
                boolean stdCs = m.matches("GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE");
                sb.append("using var client = new HttpClient();\nvar req = new HttpRequestMessage(")
                  .append(stdCs ? "HttpMethod." + m.charAt(0) + m.substring(1).toLowerCase(Locale.ROOT)
                                : "new HttpMethod(" + pq(m) + ")")
                  .append(", ").append(pq(url)).append(");\n");
                for (String[] h : hs) sb.append("req.Headers.TryAddWithoutValidation(").append(pq(h[0])).append(", ").append(pq(h[1])).append(");\n");
                if (!body.isEmpty()) sb.append("req.Content = new StringContent(").append(pq(body)).append(");\n");
                sb.append("var resp = await client.SendAsync(req);\nConsole.WriteLine(await resp.Content.ReadAsStringAsync());\n");
                return sb.toString();
            }
            case "Swift - URLSession": {
                sb.append("var req = URLRequest(url: URL(string: ").append(pqSwift(url)).append(")!)\nreq.httpMethod = ").append(pqSwift(m)).append("\n");
                for (String[] h : hs) sb.append("req.setValue(").append(pqSwift(h[1])).append(", forHTTPHeaderField: ").append(pqSwift(h[0])).append(")\n");
                if (!body.isEmpty()) sb.append("req.httpBody = ").append(pqSwift(body)).append(".data(using: .utf8)\n");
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
                if (!body.isEmpty()) sb.append("req.body = ").append(pqRuby(body)).append("\n");
                sb.append("resp = Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == 'https') { |h| h.request(req) }\nputs resp.body\n");
                return sb.toString();
            }
            case "Dart - http": {
                boolean helper = m.matches("GET|POST|PUT|PATCH|DELETE|HEAD")
                        && !(body.length() > 0 && (m.equals("GET") || m.equals("HEAD")));
                sb.append("import 'package:http/http.dart' as http;\n");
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
                    if (!body.isEmpty()) sb.append("req.body = ").append(pqDollar(body)).append(";\n");
                    sb.append("final resp = await http.Response.fromStream(await req.send());\nprint(resp.body);\n");
                }
                return sb.toString();
            }
            default: return curl(r);
        }
    }
    static String schemeOf(Record r) {
        if (r.scheme != null && (r.scheme.equals("https") || r.scheme.equals("http"))) return r.scheme;
        return r.url != null && r.url.startsWith("https://") ? "https" : "http";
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
    /** Mask sensitive keys in form-encoded and JSON-ish bodies. */
    public static String maskBodyText(String t) {
        if (t == null || t.isEmpty()) return t == null ? "" : t;
        // Cap regex work: oversized bodies are masked on the head only
        // and explicitly marked, never scanned whole.
        boolean truncated=false;
        if(t.length()>262144){t=t.substring(0,262144);truncated=true;}
        String low=t.toLowerCase(java.util.Locale.ROOT);
        boolean maybeSensitive=low.contains("token")||low.contains("password")
            ||low.contains("passwd")||low.contains("secret")||low.contains("api")
            ||low.contains("credential")||low.contains("session")
            ||low.contains("authorization")||low.contains("auth")
            ||low.contains("jwt")||low.contains("otp")||low.contains("cookie")
            ||low.contains("bearer")||low.contains("csrf")||low.contains("xsrf")
            ||low.contains("sid")||low.contains("ticket")||low.contains("code")
            ||low.contains("key")||low.contains("sign")||low.contains("cvv");
        if(!maybeSensitive)return truncated?t+"\n...[脱敏截断]":t;
        String out = t;
        // Decode unicode escapes first so escaped keys cannot evade masking.
        if(out.contains("\\u")){
            java.util.regex.Matcher um=java.util.regex.Pattern.compile("\\\\u([0-9a-fA-F]{4})").matcher(out);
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
        // JSON: "key":"value" / "key":123
        out = java.util.regex.Pattern.compile(
            "(\"(?:[^\"]*(?:token|password|passwd|secret|api[_-]?key|credential|session|authorization|auth|jwt|otp|cvv|private[_-]?key|access[_-]?key|sign(?:ature)?|code|cookie|bearer|csrf|xsrf|sid|appkey|ticket)[^\"]*)\"\\s*:\\s*)\"(?:\\\\.|[^\"\\\\])*\"",
            java.util.regex.Pattern.CASE_INSENSITIVE).matcher(out).replaceAll("$1\"***\"");
        out = java.util.regex.Pattern.compile(
            "(\"(?:[^\"]*(?:token|password|passwd|secret|api[_-]?key|credential|session|authorization|auth|jwt|otp|cvv|private[_-]?key|access[_-]?key|sign(?:ature)?|code|cookie|bearer|csrf|xsrf|sid|appkey|ticket)[^\"]*)\"\\s*:\\s*)(-?[0-9][0-9.]*)",
            java.util.regex.Pattern.CASE_INSENSITIVE).matcher(out).replaceAll("$1\"***\"");
        // JSON nested object/array/bool under a sensitive key
        out = java.util.regex.Pattern.compile(
            "(\"(?:[^\"]*(?:token|password|passwd|secret|api[_-]?key|credential|session|authorization|auth|jwt|cookie|bearer|csrf|sid)[^\"]*)\"\\s*:\\s*)\\{[^{}]*(?:\\{[^{}]*\\}[^{}]*)*\\}",
            java.util.regex.Pattern.CASE_INSENSITIVE).matcher(out).replaceAll("$1\"{***}\"");
        out = java.util.regex.Pattern.compile(
            "(\"(?:[^\"]*(?:token|password|passwd|secret|api[_-]?key|credential|session|authorization|auth|jwt|cookie|bearer|csrf|sid)[^\"]*)\"\\s*:\\s*)\\[[^\\[\\]]*\\]",
            java.util.regex.Pattern.CASE_INSENSITIVE).matcher(out).replaceAll("$1\"[***]\"");
        // XML: <password>...</password> etc.
        out = java.util.regex.Pattern.compile(
            "(<([A-Za-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|credential|session|authorization|auth|jwt|otp|cookie|bearer|csrf|sid)[A-Za-z0-9_.-]*)[^>]*>)[^<]*(</\\2>)",
            java.util.regex.Pattern.CASE_INSENSITIVE).matcher(out).replaceAll("$1***$3");
        // XML attributes: password="x" / token='x'
        out = java.util.regex.Pattern.compile(
            "([A-Za-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|credential|session|authorization|auth|jwt|otp|cookie|bearer|csrf|sid)[A-Za-z0-9_.-]*\\s*=\\s*)\"[^\"]*\"",
            java.util.regex.Pattern.CASE_INSENSITIVE).matcher(out).replaceAll("$1\"***\"");
        out = java.util.regex.Pattern.compile(
            "([A-Za-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|credential|session|authorization|auth|jwt|otp|cookie|bearer|csrf|sid)[A-Za-z0-9_.-]*\\s*=\\s*)'[^']*'",
            java.util.regex.Pattern.CASE_INSENSITIVE).matcher(out).replaceAll("$1'***'");
        // multipart: name="password" blank-line value
        out = java.util.regex.Pattern.compile(
            "(name=\"[^\"]*(?:token|password|passwd|secret|api[_-]?key|credential|session|auth|jwt|otp|cookie|csrf|sid)[^\"]*\"[^\\r\\n]*(?:\\r?\\n[^\\r\\n]*)*?\\r?\\n\\r?\\n)(?:(?!--)[\\s\\S])*?(?=\\r?\\n--|$)",
            java.util.regex.Pattern.CASE_INSENSITIVE).matcher(out).replaceAll("$1***");
        return truncated?out+"\n...[脱敏截断]":out;
    }
    static String safeMethod(String m) {
        String up = m == null ? "GET" : m.trim().toUpperCase(Locale.ROOT);
        if (up.equals("CONNECT")) return "GET"; // tunnel record: generate the inner https GET
        return up.matches("[A-Z][A-Z0-9_-]{0,19}") ? up : "GET";
    }
    private static String headersJson(List<String[]> hs, boolean mask) {
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        for (String[] h : hs) {
            if (!first) sb.append(',');
            first = false;
            String v = maskHeaderValue(h[0], h[1], mask);
            sb.append("{\"name\":").append(q(h[0])).append(",\"value\":").append(q(v)).append('}');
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
                || n.equals("x-key") || n.equals("x-sign") || n.contains("subscription-key")
                || n.equals("x-cookie") || n.equals("cookie2") || n.equals("set-cookie2")
                || n.contains("device-id") || n.contains("deviceid");
    }
    public static String maskHeaderValue(String name, String value, boolean mask) {
        if (!mask) return value;
        if (isSensitiveHeader(name)) return "***";
        String n = name == null ? "" : name.trim().toLowerCase(Locale.ROOT);
        if (n.equals("location") || n.equals("referer") || n.equals("referrer")
                || n.equals("content-location") || n.equals("link") || n.equals("refresh"))
            return maskUrl(value, true);
        return value;
    }
    public static boolean isSensitiveQueryParam(String name) {
        if (name == null) return false;
        String n = urlDecode(name).trim().toLowerCase(Locale.ROOT);
        return n.equals("auth") || n.equals("key") || n.equals("pwd") || n.equals("sig")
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
                || n.contains("email") || n.contains("idcard") || n.contains("openid");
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
            }
        }
        out = java.util.regex.Pattern.compile(
            "(?i)(/(?:reset|verify|token|key|auth|invite|activate)/)[^/?#]+")
            .matcher(out).replaceAll("$1***");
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
        int qi = url.indexOf('?');
        if (qi >= 0) {
            boolean first = true;
            String qstr = url.substring(qi + 1);
            int fi2 = qstr.indexOf('#');
            if (fi2 >= 0) qstr = qstr.substring(0, fi2);
            for (String pair : qstr.split("&")) {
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
        for (String[] h : hs) if (h[0].equalsIgnoreCase(name)) return h[1];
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

    private static String sq(String s) { return "'" + s.replace("'", "'\\''") + "'"; }
    /** Double-quoted with $ escaped (Dart interpolation). */
    private static String pqDollar(String s) { return pq(s).replace("$", "\\$"); }
    /** Ruby double-quoted: escape #{ } interpolation. */
    private static String pqRuby(String s) { return pq(s).replace("#{", "\\#{"); }
    /** Swift double-quoted: escape \( interpolation. */
    private static String pqSwift(String s) { return pq(s).replace("\\(", "\\\\("); }
    /** PHP single-quoted: only \\ and \' are escapes, no interpolation. */
    private static String sqPhp(String s) {
        return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'";
    }
    private static String pq(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\r", "\\r").replace("\n", "\\n") + "\"";
    }
}
