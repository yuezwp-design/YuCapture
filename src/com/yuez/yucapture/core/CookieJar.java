package com.yuez.yucapture.core;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.util.*;

/** Per-host API cookie jar. Serialized lines, never sent cross-domain. */
public final class CookieJar {
    static final class C {
        String domain, path, name, value; boolean secure, hostOnly; long expiry;
    }
    private final List<C> cookies = new ArrayList<>();

    public static CookieJar parse(String s) {
        CookieJar j = new CookieJar();
        if (s == null) return j;
        for (String line : s.split("\n")) {
            String[] p = line.split("\t", -1);
            if (p.length != 8) continue;
            try {
                C c = new C();
                c.domain = dec(p[0]); c.path = dec(p[1]); c.secure = "1".equals(p[2]);
                c.hostOnly = "1".equals(p[3]); c.expiry = Long.parseLong(p[4]);
                c.name = dec(p[5]); c.value = dec(p[6]);
                // p[7] reserved
                if (!c.domain.isEmpty() && !c.name.isEmpty()) j.cookies.add(c);
            } catch (Exception ignored) {}
        }
        return j;
    }
    public String serialize() {
        StringBuilder sb = new StringBuilder();
        for (C c : cookies) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(enc(c.domain)).append('\t').append(enc(c.path)).append('\t')
              .append(c.secure ? 1 : 0).append('\t').append(c.hostOnly ? 1 : 0).append('\t')
              .append(c.expiry).append('\t').append(enc(c.name)).append('\t')
              .append(enc(c.value)).append('\t').append('0');
        }
        return sb.toString();
    }
    private static String enc(String s) {
        try { return URLEncoder.encode(s == null ? "" : s, "UTF-8"); }
        catch (Exception e) { return ""; }
    }
    private static String dec(String s) {
        try { return URLDecoder.decode(s, "UTF-8"); } catch (Exception e) { return s; }
    }
    static String hostOf(String url) {
        try { String h = new URI(url).getHost(); return h == null ? "" : h.toLowerCase(Locale.ROOT); }
        catch (Exception e) { return ""; }
    }
    static String pathOf(String url) {
        try { String p = new URI(url).getPath(); return p == null || p.isEmpty() ? "/" : p; }
        catch (Exception e) { return "/"; }
    }
    static boolean domainMatches(String host, String domain, boolean hostOnly) {
        if (host == null || domain == null) return false;
        host = host.toLowerCase(Locale.ROOT); domain = domain.toLowerCase(Locale.ROOT);
        if (host.equals(domain)) return true;
        return !hostOnly && host.endsWith("." + domain);
    }
    /** Merge one Set-Cookie from responseUrl. Returns true if changed. */
    public boolean addSetCookie(String responseUrl, String header, long nowMs) {
        if (header == null) return false;
        String host = hostOf(responseUrl);
        if (host.isEmpty()) return false;
        String[] parts = header.split(";");
        int eq = parts[0].indexOf('=');
        if (eq <= 0) return false;
        C c = new C();
        c.name = parts[0].substring(0, eq).trim();
        c.value = parts[0].substring(eq + 1).trim();
        if (c.name.isEmpty() || c.name.indexOf('\r') >= 0 || c.name.indexOf('\n') >= 0
                || c.value.indexOf('\r') >= 0 || c.value.indexOf('\n') >= 0) return false;
        c.domain = host; c.hostOnly = true; c.path = defaultPath(pathOf(responseUrl));
        c.expiry = 0;
        for (int i = 1; i < parts.length; i++) {
            String a = parts[i].trim(); int e = a.indexOf('=');
            String k = (e >= 0 ? a.substring(0, e) : a).trim().toLowerCase(Locale.ROOT);
            String v = e >= 0 ? a.substring(e + 1).trim() : "";
            if (k.equals("domain") && !v.isEmpty()) {
                String d = v.startsWith(".") ? v.substring(1) : v;
                d = d.toLowerCase(Locale.ROOT);
                // Reject Domain that is not host or a parent of host (cross-site plant).
                if (!host.equals(d) && !host.endsWith("." + d)) return false;
                if (!d.contains(".")) return false;
                c.domain = d; c.hostOnly = false;
            } else if (k.equals("path") && v.startsWith("/")) c.path = v;
            else if (k.equals("secure")) c.secure = true;
            else if (k.equals("max-age")) {
                try { long sec = Long.parseLong(v); c.expiry = sec <= 0 ? 1 : nowMs + sec * 1000L; }
                catch (Exception ignored) {}
            } else if (k.equals("expires") && c.expiry == 0) {
                try { c.expiry = java.time.ZonedDateTime.parse(v,
                        java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli(); }
                catch (Exception ignored) {}
            }
        }
        // replace same domain/path/name only; other hosts untouched
        cookies.removeIf(o -> o.domain.equals(c.domain) && o.path.equals(c.path) && o.name.equals(c.name));
        if (c.expiry == 1 || (c.expiry > 0 && c.expiry <= nowMs)) return true; // deletion
        if (cookies.size() >= 500) cookies.remove(0);
        cookies.add(c);
        return true;
    }
    static String defaultPath(String p) {
        if (p == null || !p.startsWith("/")) return "/";
        int last = p.lastIndexOf('/');
        return last <= 0 ? "/" : p.substring(0, last);
    }
    static boolean pathMatches(String req, String cookiePath) {
        if (req.equals(cookiePath)) return true;
        if (!req.startsWith(cookiePath)) return false;
        return cookiePath.endsWith("/") || req.charAt(cookiePath.length()) == '/';
    }
    /** Cookie header value for url, or "" — expired/secure/path/domain filtered. */
    public String headerFor(String url, long nowMs) {
        String host = hostOf(url), path = pathOf(url);
        boolean https = url != null && (url.startsWith("https://") || url.startsWith("wss://"));
        if (host.isEmpty()) return "";
        List<C> hit = new ArrayList<>();
        for (C c : cookies) {
            if (c.expiry > 0 && c.expiry <= nowMs) continue;
            if (c.secure && !https) continue;
            if (!domainMatches(host, c.domain, c.hostOnly)) continue;
            if (!pathMatches(path, c.path)) continue;
            hit.add(c);
        }
        hit.sort((a, b) -> b.path.length() - a.path.length());
        StringBuilder sb = new StringBuilder();
        for (C c : hit) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(c.name).append('=').append(c.value);
        }
        return sb.toString();
    }
    /** Manual edit for one host: replace that host's hostOnly cookies only. */
    public void setManualForHost(String host, String pairs) {
        if (host == null || host.isEmpty()) return;
        host = host.toLowerCase(Locale.ROOT);
        final String h = host;
        cookies.removeIf(c -> c.hostOnly && c.domain.equals(h));
        if (pairs == null) return;
        for (String pair : pairs.split(";")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) continue;
            C c = new C(); c.domain = h; c.hostOnly = true; c.path = "/";
            c.name = pair.substring(0, eq).trim(); c.value = pair.substring(eq + 1).trim();
            if (!c.name.isEmpty()) cookies.add(c);
        }
    }
    public String manualForHost(String host) {
        if (host == null) return "";
        StringBuilder sb = new StringBuilder();
        for (C c : cookies) if (c.hostOnly && c.domain.equalsIgnoreCase(host)) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(c.name).append('=').append(c.value);
        }
        return sb.toString();
    }
    public int size() { return cookies.size(); }
}
