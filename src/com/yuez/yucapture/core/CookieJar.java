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

    /** Multi-label public suffixes a Domain attribute must never
     *  name: common ccTLD second levels plus PSL private-section
     *  hosting platforms where each subdomain is a different tenant. */
    private static final String[] PUBLIC_SUFFIXES = {
        "co.uk","org.uk","ac.uk","gov.uk","com.cn","net.cn","org.cn",
        "gov.cn","edu.cn","com.au","net.au","org.au","co.jp","or.jp",
        "co.kr","com.tw","com.hk","com.sg","co.in","com.br","com.mx",
        "co.nz","co.za","com.ar","com.co","com.pl","com.tr","com.vn",
        "com.ph","com.my","com.pk","com.bd","com.np","co.id","com.ng",
        "com.eg","com.sa","com.ua","com.pe","com.ve","com.cl","co.il",
        "com.kw","com.qa","com.bh","com.om",
        // PSL private: code / app hosting tenants
        "github.io","gitlab.io","bitbucket.io","sourceforge.io",
        "appspot.com","firebaseapp.com","web.app","herokuapp.com",
        "netlify.app","netlify.com","vercel.app","vercel.dev","now.sh",
        "pages.dev","workers.dev","azurewebsites.net","cloudapp.net",
        "s3.amazonaws.com","blogspot.com","wordpress.com","tumblr.com",
        "gitbook.io","readthedocs.io","surge.sh","glitch.me","repl.co",
        "replit.dev","deno.dev","fly.dev","railway.app","onrender.com",
        "streamlit.app","hf.space","ngrok.io","ngrok-free.app",
        "trycloudflare.com","duckdns.org","dyndns.org","js.org",
        "webflow.io","bubbleapps.io","shinyapps.io","pythonanywhere.com",
        "alwaysdata.net","altervista.org","weebly.com","wixsite.com",
        "myshopify.com","atlassian.net","notion.site","supabase.co",
        "githubusercontent.com","gitlab.io","framer.website",
        "zendesk.com","freshdesk.com","squarespace.com","ghost.io",
        "typepad.com","livejournal.com","hatenablog.com","fc2.com",
        "hatenadiary.org","pixnet.net","r29.rakuten.ne.jp"};

    static boolean isPublicSuffix(String d) {
        if (d == null) return false;
        for (String ps : PUBLIC_SUFFIXES) if (d.equals(ps)) return true;
        return false;
    }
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
                if (c.domain.startsWith(".")) c.domain = c.domain.substring(1);
                c.domain = c.domain.toLowerCase(Locale.ROOT);
                // Trailing-dot FQDN is the same host; kept, it never
                // matched headerFor's host and the cookie vanished.
                if (c.domain.length() > 1 && c.domain.endsWith("."))
                    c.domain = c.domain.substring(0, c.domain.length() - 1);
                if (c.path == null || !c.path.startsWith("/")) c.path = "/";
                if (c.expiry < 0) c.expiry = 0;
                if (!c.domain.isEmpty() && validCookieName(c.name)
                        && (c.value == null || (c.value.indexOf('\r') < 0
                            && c.value.indexOf('\n') < 0
                            && c.value.indexOf(';') < 0))
                        && c.domain.indexOf('\r') < 0
                        && c.domain.indexOf('\n') < 0
                        && c.domain.indexOf(' ') < 0
                        && c.domain.indexOf(';') < 0
                        // A jar persisted before the private-suffix
                        // guard may hold a planted Domain=github.io
                        // cookie; do not resurrect it on restore.
                        && (c.hostOnly || !isPublicSuffix(c.domain))
                        && j.cookies.size() < 500) {
                    if (c.value == null) c.value = "";
                    j.cookies.add(c);
                }
            } catch (Exception ignored) {}
        }
        return j;
    }
    /** RFC 6265 cookie-name is a token: ";"/"="/space in a restored
     *  name would inject extra cookies into the Cookie header. */
    static boolean hasControl(String s) {
        if (s == null) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7f) return true;
        }
        return false;
    }
    static boolean validCookieName(String n) {
        if (n == null || n.isEmpty()) return false;
        for (int i = 0; i < n.length(); i++) {
            char c = n.charAt(i);
            if (c <= ' ' || c >= 0x7f || "()<>@,;:\\\"/[]?={}".indexOf(c) >= 0)
                return false;
        }
        return true;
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
        if (host.length() > 1 && host.endsWith("."))
            host = host.substring(0, host.length() - 1);
        if (domain.length() > 1 && domain.endsWith("."))
            domain = domain.substring(0, domain.length() - 1);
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
        if (!validCookieName(c.name) || hasControl(c.value)) return false;
        if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        c.domain = host; c.hostOnly = true; c.path = defaultPath(pathOf(responseUrl));
        c.expiry = 0;
        for (int i = 1; i < parts.length; i++) {
            String a = parts[i].trim(); int e = a.indexOf('=');
            String k = (e >= 0 ? a.substring(0, e) : a).trim().toLowerCase(Locale.ROOT);
            String v = e >= 0 ? a.substring(e + 1).trim() : "";
            if (k.equals("domain") && !v.isEmpty()) {
                String d = v.startsWith(".") ? v.substring(1) : v;
                d = d.toLowerCase(Locale.ROOT);
                if (d.endsWith(".")) d = d.substring(0, d.length() - 1);
                // Reject Domain that is not host or a parent of host (cross-site plant).
                if (!host.equals(d) && !host.endsWith("." + d)) return false;
                // IP-literal hosts have no parent domain: Domain=0.0.1
                // from 127.0.0.1 was then sent to 10.0.0.1.
                if (!host.equals(d) && host.matches("[0-9.]+")) return false;
                if (!d.contains(".")) return false;
                // Public-suffix plant: Domain=co.uk / com.cn would be
                // sent to every site under it. Common multi-label
                // suffixes rejected (full PSL is too big to bundle),
                // including PSL private-section platform suffixes
                // (github.io & friends): one tenant must not plant a
                // cookie for every other tenant (vc855 H2).
                if (isPublicSuffix(d)) return false;
                c.domain = d; c.hostOnly = false;
            } else if (k.equals("path") && v.startsWith("/")) c.path = v;
            else if (k.equals("secure")) c.secure = true;
            else if (k.equals("max-age")) {
                try {
                    long sec = Long.parseLong(v);
                    // Cap at ~400 days: sec*1000 overflowed into the
                    // past, turning a long-lived cookie into a delete.
                    if (sec > 400L * 86400L) sec = 400L * 86400L;
                    c.expiry = sec <= 0 ? 1 : nowMs + sec * 1000L;
                } catch (Exception ex2) {
                    // Overflowed magnitudes are still a sign: a huge
                    // negative Max-Age is a delete, not a session cookie.
                    String t = v.trim();
                    if (t.startsWith("-")) c.expiry = 1;
                    else if (t.matches("[0-9]+"))
                        c.expiry = nowMs + 400L * 86400L * 1000L;
                }
            } else if (k.equals("expires") && c.expiry == 0) {
                long exp = parseExpires(v);
                // Epoch itself is a valid past expiry (delete), not
                // the session-cookie sentinel 0.
                if (exp >= 0) c.expiry = exp == 0 ? 1 : exp;
            }
        }
        // __Secure-/__Host- prefixes (RFC 6265bis): a plain-HTTP or
        // Domain-scoped response must not plant them.
        String lname = c.name.toLowerCase(Locale.ROOT);
        boolean httpsReq = responseUrl != null
                && responseUrl.regionMatches(true, 0, "https://", 0, 8);
        if (lname.startsWith("__secure-") && (!c.secure || !httpsReq)) return false;
        if (lname.startsWith("__host-")
                && (!c.secure || !httpsReq || !c.hostOnly || !"/".equals(c.path)))
            return false;
        boolean localHost = host.equals("localhost")
                || host.equals("127.0.0.1") || host.equals("::1");
        // A plain-HTTP response must not plant a Secure cookie for a
        // parent domain (cookie tossing into the HTTPS origin), nor
        // overwrite/delete an existing Secure cookie.
        if (!httpsReq && !localHost) {
            if (c.secure) return false;
            for (C o : cookies)
                if (o.secure && o.domain.equals(c.domain)
                        && o.path.equals(c.path) && o.name.equals(c.name))
                    return false;
        }
        // Replace same domain/path/name only; other hosts untouched.
        // A subdomain's Domain cookie must not overwrite or delete
        // the parent host's hostOnly cookie (cookie tossing into
        // the parent session, vc855 H3): the two coexist and
        // headerFor sends the hostOnly one first. The parent host
        // itself (host == domain) may still replace/delete its own.
        int before = cookies.size();
        final String setterHost = host;
        cookies.removeIf(o -> o.domain.equals(c.domain) && o.path.equals(c.path)
                && o.name.equals(c.name)
                && !(o.hostOnly && !setterHost.equals(c.domain)));
        if (c.expiry == 1 || (c.expiry > 0 && c.expiry <= nowMs))
            return cookies.size() != before; // deletion (no-op if protected/absent)
        if (cookies.size() >= 500) cookies.remove(0);
        cookies.add(c);
        return true;
    }
    /** Expires dates in the wild: RFC 1123, RFC 850 (21-Oct-15) and
     *  asctime. Unparsed past dates used to resurrect deleted cookies
     *  as session cookies. Returns -1 when unparseable. */
    static long parseExpires(String v) {
        if (v == null) return -1;
        String[] pats = {
            "EEE, dd MMM yyyy HH:mm:ss zzz",
            "EEEE, dd-MMM-yy HH:mm:ss zzz",
            "EEE MMM d HH:mm:ss yyyy",
            "EEE, dd-MMM-yyyy HH:mm:ss zzz"};
        for (String pat : pats) {
            try {
                java.text.SimpleDateFormat df =
                    new java.text.SimpleDateFormat(pat, Locale.US);
                df.setTimeZone(TimeZone.getTimeZone("GMT"));
                df.setLenient(false);
                return df.parse(v.trim()).getTime();
            } catch (Exception ignored) {}
        }
        return -1;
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
        boolean https = url != null && (url.regionMatches(true, 0, "https://", 0, 8)
                || url.regionMatches(true, 0, "wss://", 0, 6));
        // localhost is a secure context: Secure cookies planted from
        // http://localhost were never sent back to it.
        if (host.equals("localhost") || host.equals("127.0.0.1")
                || host.equals("::1")) https = true;
        if (host.isEmpty()) return "";
        List<C> hit = new ArrayList<>();
        for (C c : cookies) {
            if (c.expiry > 0 && c.expiry <= nowMs) continue;
            if (c.secure && !https) continue;
            if (!domainMatches(host, c.domain, c.hostOnly)) continue;
            if (!pathMatches(path, c.path)) continue;
            hit.add(c);
        }
        // Longer path first (RFC 6265); on a tie the hostOnly
        // cookie precedes a same-name Domain cookie a subdomain
        // tossed at the parent, so servers reading the first
        // occurrence get the parent host's own value (H3).
        hit.sort((a, b) -> {
            int d = b.path.length() - a.path.length();
            if (d != 0) return d;
            if (a.hostOnly != b.hostOnly) return a.hostOnly ? -1 : 1;
            return 0;
        });
        StringBuilder sb = new StringBuilder();
        for (C c : hit) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(c.name).append('=').append(c.value);
        }
        return sb.toString();
    }
    private static String normalizeManualHost(String host) {
        if (host == null) return "";
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.length() > 1 && h.endsWith("."))
            h = h.substring(0, h.length() - 1);
        return h;
    }
    /** Manual edit for one host: replace that host's hostOnly cookies
     *  only. The editor shows name=value pairs, so an unchanged
     *  round-trip must not downgrade a Set-Cookie cookie: a pair
     *  whose name matches an existing hostOnly cookie (in order,
     *  so same-name different-Path duplicates pair up correctly)
     *  updates only its value and keeps Path/Secure/expiry.
     *  Removing a line deletes that cookie; a brand-new name is
     *  created as a plain hostOnly path=/ session cookie. */
    public void setManualForHost(String host, String pairs) {
        String h = normalizeManualHost(host);
        if (h.isEmpty()) return;
        List<C> existing = new ArrayList<>();
        for (C c : cookies) if (c.hostOnly && c.domain.equals(h)) existing.add(c);
        Set<C> kept = Collections.newSetFromMap(new IdentityHashMap<C, Boolean>());
        List<C> created = new ArrayList<>();
        Map<String, C> createdByName = new HashMap<>();
        if (pairs != null) for (String pair : pairs.split(";")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) continue;
            String name = pair.substring(0, eq).trim();
            String value = pair.substring(eq + 1).trim();
            // Manual pairs go straight into a Cookie header: CR/LF in
            // name/value would be header injection on send.
            if (!validCookieName(name) || hasControl(value)) continue;
            C match = null;
            for (C e : existing)
                if (!kept.contains(e) && e.name.equals(name)) { match = e; break; }
            if (match != null) {
                match.value = value;
                kept.add(match);
            } else if (createdByName.containsKey(name)) {
                createdByName.get(name).value = value;
            } else if (cookies.size() - (existing.size() - kept.size())
                    + created.size() < 500) {
                C c = new C(); c.domain = h; c.hostOnly = true; c.path = "/";
                c.name = name; c.value = value;
                created.add(c);
                createdByName.put(name, c);
            }
        }
        cookies.removeIf(c -> existing.contains(c) && !kept.contains(c));
        cookies.addAll(created);
    }
    public String manualForHost(String host) {
        String h = normalizeManualHost(host);
        if (h.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (C c : cookies) if (c.hostOnly && c.domain.equals(h)) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(c.name).append('=').append(c.value);
        }
        return sb.toString();
    }
    public int size() { return cookies.size(); }
}
