package com.yuez.yucapture.core;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/** Capture settings + in-memory records + history sessions on disk. */
public final class Store {
    /** Optional at-rest codec for collection authorization values.
     *  Production wires AndroidKeyStore AES-GCM via AppState; pure-Java
     *  tests may leave it unset. Encrypted values carry the enc1: prefix,
     *  legacy plaintext is read once and encrypted on the next save. */
    public interface SecretCodec {
        String encrypt(String plain);
        String decrypt(String stored);
    }
    public volatile SecretCodec secretCodec;
    String encodeAuthVal(String plain) {
        if (plain == null || plain.isEmpty()) return "";
        // Plaintext is always encrypted, even when it literally starts
        // with "enc1:" (a server-issued token can): the old prefix
        // shortcut stored it verbatim and load then treated it as
        // undecryptable cipher, locking the credential forever.
        // Locked cipher text is written back verbatim by the caller
        // via authValLocked, never through here.
        SecretCodec c = secretCodec;
        if (c == null) return plain;
        String enc = c.encrypt(plain);
        if (enc == null || enc.isEmpty())
            throw new IllegalStateException("authorization encryption failed");
        return enc;
    }
    String decodeAuthVal(String stored) {
        if (stored == null || stored.isEmpty()) return "";
        if (!stored.startsWith("enc1:")) return stored;
        SecretCodec c = secretCodec;
        if (c == null) return "";
        String plain = c.decrypt(stored);
        return plain == null ? "" : plain;
    }
    public static final class Settings {
        public int proxyPort = 9000;
        public boolean decrypt = true;          // 增强模式
        public boolean blockQuic = true;        // drop UDP/443 so apps fall back to TCP
        public boolean darkTheme = true;
        public boolean groupByDomain = false;
        public volatile String sslProfile = "全部拦截";   // or 全部绕行 / custom name
        // Settings collections are read on proxy/VPN threads while the UI
        // mutates them: copy-on-write lists and concurrent sets make every
        // iteration snapshot-safe (no ConcurrentModificationException, no
        // torn reads). Fields are volatile because loadSettings() replaces
        // the collection objects wholesale.
        public volatile List<String> sslAllow = new CopyOnWriteArrayList<>(Arrays.asList("*"));
        public volatile List<String> sslBypass = new CopyOnWriteArrayList<>();
        // 永不记录名单: matching hosts are forwarded raw and produce NO
        // record at all (unlike sslBypass 永不解密, which still records a
        // 直通 entry). Supports exact host and *.example.com patterns.
        public volatile List<String> neverRecord = new CopyOnWriteArrayList<>();
        public boolean highlightOn = false;
        // color -> {methods, codes, types} comma separated
        public Map<String, String[]> highlight = new LinkedHashMap<>();
        public volatile Set<String> selectedApps =
                Collections.newSetFromMap(new ConcurrentHashMap<String, Boolean>());
        public boolean captureAllApps = true;
        public boolean appsExcludeMode = false;
        public String sortField = "ID";
        public boolean upstreamOn=false;
        public String upstreamType="SOCKS5"; public String upstreamHost=""; public int upstreamPort=1080;
        public String upstreamUser=""; public String upstreamPass="";
        public boolean accessOn=false; public String accessToken=""; public String accessAllow="";
        public boolean reportOn=false; public String reportUrl="";
        public boolean reverseOn=false;
        // Reverse-proxy listeners, one per line: "18081>http://127.0.0.1:8080/base"
        public String reverseRules="";
        public boolean sortReverse = true;
        public float displayScale = 1.0f;
        public boolean autoCapture = false;
        public boolean localOnly = false;
        public boolean maskData = true;
        public boolean previewCompact = false;   // 预览模式: compact rows
        public String accentName = "橙色";        // 强调色
        public boolean tableMode = true;          // 表格模式 for kv detail
        public boolean debugLogOn = false;        // 调试日志
        public boolean swipeDelete = true;        // 滑动删除记录
        public boolean codeColor = true;          // 代码配色(JSON 着色)
        public boolean urlHint = true;            // URL 输入提示
        public boolean pipOn = true;             // 画中画(抓包时切后台小窗)
        public boolean rawMode = false;
        public String hiddenDetailTabs = "";           // HTTP 报文模式(详情默认原始报文)
        public int maxRecords = 5000;             // 记录上限(超出删最旧非收藏)
        public String mcpToken = "";              // MCP Bearer token (empty=loopback only, no auth)
        public boolean mcpLan = false;            // MCP listen on LAN (requires token)
        public int historyCacheDays = 30;         // 历史缓存: 3/7/30 days, 0=forever
        public boolean mcpHttps = false;
        public volatile String mcpDisabledTools = ""; // csv of disabled MCP tool names          // MCP HTTPS (server cert in SSL证书-服务端)
        public volatile String hostsText = "";        // Hosts 映射: 每行 IP 域名 (ProxyPin 参考)
        // 屏蔽管理 (independent block page): master switch + per-type
        // switches + domain list + custom extensions. Enforced in Proxy
        // request stage (type/ext/domain) and CONNECT/TLS stage (domain).
        public volatile boolean blockOn=false;
        public volatile boolean blockCss=false, blockJs=false, blockImage=false,
                blockFont=false, blockMedia=false;
        public volatile String blockDomains="";  // 每行域名或 *.域名
        public volatile String blockExts="";     // 自定义扩展名, 逗号/换行分隔, 可带点
        public volatile String blockMode="403";  // 403 / empty / disconnect
        public volatile long blockHits=0;
        private transient String blockCacheKey;
        private transient java.util.List<String> blockCache;
        /** Parsed block domains, cached per text value: split+normalize
         *  per request made a large block list a per-request tax (same
         *  fix hostsResolve already had). Local capture of the text so a
         *  concurrent edit cannot key the cache to the wrong list. */
        /** Normalize one block-domain entry, or null when it can never
         *  match. Common pasted forms used to be saved verbatim and
         *  silently never hit: *example.com, example.com#frag,
         *  "# comment", [::1], *.example.com., .example.com. */
        static String normalizeBlockDomain(String raw){
            if(raw==null)return null;
            String d=raw.trim().toLowerCase(Locale.ROOT);
            int hash=d.indexOf('#'); if(hash>=0)d=d.substring(0,hash).trim();
            if(d.isEmpty())return null;
            if(d.equals("*"))return "*";
            if(d.startsWith("http://"))d=d.substring(7);
            else if(d.startsWith("https://"))d=d.substring(8);
            int sl=d.indexOf('/'); if(sl>=0)d=d.substring(0,sl);
            int q=d.indexOf('?'); if(q>=0)d=d.substring(0,q);
            int at=d.lastIndexOf('@'); if(at>=0)d=d.substring(at+1);
            if(d.startsWith("[")){
                int close=d.indexOf(']');
                if(close<0)return null;
                String inside=d.substring(1,close);
                String rest=d.substring(close+1);
                if(!rest.isEmpty()&&!rest.matches(":[0-9]+"))return null;
                // Bracketed entry must be a real IPv6 literal.
                if(!inside.contains(":")||!isIpLiteral(inside))return null;
                return inside;
            }
            int co=d.lastIndexOf(':');
            if(co>0&&d.indexOf(':')==co){
                // example.com:443 -> example.com; a non-numeric port
                // makes the whole entry unmatchable, drop it.
                if(!d.substring(co+1).matches("[0-9]+"))return null;
                d=d.substring(0,co);
            }else if(d.contains(":")){
                // Bare IPv6 literal entry.
                return isIpLiteral(d)?d:null;
            }
            if(d.startsWith("*")&&!d.startsWith("*."))d=d.substring(1);
            while(d.startsWith("."))d=d.substring(1);
            while(d.length()>1&&d.endsWith("."))d=d.substring(0,d.length()-1);
            String bare=d.startsWith("*.")?d.substring(2):d;
            if(bare.isEmpty()||bare.length()>253||bare.contains("..")
                    ||!bare.matches("[a-z0-9._-]+")
                    ||bare.startsWith(".")||bare.startsWith("-")
                    ||bare.endsWith(".")||bare.endsWith("-"))
                return null;
            return d;
        }
        private java.util.List<String> parsedBlockDomains(){
            String text=blockDomains;
            java.util.List<String> list=blockCache;
            if(list==null||!java.util.Objects.equals(text,blockCacheKey)){
                list=new java.util.ArrayList<>();
                if(text!=null)for(String line:text.split("[,;\\n]")){
                    String d=normalizeBlockDomain(line);
                    if(d!=null&&!list.contains(d))list.add(d);
                }
                blockCache=list;blockCacheKey=text;
            }
            return list;
        }
        /** Host in the same canonical form as block entries: lowercased,
         *  unbracketed, no trailing dot, no :port (single-colon form). */
        static String normalizeHostKey(String host){
            if(host==null)return "";
            String h=host.trim().toLowerCase(Locale.ROOT);
            if(h.startsWith("[")){
                int close=h.indexOf(']');
                if(close>0)h=h.substring(1,close);
            }else{
                int co=h.lastIndexOf(':');
                if(co>0&&h.indexOf(':')==co
                        &&h.substring(co+1).matches("[0-9]+"))
                    h=h.substring(0,co);
            }
            while(h.length()>1&&h.endsWith("."))h=h.substring(0,h.length()-1);
            return h;
        }
        /** Domain list hit (exact or parent-domain suffix, *.x = x + subs). */
        public boolean blockDomainHit(String host){
            if(!blockOn||host==null||host.isEmpty()||blockDomains==null)return false;
            String h=normalizeHostKey(host);
            if(h.isEmpty())return false;
            for(String d:parsedBlockDomains()){
                if(d.equals("*"))return true;
                if(d.startsWith("*.")){String b=d.substring(2);if(h.equals(b)||h.endsWith("."+b))return true;}
                else if(h.equals(d)||h.endsWith("."+d))return true;
            }
            return false;
        }
        static String urlExt(String url){
            if(url==null)return "";
            String u=url;
            int q=u.indexOf('?'); if(q>=0)u=u.substring(0,q);
            int f=u.indexOf('#'); if(f>=0)u=u.substring(0,f);
            int sl=u.lastIndexOf('/'); String last=sl>=0?u.substring(sl+1):u;
            // Path parameters: /style.css;v=2 is still CSS.
            int semi=last.indexOf(';'); if(semi>=0)last=last.substring(0,semi);
            int dot=last.lastIndexOf('.');
            if(dot<=0||dot==last.length()-1)return "";
            return last.substring(dot+1).toLowerCase(Locale.ROOT);
        }
        /** @return human reason (域名/CSS/JS/图片/字体/音视频/扩展名 .x) or null. */
        public String blockReason(String url,String host,String accept,String secFetchDest){
            if(!blockOn)return null;
            if(blockDomainHit(host))return "域名 "+host;
            String ext=urlExt(url);
            String dest=secFetchDest==null?"":secFetchDest.trim().toLowerCase(Locale.ROOT);
            String acc=accept==null?"":accept.toLowerCase(Locale.ROOT);
            if(blockCss&&(ext.equals("css")||dest.equals("style")))return "CSS";
            if(blockJs&&(ext.equals("js")||ext.equals("mjs")||dest.equals("script")))return "JS";
            if(blockImage&&(dest.equals("image")
                    ||java.util.Arrays.asList("png","jpg","jpeg","gif","webp","svg","ico","avif","bmp","tif","tiff").contains(ext)
                    ||(acc.startsWith("image/")&&!acc.contains("text/html"))))return "图片";
            if(blockFont&&(dest.equals("font")
                    ||java.util.Arrays.asList("woff","woff2","ttf","otf","eot").contains(ext)))return "字体";
            if(blockMedia&&(dest.equals("audio")||dest.equals("video")
                    ||java.util.Arrays.asList("mp4","webm","mov","mp3","wav","ogg","m4a","flac","aac").contains(ext)))return "音视频";
            if(blockExts!=null&&!ext.isEmpty()){
                String text=blockExts;
                java.util.Set<String> set=blockExtCache;
                if(set==null||!text.equals(blockExtCacheKey)){
                    set=new java.util.HashSet<>();
                    // "*.css;js" and ".css, js" are how users actually
                    // type these: split on ; too and strip *. / . prefix.
                    for(String e:text.split("[,;\\s]+")){
                        String x=e.trim().toLowerCase(Locale.ROOT);
                        int hash=x.indexOf('#'); if(hash>=0)x=x.substring(0,hash);
                        if(x.startsWith("*."))x=x.substring(2);
                        while(x.startsWith("."))x=x.substring(1);
                        // Only a plain extension can ever equal urlExt();
                        // junk entries are dropped, not saved as fake hits.
                        if(x.matches("[a-z0-9]+"))set.add(x);
                    }
                    blockExtCache=set;blockExtCacheKey=text;
                }
                if(set.contains(ext))return "扩展名 ."+ext;
            }
            return null;
        }
        private transient String blockExtCacheKey;
        private transient java.util.Set<String> blockExtCache;
        private transient String hostsCacheKey;
        private transient java.util.Map<String,String> hostsCache;
        public String hostsResolve(String host){
            if(hostsText==null||hostsText.isEmpty()||host==null)return null;
            String h=host.trim().toLowerCase(Locale.ROOT);
            if(h.endsWith("."))h=h.substring(0,h.length()-1);
            // Parse once per hostsText value: split() on every connection
            // made a large hosts file a per-connect tax. All aliases on a
            // line match (old code only checked the first name, so
            // "1.2.3.4 a.com b.com" silently never resolved b.com), an
            // inline # comment ends the line, and a non-IP first token
            // is skipped instead of being handed to the dialer.
            String text=hostsText;
            java.util.Map<String,String> map=hostsCache;
            if(map==null||!text.equals(hostsCacheKey)){
                map=new java.util.HashMap<>();
                for(String line:text.split("\n")){
                    String s=line.trim();
                    if(s.isEmpty()||s.startsWith("#"))continue;
                    String[] parts=s.split("\\s+");
                    if(parts.length<2||!isIpLiteral(parts[0]))continue;
                    for(int i=1;i<parts.length;i++){
                        if(parts[i].startsWith("#"))break;
                        String name=parts[i].toLowerCase(Locale.ROOT);
                        if(name.endsWith("."))name=name.substring(0,name.length()-1);
                        if(!name.isEmpty())map.putIfAbsent(name,parts[0]);
                    }
                }
                hostsCache=map;hostsCacheKey=text;
            }
            return map.get(h);
        }
        static boolean isIpLiteral(String s){
            if(s==null||s.isEmpty())return false;
            if(s.indexOf(':')>=0){ // IPv6 literal (zone id not supported)
                try{return java.net.InetAddress.getByName(s) instanceof java.net.Inet6Address;}
                catch(Exception e){return false;}
            }
            String[] o=s.split("\\.",-1);
            if(o.length!=4)return false;
            for(String part:o){
                if(part.isEmpty()||part.length()>3)return false;
                for(int i=0;i<part.length();i++)
                    if(!Character.isDigit(part.charAt(i)))return false;
                if(Integer.parseInt(part)>255)return false;
            }
            return true;
        }
        public volatile List<String> apiFolders = new CopyOnWriteArrayList<>();   // persisted collection folders
        // custom SSL profiles: name -> {mode(allow|bypass), domainsCsv}
        // Synchronized LinkedHashMap keeps creation order for the UI;
        // single get/put/remove are atomic, and every iteration site takes
        // a snapshot under synchronized(sslProfiles) (see AppState /
        // MainActivity) so UI iteration is safe against proxy-thread reads
        // and concurrent edits.
        public final Map<String,String[]> sslProfiles =
                Collections.synchronizedMap(new LinkedHashMap<String,String[]>());
        public Settings() {
            for (String c : new String[]{"红色", "黄色", "绿色", "蓝色", "青色", "划线"})
                highlight.put(c, new String[]{"", "", ""});
        }
        public boolean shouldDecrypt(String host) {
            if (!decrypt) return false;
            for (String p : sslBypass) if (match(p, host)) return false;
            if ("全部绕行".equals(sslProfile)) return false;
            String[] custom = sslProfiles.get(sslProfile);
            if (custom != null && custom.length >= 2 && custom[1] != null) {
                boolean hit = false;
                for (String p : custom[1].split("[,\\n]"))
                    if (!p.trim().isEmpty() && match(p, host)) hit = true;
                return "allow".equals(custom[0]) ? hit : !hit;
            }
            boolean anyAllow = false;
            for (String p : sslAllow) {
                if (p == null || p.trim().isEmpty()) continue;
                anyAllow = true;
                if (match(p, host)) return true;
            }
            // Empty (or blank-only, e.g. prefs round-trip of an empty
            // list as [""]) means decrypt everything, not nothing.
            return !anyAllow;
        }
        /** False when host hits the 永不记录名单 (forward raw, no record). */
        public boolean shouldRecord(String host) {
            if (host == null || host.isEmpty()) return true;
            for (String p : neverRecord)
                if (p != null && !p.trim().isEmpty() && match(p, host)) return false;
            return true;
        }
        static boolean match(String pattern, String host) {
            if (pattern == null || host == null) return false;
            pattern = pattern.trim().toLowerCase(Locale.ROOT);
            // [::1] / example.com:443 patterns and hosts are the same
            // host as ::1 / example.com; neither form matched before,
            // so an IPv6 or port-carrying entry silently never applied.
            if (!pattern.equals("*") && !pattern.startsWith("*."))
                pattern = normalizeHostKey(pattern);
            else {
                while (pattern.length() > 1 && pattern.endsWith("."))
                    pattern = pattern.substring(0, pattern.length() - 1);
                int co = pattern.lastIndexOf(':');
                if (co > 0 && pattern.substring(co + 1).matches("[0-9]+"))
                    pattern = pattern.substring(0, co);
                while (pattern.length() > 1 && pattern.endsWith("."))
                    pattern = pattern.substring(0, pattern.length() - 1);
            }
            // Trailing-dot FQDNs (CONNECT example.com.) are the same
            // host: blockDomainHit/hostsResolve already strip the dot,
            // but bypass/never-record/allow lists silently missed it,
            // so a listed host was decrypted/recorded anyway.
            host = normalizeHostKey(host);
            if (pattern.isEmpty() || host.isEmpty()) return false;
            if (pattern.equals("*") || pattern.equals(host)) return true;
            if (pattern.startsWith("*."))
                return host.equals(pattern.substring(2)) || host.endsWith(pattern.substring(1));
            return false;
        }
    }

    public interface Listener { void onChanged(); }

    public final Settings settings = new Settings();
    public final Rules rules = new Rules();
    public final List<Record> records = new SnapshotList();
    /** Records list: capture threads add constantly while UI/MCP iterate.
     *  CopyOnWriteArrayList copied the whole (up to 5000) array on EVERY
     *  add - the steady-state capture jank. This list is a synchronized
     *  ArrayList whose iterators/toArray snapshot under the lock, so adds
     *  are O(1) amortised and iteration stays CME-free. All accessors
     *  used in the app are synchronized on the list itself (cooperating
     *  with explicit synchronized(records) blocks). */
    static final class SnapshotList extends ArrayList<Record> {
        public synchronized boolean add(Record r){return super.add(r);}
        public synchronized void add(int i,Record r){super.add(i,r);}
        public synchronized boolean addAll(Collection<? extends Record> c){return super.addAll(c);}
        public synchronized boolean addAll(int i,Collection<? extends Record> c){return super.addAll(i,c);}
        public synchronized Record remove(int i){return super.remove(i);}
        public synchronized boolean remove(Object o){return super.remove(o);}
        public synchronized boolean removeAll(Collection<?> c){
            Set<Object> set=new HashSet<>(c);
            return super.removeIf(set::contains);
        }
        public synchronized boolean retainAll(Collection<?> c){
            Set<Object> set=new HashSet<>(c);
            return super.removeIf(r->!set.contains(r));
        }
        public synchronized boolean removeIf(java.util.function.Predicate<? super Record> f){return super.removeIf(f);}
        public synchronized void clear(){super.clear();}
        public synchronized Record set(int i,Record r){return super.set(i,r);}
        public synchronized Record get(int i){return super.get(i);}
        public synchronized int size(){return super.size();}
        public synchronized boolean isEmpty(){return super.isEmpty();}
        public synchronized boolean contains(Object o){return super.contains(o);}
        public synchronized int indexOf(Object o){return super.indexOf(o);}
        public synchronized int lastIndexOf(Object o){return super.lastIndexOf(o);}
        public synchronized Object[] toArray(){return super.toArray();}
        public synchronized <T> T[] toArray(T[] a){return super.toArray(a);}
        public Iterator<Record> iterator(){return snapshot().iterator();}
        public ListIterator<Record> listIterator(){return snapshot().listIterator();}
        public ListIterator<Record> listIterator(int i){return snapshot().listIterator(i);}
        public List<Record> subList(int a,int b){return snapshot().subList(a,b);}
        private synchronized List<Record> snapshot(){return new ArrayList<>(this);}
        public synchronized void sort(Comparator<? super Record> c){super.sort(c);}
    }
    // Concurrent set: proxy threads add/contains while the UI iterates it
    // on the SSL page — weakly-consistent iteration, no CME (the old
    // synchronizedSet still threw on unsynchronized UI iteration).
    public final Set<String> sessionBypass =
            Collections.newSetFromMap(new ConcurrentHashMap<String, Boolean>());
    private final AtomicLong nextId = new AtomicLong(1);
    private final List<Listener> listeners = new CopyOnWriteArrayList<>();
    public volatile long currentSessionId = 0;
    public volatile long sessionStart = 0;
    /** 暂停记录: while true, traffic keeps forwarding (TLS tunnels raw,
     *  HTTP forwards unrecorded, rules/breakpoints skipped) but no new
     *  records are created. Runtime-only: reset on each new session so a
     *  fresh capture never starts silently paused. Explicit user sends
     *  (resend / API compose via Sender) still record. */
    public volatile boolean recordPaused = false;
    /** Combined gate used by Proxy: paused OR 永不记录名单 hit => no record. */
    public boolean shouldRecord(String host) {
        return !recordPaused && settings.shouldRecord(host);
    }

    public void addListener(Listener l) {
        // Re-registering the same listener (activity recreate paths)
        // delivered every change twice and removeListener only
        // dropped one copy, leaking the other.
        if (l != null && !listeners.contains(l)) listeners.add(l);
    }
    public void removeListener(Listener l) { listeners.remove(l); }
    public void notifyChanged() { for (Listener l : listeners) l.onChanged(); }

    public Record newRecord() {
        Record r = new Record();
        r.id = nextId.getAndIncrement();
        r.sessionId = currentSessionId;
        return r;
    }
    /** Immediately trim to the configured cap (oldest non-favorites). */
    public int trimToCap() {
        int cap = settings.maxRecords, removed = 0;
        if (cap <= 0) return 0;
        int excess = records.size() - cap;
        if (excess > 0) {
            List<Record> victims = new ArrayList<>();
            for (Record x : records) {
                if (victims.size() >= excess) break;
                if (!x.favorite) victims.add(x);
            }
            records.removeAll(victims); removed = victims.size();
        }
        if (removed > 0) notifyChanged();
        return removed;
    }
    public void add(Record r) {
        records.add(r);
        int cap = settings.maxRecords;
        // Batch eviction: only trim when 256 over cap, so steady-state adds
        // don't rescan/copy the whole list on every record.
        if (cap > 0 && records.size() > cap + (cap >= 1000 ? 256 : 0)) {
            int excess = records.size() - cap;
            List<Record> victims = new ArrayList<>();
            for (Record x : records) {
                if (victims.size() >= excess) break;
                if (!x.favorite) victims.add(x);
            }
            if (!victims.isEmpty()) records.removeAll(victims);
        }
        // Total retained-body budget (~256MB): evict oldest non-favorites
        // even under the count cap so big bodies cannot OOM the process.
        if ((r.id & 63) == 0) {
            long bytes = 0;
            for (Record x : records) bytes += (x.reqBody==null?0:x.reqBody.length) + (x.respBody==null?0:x.respBody.length);
            if (bytes > 256L * 1024 * 1024) {
                List<Record> victims = new ArrayList<>();
                for (Record x : records) {
                    if (bytes <= 256L * 1024 * 1024) break;
                    if (!x.favorite) {
                        victims.add(x);
                        bytes -= (x.reqBody==null?0:x.reqBody.length)
                               + (x.respBody==null?0:x.respBody.length);
                    }
                }
                if (!victims.isEmpty()) records.removeAll(victims);
            }
        }
        notifyChanged();
    }
    // ---- debug log ring buffer (调试日志, opt-in) ----
    public final List<String> debugLog = Collections.synchronizedList(new ArrayList<String>());
    public void log(String msg) {
        if (!settings.debugLogOn) return;
        String line = new java.text.SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT)
                .format(new Date()) + " " + msg;
        synchronized (debugLog) {
            debugLog.add(line);
            while (debugLog.size() > 500) debugLog.remove(0);
        }
    }
    // Tombstones: user-deleted records must not resurrect via session merge.
    public final java.util.Set<String> deletedKeys=java.util.Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<>());
    static String recordKey(Record r){return r.sessionId+":"+r.id;}
    /** Session decrypt-bypass hosts, capped: host churn (CDN edges,
     *  rotating subdomains) otherwise grows the set for the whole
     *  session. Past the cap new hosts simply retry decryption. */
    public void addSessionBypass(String host){
        // Canonical form on both sides: example.com. added after a cert
        // rejection must match the next CONNECT example.com (and vice
        // versa), or the pinned host retries MITM and fails every time.
        String h=Settings.normalizeHostKey(host);
        if(!h.isEmpty()&&sessionBypass.size()<1024)sessionBypass.add(h);
    }
    public boolean isSessionBypass(String host){
        String h=Settings.normalizeHostKey(host);
        return !h.isEmpty()&&sessionBypass.contains(h);
    }
    public void markDeleted(Record r){
        if(r==null||r.sessionId==0)return;
        // Tombstones are never otherwise evicted: clearing a 5000-record
        // session repeatedly grew this set without bound in a long-lived
        // process. Wholesale clear past 20k (a stale merge may then
        // resurrect a few long-deleted records; bounded memory wins).
        if(deletedKeys.size()>=20000)deletedKeys.clear();
        deletedKeys.add(recordKey(r));
    }
    public void unmarkDeleted(Record r){if(r!=null)deletedKeys.remove(recordKey(r));}
    public void markAllDeleted(){for(Record r:records)markDeleted(r);}
    public void clear() { markAllDeleted(); records.clear(); notifyChanged(); }

    public void beginSession() {
        currentSessionId = System.currentTimeMillis();
        sessionStart = currentSessionId;
        sessionBypass.clear();
        recordPaused = false;
    }

    // ---- history persistence (Java serialization, app-private dir) ----
    // File format v2: an int MAGIC_V2 is written first, then the same field
    // layout as v1 except strings use writeInt(byteLen)+UTF-8 bytes instead
    // of writeUTF (which throws past 64KB encoded). Readers distinguish the
    // formats from that first int: v1 favorites/api files start with a small
    // record count, v1 session files start with the high half of the
    // millisecond session id — neither can equal MAGIC_V2 in practice, so
    // old files stay readable and new files round-trip. (A hypothetical v1
    // file whose first int equals MAGIC_V2 would be misread as v2; that needs
    // ~1.4B records or a session id ~1.8e8 years in the future.)
    static final int MAGIC_V2 = 0x59435532; // "YCU2"
    // v3 = v2 layout + per-record tail (streamId, connectionId,
    // proxyProtocol, reqHeadSize, respHeadSize). Readers accept v1/v2/v3;
    // session/favorites writers emit v3. API-collection files stay v2.
    static final int MAGIC_V3 = 0x59435533; // "YCU3"
    // v4 = v3 layout + rewriteHits string tail. Readers accept v1-v4;
    // session/favorites writers emit v4. API-collection files stay v2.
    static final int MAGIC_V4 = 0x59435534; // "YCU4"
    // v5 = v4 layout + respTrailers + respBodyTruncated + respBodyTotal tail.
    static final int MAGIC_V5 = 0x59435535; // "YCU5"
    static final int MAGIC_V6 = 0x59435536; // "YCU6" cert extra tail
    static final int MAGIC_V7 = 0x59435537; // "YCU7" reqBodyTruncated tail
    static final int MAGIC_V8 = 0x59435538; // "YCU8" api collection + proxy
    static final int MAGIC_V9 = 0x59435539; // "YCU9" record read flag tail
    // API-collection-only v10: MAGIC_V9 is already the session/favorites
    // record format, so the collection bump must not reuse it. "YCUA"
    // (A=10) = v8 layout + per-item raw bodyBytes tail (int len, -1=null).
    // Written only when some item actually carries a binary body, so
    // text-only collections stay v8 and older builds can still read them;
    // a v10 file needs this build or newer.
    static final int MAGIC_API_V10 = 0x59435541; // "YCUA"
    private static final int MAX_STR_BYTES = 16 * 1024 * 1024;
    private static final int MAX_RECORDS_PER_FILE = 100000;
    private static final int MAX_HEADERS_PER_RECORD = 10000;

    interface IoWriter { void write(ObjectOutputStream o) throws IOException; }

    /** Atomic file write: serialize to a temp file in the same directory,
     *  fsync, then rename over the target, so a crash/kill mid-write can
     *  never leave a truncated target file. Temp name never ends in .bin,
     *  so listSessions ignores leftovers. */
    static void atomicWrite(File f, IoWriter w) throws IOException {
        File dir = f.getParentFile();
        if (dir != null && !dir.exists()) dir.mkdirs();
        File tmp = new File(dir, f.getName() + ".tmp-"
                + Thread.currentThread().getId() + "-" + System.nanoTime());
        boolean ok = false;
        try {
            FileOutputStream fos = new FileOutputStream(tmp);
            try (ObjectOutputStream o = new ObjectOutputStream(new BufferedOutputStream(fos))) {
                w.write(o);
                o.flush();
                fos.getFD().sync();
            }
            if (!tmp.renameTo(f)) {
                // Some filesystems refuse to rename over an existing file.
                if (f.exists() && !f.delete())
                    throw new IOException("cannot replace " + f.getName());
                if (!tmp.renameTo(f))
                    throw new IOException("rename failed for " + f.getName());
            }
            ok = true;
            // fsync the directory so the rename itself survives power loss.
            if (dir != null) {
                try (java.nio.channels.FileChannel ch =
                        java.nio.channels.FileChannel.open(dir.toPath(),
                            java.nio.file.StandardOpenOption.READ)) {
                    ch.force(true);
                } catch (Exception ignored) {}
            }
        } finally {
            if (!ok) tmp.delete();
        }
    }

    private static void checkCount(int n, int max, String what) throws IOException {
        if (n < 0 || n > max) throw new IOException("bad " + what + " count: " + n);
    }

    /** v2 string: writeInt(byteLen) + UTF-8 bytes (no 64KB writeUTF limit).
     *  Strings past MAX_STR_BYTES fail the whole save explicitly instead of
     *  silently truncating content the user believes was saved. */
    private static void writeStr(ObjectOutputStream o, String s) throws IOException {
        byte[] b = (s == null ? "" : s).getBytes(StandardCharsets.UTF_8);
        if (b.length > MAX_STR_BYTES)
            throw new IOException("string too long: " + b.length
                    + " > " + MAX_STR_BYTES);
        o.writeInt(b.length);
        if (b.length > 0) o.write(b);
    }
    private static String readStr(ObjectInputStream o, int version) throws IOException {
        if (version < 2) return o.readUTF(); // v1 file: modified UTF-8, <=64KB by construction
        int n = o.readInt();
        if (n < 0 || n > MAX_STR_BYTES) throw new IOException("bad string length: " + n);
        byte[] b = new byte[n];
        o.readFully(b);
        return new String(b, StandardCharsets.UTF_8);
    }

    public static final class SessionInfo {
        public long id; public int count; public long durationMs; public boolean starred;
        public String name="";
    }

    /** Snapshot current session now; returned runnable writes it later,
     *  immune to a new session starting before the write runs. */
    private static final Object SESSION_WRITE_LOCK = new Object();
    private static final java.util.Map<Long,Long> SESSION_WRITTEN_SEQ =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final java.util.concurrent.atomic.AtomicLong SESSION_SEQ =
            new java.util.concurrent.atomic.AtomicLong(0);
    /** Merge in-memory records with the on-disk session (evicted old
     *  records must survive a periodic save), then restore capture
     *  order: memory-first + disk-appended used to scramble the file
     *  to e.g. 3,1,2, and history/HAR read it back in that order.
     *  Ids are assigned at record creation within the session, so id
     *  order is capture order (reqStart breaks ties). Over the file
     *  cap the newest records win. */
    private static List<Record> mergeSessionRecords(List<Record> mine,
            List<Record> disk, java.util.Set<String> tomb) {
        List<Record> merged = new ArrayList<>(mine);
        java.util.Set<String> seenKeys = new java.util.HashSet<>();
        for (Record m : merged) seenKeys.add(recordKey(m));
        for (Record r : disk) {
            String k = recordKey(r);
            if (!seenKeys.contains(k) && !tomb.contains(k)) {
                merged.add(r); seenKeys.add(k);
            }
        }
        merged.sort((a, b) -> {
            int c = Long.compare(a.id, b.id);
            if (c != 0) return c;
            c = Long.compare(a.reqStart, b.reqStart);
            return c != 0 ? c : Long.compare(a.sessionId, b.sessionId);
        });
        if (merged.size() > MAX_RECORDS_PER_FILE)
            merged = new ArrayList<>(merged.subList(
                    merged.size() - MAX_RECORDS_PER_FILE, merged.size()));
        return merged;
    }
    public Runnable sessionSaver(File dir) {
        final long sid = currentSessionId;
        final long dur = System.currentTimeMillis() - sessionStart;
        final List<Record> mine = new ArrayList<>();
        for (Record r : records) if (r.sessionId == sid) mine.add(r.copy());
        final long seq = SESSION_SEQ.incrementAndGet();
        final java.util.Set<String> tomb=new java.util.HashSet<>(deletedKeys);
        return () -> {
            if (sid == 0 || DELETED_SESSIONS.contains(sid)) return;
            synchronized (SESSION_WRITE_LOCK) {
            if (mine.isEmpty()) {
                // Cleared session must not resurrect from the old file.
                if (SESSION_WRITTEN_SEQ.getOrDefault(sid, 0L) <= seq) {
                    new File(dir, "session-" + sid + ".bin").delete();
                    SESSION_WRITTEN_SEQ.put(sid, seq);
                }
                return;
            }
            if (SESSION_WRITTEN_SEQ.getOrDefault(sid, 0L) > seq) return;
            try {
                // Merge with on-disk session so evicted records are not lost
                // by a periodic save writing only the in-memory remainder.
                final List<Record> mergedFinal=
                    mergeSessionRecords(mine,loadSession(dir,sid),tomb);
                preserveCorruptBeforeOverwrite(new File(dir,"session-"+sid+".bin"));
                atomicWrite(new File(dir, "session-" + sid + ".bin"), o -> {
                    o.writeInt(MAGIC_V9);
                    o.writeLong(sid);
                    o.writeLong(dur);
                    o.writeInt(mergedFinal.size());
                    for (Record r : mergedFinal) writeRecord(o, r);
                });
                SESSION_WRITTEN_SEQ.put(sid, seq);
            } catch (Exception e) { log("会话保存失败: " + (e.getMessage()==null?e.getClass().getSimpleName():e.getMessage())); }
            }
        };
    }
    public void saveSession(File dir) { sessionSaver(dir).run(); }
    /** Async variant: caller passes a SHALLOW snapshot (cheap, UI-safe)
     *  plus the session id; the deep copy of every record body happens
     *  inside the returned runnable, which must run off the UI thread.
     *  sessionSaver() deep-copies on the calling thread - stopping
     *  capture / opening a detail with 5000 records froze the UI. */
    public Runnable asyncSessionSaver(File dir, long sid, List<Record> shallow) {
        final long dur = System.currentTimeMillis() - sessionStart;
        final List<Record> src = shallow == null ? new ArrayList<>() : shallow;
        final long seq = SESSION_SEQ.incrementAndGet();
        return () -> {
            if (sid == 0 || DELETED_SESSIONS.contains(sid)) return;
            List<Record> mine = new ArrayList<>();
            for (Record r : src) if (r != null && r.sessionId == sid) mine.add(r.copy());
            java.util.Set<String> tomb = new java.util.HashSet<>(deletedKeys);
            synchronized (SESSION_WRITE_LOCK) {
            if (mine.isEmpty()) {
                if (SESSION_WRITTEN_SEQ.getOrDefault(sid, 0L) <= seq) {
                    new File(dir, "session-" + sid + ".bin").delete();
                    SESSION_WRITTEN_SEQ.put(sid, seq);
                }
                return;
            }
            if (SESSION_WRITTEN_SEQ.getOrDefault(sid, 0L) > seq) return;
            try {
                final List<Record> mergedFinal =
                    mergeSessionRecords(mine, loadSession(dir, sid), tomb);
                preserveCorruptBeforeOverwrite(new File(dir, "session-" + sid + ".bin"));
                atomicWrite(new File(dir, "session-" + sid + ".bin"), o -> {
                    o.writeInt(MAGIC_V9);
                    o.writeLong(sid);
                    o.writeLong(dur);
                    o.writeInt(mergedFinal.size());
                    for (Record r : mergedFinal) writeRecord(o, r);
                });
                SESSION_WRITTEN_SEQ.put(sid, seq);
            } catch (Exception e) { log("会话保存失败: " + (e.getMessage()==null?e.getClass().getSimpleName():e.getMessage())); }
            }
        };
    }

    /** Read a session file header's id, detecting v2 (MAGIC_V2 + long) vs
     *  v1 (bare long: first int is its high half, second int its low half). */
    private static long readSessionId(ObjectInputStream o, int[] versionOut) throws IOException {
        int first = o.readInt();
        if (first == MAGIC_V2 || first == MAGIC_V3 || first == MAGIC_V4 || first == MAGIC_V5 || first == MAGIC_V6 || first == MAGIC_V7 || first == MAGIC_V9) {
            versionOut[0] = first == MAGIC_V9 ? 9 : first == MAGIC_V7 ? 7 : first == MAGIC_V6 ? 6 : first == MAGIC_V5 ? 5 : first == MAGIC_V4 ? 4 : first == MAGIC_V3 ? 3 : 2;
            return o.readLong();
        }
        versionOut[0] = 1;
        return ((long) first << 32) | (o.readInt() & 0xffffffffL);
    }

    public List<SessionInfo> listSessions(File dir) {
        List<SessionInfo> out = new ArrayList<>();
        File[] fs = dir.listFiles((d, n) -> n.startsWith("session-") && n.endsWith(".bin"));
        if (fs == null) return out;
        for (File f : fs) {
            try (ObjectInputStream o = new ObjectInputStream(new BufferedInputStream(new FileInputStream(f)))) {
                SessionInfo s = new SessionInfo();
                s.id = readSessionId(o, new int[1]);
                s.durationMs = o.readLong(); s.count = o.readInt();
                checkCount(s.count, MAX_RECORDS_PER_FILE, "session record");
                s.starred = new File(dir, "star-" + s.id).exists();
                try {
                    File nf = new File(dir, "name-" + s.id);
                    if (nf.exists() && nf.length() <= 65536) s.name = new String(
                        java.nio.file.Files.readAllBytes(nf.toPath()),
                        java.nio.charset.StandardCharsets.UTF_8).trim();
                } catch (Exception ignored) {}
                out.add(s);
            } catch (Exception ignored) {}
        }
        out.sort((a, b) -> Long.compare(b.id, a.id));
        return out;
    }

    /** Corrupt data file: keep a .bak copy instead of silently discarding. */
    static final java.util.Set<String> CORRUPT_FILES=
        Collections.newSetFromMap(new ConcurrentHashMap<String,Boolean>());
    static final Object FILE_WRITE_LOCK=new Object();
    static void backupCorrupt(File f){
        try{
            if(f.exists()&&f.length()>0){
                CORRUPT_FILES.add(f.getAbsolutePath());
                File bak=new File(f.getParentFile(),f.getName()+".bak-"+System.currentTimeMillis());
                if(!bak.exists())java.nio.file.Files.copy(f.toPath(),bak.toPath());
            }
        }catch(Exception ignored){}
    }
    /** Before overwriting a file that failed to load fully, preserve the
     *  original (with its unread tail) in a timestamped .bak, never delete it. */
    static void preserveCorruptBeforeOverwrite(File f){
        if(CORRUPT_FILES.remove(f.getAbsolutePath())){
            try{if(f.exists()&&f.length()>0){
                File bak=new File(f.getParentFile(),f.getName()+".bak-"+System.currentTimeMillis());
                if(!bak.exists())java.nio.file.Files.copy(f.toPath(),bak.toPath());
            }}catch(Exception ignored){}
        }
    }
    /** Identity key matching sameRecord() semantics. */
    static String favKey(Record r){
        return r.sessionId!=0 ? r.sessionId+":"+r.id
            : "0:"+r.id+":"+r.reqStart+":"+(r.url==null?"":r.url);
    }
    static boolean sameRecord(Record a,Record b){
        if(a.id!=b.id||a.sessionId!=b.sessionId)return false;
        if(a.sessionId!=0)return true;
        return a.reqStart==b.reqStart&&java.util.Objects.equals(a.url,b.url);
    }
    public List<Record> loadSession(File dir, long id) {
        List<Record> out = new ArrayList<>();
        File f = new File(dir, "session-" + id + ".bin");
        try (ObjectInputStream o = new ObjectInputStream(new BufferedInputStream(new FileInputStream(f)))) {
            int[] version = new int[1];
            readSessionId(o, version); o.readLong();
            int n = o.readInt();
            checkCount(n, MAX_RECORDS_PER_FILE, "session record");
            for (int i = 0; i < n; i++) out.add(readRecord(o, version[0]));
        } catch (Exception e) { backupCorrupt(f); }
        return out;
    }

    public void saveFavorites(File dir){saveFavorites(dir,(Record[])null);}
    /** Persist favorites, explicitly merging {@code explicit} records that may
     *  not be in the current list (e.g. favorited from a history session or
     *  the favorites page) so they are not lost on save. */
    public void saveFavorites(File dir,Record... explicit){synchronized(FILE_WRITE_LOCK){saveFavoritesLocked(dir,explicit);}}
    private void saveFavoritesLocked(File dir,Record... explicit){
        try{
            if(!dir.exists())dir.mkdirs();
            // Explicit records carry the caller's latest intent for
            // their key (e.g. un-favoriting a favorites-page copy).
            // It must win over the live current-session record AND
            // flip that live record: otherwise the live copy stayed
            // favorite=true and the next unrelated saveFavorites
            // merged it back in, resurrecting the removed favorite.
            // Last explicit entry per key wins.
            java.util.Map<String,Boolean> explicitState=new java.util.LinkedHashMap<>();
            if(explicit!=null)for(Record r:explicit)
                if(r!=null)explicitState.put(favKey(r),r.favorite);
            for(Record r:records){
                Boolean s=explicitState.get(favKey(r));
                if(s!=null)r.favorite=s;
            }
            // Key-set merge: the old nested sameRecord loops were O(n^2)
            // (5000 records x favorites) on every favorite toggle, and
            // batch-favorite called this per record on the UI thread.
            List<Record> favs=new ArrayList<>();
            java.util.Set<String> favKeys=new java.util.HashSet<>();
            for(Record r:records)if(r.favorite&&favKeys.add(favKey(r)))favs.add(r);
            if(explicit!=null)for(Record r:explicit){
                if(r==null||!r.favorite)continue;
                if(!Boolean.TRUE.equals(explicitState.get(favKey(r))))continue;
                if(favKeys.add(favKey(r)))favs.add(r);
            }
            java.util.Set<String> unfavKeys=new java.util.HashSet<>();
            for(Record f:records)if(!f.favorite)unfavKeys.add(favKey(f));
            for(java.util.Map.Entry<String,Boolean> e:explicitState.entrySet())
                if(!e.getValue())unfavKeys.add(e.getKey());
            // merge previously saved favorites not in current records;
            // respect un-favorite via unfavKeys
            for(Record r:loadFavorites(dir)){
                String k=favKey(r);
                if(!unfavKeys.contains(k)&&favKeys.add(k))favs.add(r);
            }
            preserveCorruptBeforeOverwrite(new File(dir,"favorites.bin"));atomicWrite(new File(dir,"favorites.bin"),o->{
                o.writeInt(MAGIC_V9);
                o.writeInt(favs.size());
                for(Record r:favs)writeRecord(o,r);
            });
        }catch(Exception ignored){}
    }
    public List<Record> loadFavorites(File dir){
        List<Record> out=new ArrayList<>();
        File f=new File(dir,"favorites.bin");
        if(!f.exists())return out;
        try(ObjectInputStream o=new ObjectInputStream(new BufferedInputStream(new FileInputStream(f)))){
            int first=o.readInt();
            int version=first==MAGIC_V9?9:first==MAGIC_V7?7:first==MAGIC_V6?6:first==MAGIC_V5?5:first==MAGIC_V4?4:first==MAGIC_V3?3:first==MAGIC_V2?2:1;
            int n=version>=2?o.readInt():first;
            checkCount(n,MAX_RECORDS_PER_FILE,"favorites record");
            for(int i=0;i<n;i++)out.add(readRecord(o,version));
        }catch(Exception e){backupCorrupt(f);}
        return out;
    }
    /** All favorites the UI shows: persisted favorites.bin merged with
     *  current-session favorites (vc829: MCP list_favorites read only
     *  current records, so favorites from earlier sessions were
     *  invisible to MCP while the favorites page showed them).
     *  Current records win on key clash; a current record explicitly
     *  un-favorited suppresses its persisted copy. */
    public List<Record> mergedFavorites(File dir){
        List<Record> favs=new ArrayList<>();
        java.util.Set<String> keys=new java.util.HashSet<>();
        java.util.Set<String> unfav=new java.util.HashSet<>();
        for(Record r:records){
            if(r.favorite){if(keys.add(favKey(r)))favs.add(r);}
            else unfav.add(favKey(r));
        }
        for(Record r:loadFavorites(dir)){
            String k=favKey(r);
            if(!unfav.contains(k)&&keys.add(k))favs.add(r);
        }
        favs.sort(java.util.Comparator.comparingLong(r->r.reqStart));
        return favs;
    }
    // ---- API collection persistence ----
    public static final class ApiItem {
        public String name="", method="GET", url="", headers="", body="", script="";
        /** vc850: original request-body bytes, kept ONLY when they do not
         *  survive a UTF-8 String round-trip (binary bodies). body holds
         *  the lossy UTF-8 decode for display/editing; bodyBytes is valid
         *  only while body still equals that decode, so any text edit
         *  automatically invalidates it (see effectiveBodyBytes). */
        public byte[] bodyBytes=null;
        /** Raw bytes to keep for {@code raw}, or null when the UTF-8
         *  string form already round-trips byte-for-byte. */
        public static byte[] rawBodyOrNull(byte[] raw){
            if(raw==null||raw.length==0)return null;
            byte[] back=new String(raw,StandardCharsets.UTF_8)
                .getBytes(StandardCharsets.UTF_8);
            return Arrays.equals(raw,back)?null:raw.clone();
        }
        /** The stored raw bytes if still valid for the current body text
         *  (unedited), else null. Clone: callers may mutate the result. */
        public byte[] validRawBody(){
            if(bodyBytes==null||bodyBytes.length==0||body==null)return null;
            if(!body.equals(new String(bodyBytes,StandardCharsets.UTF_8)))
                return null;
            if(Arrays.equals(bodyBytes,body.getBytes(StandardCharsets.UTF_8)))
                return null;
            return bodyBytes.clone();
        }
        /** Bytes to actually send: original binary when unedited, else
         *  the (edited) body text as UTF-8. */
        public byte[] effectiveBodyBytes(){
            byte[] raw=validRawBody();
            return raw!=null?raw:(body==null?"":body)
                .getBytes(StandardCharsets.UTF_8);
        }
        public long updatedAt=0;
        public String folder="默认集合";
        public String authType="无",authVal="",doc="",protocol="自动",proxy="不使用";
        /** Decrypt failed on load: authVal holds the original enc1: cipher,
         *  must be written back verbatim and never sent as a credential. */
        public boolean authValLocked=false;
        public int redirects=10;public boolean useCookie=true,autoSave=true;
        /** Folder name safe to persist/show: blank becomes the
         *  default collection, CR/LF cannot survive (folder lists
         *  are line-oriented in prefs), and the reserved filter
         *  name "全部" (the UI's show-everything chip) gets a
         *  suffix — an item whose folder is exactly "全部" is
         *  unreachable/merged into the default collection by the
         *  editor. Nested paths like "全部/B" are not the reserved
         *  name and pass through. */
        public static String normalizeFolder(String folder){
            if(folder==null)return "默认集合";
            String f=folder.replace('\r',' ').replace('\n',' ').trim();
            if(f.isEmpty())return "默认集合";
            if(f.equals("全部"))return "全部（集合）";
            return f;
        }
        public ApiItem copy(){
            ApiItem a=new ApiItem();
            a.name=name;a.method=method;a.url=url;a.headers=headers;a.body=body;
            a.bodyBytes=bodyBytes==null?null:bodyBytes.clone();
            a.script=script;a.updatedAt=updatedAt;a.folder=folder;
            a.authType=authType;a.authVal=authVal;a.doc=doc;a.protocol=protocol;
            a.proxy=proxy;a.authValLocked=authValLocked;a.redirects=redirects;a.useCookie=useCookie;
            a.autoSave=autoSave;return a;
        }
        /** Build a collection item from a captured record （详情保存到 API 集合）.
         *  Framing headers (Content-Length/Connection/Proxy-Connection) are
         *  dropped; everything else is kept verbatim for replay. */
        public static ApiItem fromRecord(Record r, String folder) {
            ApiItem a = new ApiItem();
            a.method = r.method == null || r.method.isEmpty() ? "GET" : r.method;
            a.url = r.url == null ? "" : r.url;
            a.name = a.method + " " + a.url;
            StringBuilder hs = new StringBuilder();
            if (r.reqHeaders != null) for (String[] h : r.reqHeaders) {
                if (h == null || h.length == 0 || h[0] == null) continue;
                // Clean like PostmanImport: a captured/imported
                // header name or value carrying CR/LF would inject
                // extra header lines when the item is re-parsed and
                // sent. Names keep token characters only.
                String name = h[0].trim()
                        .replaceAll("[^A-Za-z0-9!#$%&'*+\\-.^_`|~]", "-");
                if (name.isEmpty()) continue;
                String n = name.toLowerCase(Locale.ROOT);
                if (n.equals("content-length") || n.equals("connection")
                        || n.equals("proxy-connection")) continue;
                String value = h.length > 1 && h[1] != null ? h[1] : "";
                hs.append(name).append(": ")
                  .append(value.replace('\r', ' ').replace('\n', ' '))
                  .append('\n');
            }
            a.headers = hs.toString();
            a.body = r.reqBody == null ? "" : new String(r.reqBody, StandardCharsets.UTF_8);
            a.bodyBytes = rawBodyOrNull(r.reqBody);
            a.updatedAt = System.currentTimeMillis();
            a.folder = normalizeFolder(folder);
            return a;
        }
    }
    public List<ApiItem> loadApiItems(File dir){
        List<ApiItem> out=new ArrayList<>();
        File f=new File(dir,"api-collection.bin");
        if(!f.exists())return out;
        try(ObjectInputStream o=new ObjectInputStream(new BufferedInputStream(new FileInputStream(f)))){
            int first=o.readInt();int v2=first==MAGIC_API_V10?10:first==MAGIC_V8?8:first==MAGIC_V4?4:first==MAGIC_V3?3:first==MAGIC_V2?2:1;
            int n=v2>=2?o.readInt():first;
            checkCount(n,MAX_RECORDS_PER_FILE,"api item");
            for(int i=0;i<n;i++){
                ApiItem a=new ApiItem();
                a.name=readStr(o,v2);a.method=readStr(o,v2);a.url=readStr(o,v2);
                a.headers=readStr(o,v2);a.body=readStr(o,v2);a.updatedAt=o.readLong();
                // Tail fields are mandatory in the layout of v4+
                // (v8/v10 writers always emit them): a short tail is
                // truncation/corruption and must fail the whole load
                // below, not desync following items or silently
                // default this one. Only pre-v4 files may legitimately
                // end at the folder/script boundary.
                try{a.folder=readStr(o,v2);}catch(Exception e){
                    if(v2>=4)throw e;a.folder="默认集合";}
                if(v2>=3)try{a.script=readStr(o,v2);}catch(Exception e){
                    if(v2>=4)throw e;a.script="";}
                if(v2>=4)try{a.authType=readStr(o,v2);
                    String storedAuth=readStr(o,v2);
                    try{a.authVal=decodeAuthVal(storedAuth);}
                    catch(Exception e){a.authVal="";}
                    if(a.authVal.isEmpty()&&storedAuth!=null
                            &&storedAuth.startsWith("enc1:")){
                        a.authVal=storedAuth;a.authValLocked=true;
                    }
                    a.doc=readStr(o,v2);
                    a.protocol=readStr(o,v2);a.redirects=o.readInt();
                    a.useCookie=o.readBoolean();a.autoSave=o.readBoolean();
                    if(v2>=8)a.proxy=readStr(o,v2);
                    if(v2>=10){
                        int bl=o.readInt();
                        if(bl<-1||bl>MAX_STR_BYTES)
                            throw new IOException("bad bodyBytes length: "+bl);
                        if(bl>=0){
                            byte[] bb=new byte[bl];o.readFully(bb);
                            a.bodyBytes=bb;
                        }
                    }
                }catch(Exception e){
                    if(v2>=4)throw e;
                }
                // Drop stale/redundant raw bytes: only a body that still
                // equals the lossy decode and cannot round-trip keeps it.
                if(a.bodyBytes!=null&&a.validRawBody()==null)a.bodyBytes=null;
                if(a.script==null)a.script="";
                if(a.name==null)a.name="";
                if(a.method==null||a.method.isEmpty())a.method="GET";
                if(a.url==null)a.url="";
                if(a.headers==null)a.headers="";
                if(a.body==null)a.body="";
                if(a.authType==null)a.authType="无";
                if(a.authVal==null)a.authVal="";
                if(a.doc==null)a.doc="";
                if(a.protocol==null)a.protocol="自动";
                if(a.proxy==null)a.proxy="不使用";
                // Repair legacy reserved/blank folder names on read
                // so the item is reachable in the editor again.
                a.folder=ApiItem.normalizeFolder(a.folder);
                out.add(a);
            }
        }catch(Exception e){
            // Never return a partial list as if complete: the next
            // save would overwrite the file with the truncated
            // remainder and destroy the unread items. Preserve the
            // original via backupCorrupt (saveApiItems also keeps a
            // .bak before overwriting) and report empty.
            backupCorrupt(f);
            return new ArrayList<>();
        }
        return out;
    }
    public boolean saveApiItems(File dir,List<ApiItem> items){synchronized(FILE_WRITE_LOCK){return saveApiItemsLocked(dir,items);}}
    private boolean saveApiItemsLocked(File dir,List<ApiItem> items){
        if(items==null||items.size()>MAX_RECORDS_PER_FILE)return false;
        for(ApiItem a:items)if(a==null)return false;
        try{
            // Reserved/blank folder names never reach disk (rename
            // bypass, imports); normalize in place so the in-memory
            // list and the file agree.
            for(ApiItem a:items)a.folder=ApiItem.normalizeFolder(a.folder);
            boolean needV10=false;
            for(ApiItem a:items)if(a.validRawBody()!=null){needV10=true;break;}
            final boolean writeV10=needV10;
            preserveCorruptBeforeOverwrite(new File(dir,"api-collection.bin"));atomicWrite(new File(dir,"api-collection.bin"),o->{
                o.writeInt(writeV10?MAGIC_API_V10:MAGIC_V8);
                o.writeInt(items.size());
                for(ApiItem a:items){
                    writeStr(o,a.name);writeStr(o,a.method==null?"GET":a.method);
                    writeStr(o,a.url);writeStr(o,a.headers);
                    writeStr(o,a.body);o.writeLong(a.updatedAt);
                    writeStr(o,a.folder==null?"默认集合":a.folder);
                    writeStr(o,a.script==null?"":a.script);
                    writeStr(o,a.authType==null?"无":a.authType);
                    // Locked items hold undecryptable cipher in
                    // authVal: write it back verbatim. Everything
                    // else is plaintext and always encrypted (even
                    // "enc1:"-prefixed tokens).
                    writeStr(o,a.authValLocked
                        ?(a.authVal==null?"":a.authVal)
                        :encodeAuthVal(a.authVal));
                    writeStr(o,a.doc==null?"":a.doc);writeStr(o,a.protocol==null?"自动":a.protocol);
                    o.writeInt(a.redirects);o.writeBoolean(a.useCookie);o.writeBoolean(a.autoSave);writeStr(o,a.proxy==null?"不使用":a.proxy);
                    if(writeV10){
                        byte[] raw=a.validRawBody();
                        if(raw!=null&&raw.length>MAX_STR_BYTES)
                            throw new IOException("bodyBytes too long: "+raw.length);
                        o.writeInt(raw==null?-1:raw.length);
                        if(raw!=null)o.write(raw);
                    }
                }
            });
            return true;
        }catch(Exception e){return false;}
    }
    /** Explicitly remove one favorite (works even when record not in current list). */
    public void removeFavorite(File dir,Record target){synchronized(FILE_WRITE_LOCK){removeFavoriteLocked(dir,target);}}
    private void removeFavoriteLocked(File dir,Record target){
        // Flip the live current-session copy too: deleting only the
        // persisted entry left live favorite=true, and the next
        // saveFavorites merged it straight back (resurrection).
        if(target!=null){
            target.favorite=false;
            for(Record r:records)if(sameRecord(r,target))r.favorite=false;
        }
        List<Record> favs=loadFavorites(dir);
        favs.removeIf(r->sameRecord(r,target));
        try{
            if(!dir.exists())dir.mkdirs();
            preserveCorruptBeforeOverwrite(new File(dir,"favorites.bin"));atomicWrite(new File(dir,"favorites.bin"),o->{
                o.writeInt(MAGIC_V9);
                o.writeInt(favs.size());
                for(Record r:favs)writeRecord(o,r);
            });
        }catch(Exception ignored){}
    }
    /** Sessions the user deleted: a queued async saver must not
     *  resurrect the file after deletion. */
    static final java.util.Set<Long> DELETED_SESSIONS=
        Collections.newSetFromMap(new ConcurrentHashMap<Long,Boolean>());
    /** Bound the static session bookkeeping: one entry per session ever
     *  saved/deleted in this process otherwise leaks slowly forever.
     *  Oldest (smallest timestamp id) go first; a saver queued longer
     *  than 4096 sessions is not a realistic resurrection risk. */
    static void pruneStaticSessionState(){
        while(SESSION_WRITTEN_SEQ.size()>4096){
            Long min=null;for(Long k:SESSION_WRITTEN_SEQ.keySet())
                if(min==null||k<min)min=k;
            if(min==null)break;SESSION_WRITTEN_SEQ.remove(min);
        }
        while(DELETED_SESSIONS.size()>4096){
            Long min=null;for(Long k:DELETED_SESSIONS)
                if(min==null||k<min)min=k;
            if(min==null)break;DELETED_SESSIONS.remove(min);
        }
        if(CORRUPT_FILES.size()>1024)CORRUPT_FILES.clear();
    }
    public void deleteSession(File dir,long id){
        DELETED_SESSIONS.add(id);
        SESSION_WRITTEN_SEQ.put(id,Long.MAX_VALUE);
        pruneStaticSessionState();
        new File(dir,"session-"+id+".bin").delete();
        new File(dir,"star-"+id).delete();
        new File(dir,"name-"+id).delete();
    }
    public void setSessionName(File dir,long id,String name){
        try{
            if(!dir.exists())dir.mkdirs();
            File f=new File(dir,"name-"+id);
            if(name==null||name.trim().isEmpty())f.delete();
            else{
                String n=name.trim();
                if(n.length()>200)n=n.substring(0,200);
                java.nio.file.Files.write(f.toPath(),
                    n.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }catch(Exception ignored){}
    }
    public void setStar(File dir,long id,boolean star){
        try{
            File f=new File(dir,"star-"+id);
            if(star){if(!dir.exists())dir.mkdirs();f.createNewFile();}
            else f.delete();
        }catch(Exception ignored){}
    }
    private static void writeRecord(ObjectOutputStream o, Record r) throws IOException {
        o.writeLong(r.id); o.writeLong(r.sessionId);
        String[] strs = {r.appName, r.appId, r.method, r.url, r.host, r.scheme, r.protocol,
                r.statusText, r.state, r.note, r.serverAddr, r.clientAddr, r.tlsVersion,
                r.tlsSni, r.tlsAlpn, r.tlsCipher, r.certSubject, r.certIssuer, r.certValidity,
                r.certSha1, r.certSerial, r.remark};
        for (String s : strs) writeStr(o, s);
        o.writeInt(r.statusCode);
        o.writeLong(r.reqStart); o.writeLong(r.reqEnd); o.writeLong(r.respStart); o.writeLong(r.respEnd);
        o.writeLong(r.reqRawSize); o.writeLong(r.respRawSize);
        o.writeBoolean(r.favorite);
        writeHeaders(o, r.reqHeaders); writeHeaders(o, r.respHeaders);
        writeBytes(o, r.reqBody); writeBytes(o, r.respBody);
        // v3 tail (readers of v1/v2 files never reach here: version-gated)
        o.writeLong(r.streamId); o.writeLong(r.connectionId);
        writeStr(o, r.proxyProtocol);
        o.writeLong(r.reqHeadSize); o.writeLong(r.respHeadSize);
        writeStr(o, r.rewriteHits); // v4 tail
        writeHeaders(o, r.respTrailers); // v5 tail
        // Persist cap is 2MB: if the in-memory body is larger, the
        // stored copy IS truncated even if capture was not.
        boolean persistTrunc = r.respBody != null
                && r.respBody.length > 2 * 1024 * 1024;
        o.writeBoolean(r.respBodyTruncated || persistTrunc);
        o.writeLong(persistTrunc ? Math.max(r.respBodyTotal, r.respBody.length)
                : r.respBodyTotal);
        // v6 tail: certificate detail
        writeStr(o, r.certSha256); writeStr(o, r.certVersion);
        writeStr(o, r.certSigAlg); writeStr(o, r.certNotBefore);
        writeStr(o, r.certNotAfter);
        boolean reqPersistTrunc = r.reqBody != null && r.reqBody.length > 2 * 1024 * 1024;
        o.writeBoolean(r.reqBodyTruncated || reqPersistTrunc);
        o.writeLong(reqPersistTrunc ? Math.max(r.reqBodyTotal, r.reqBody.length) : r.reqBodyTotal);
        o.writeBoolean(r.read); // v9 tail
    }

    private static Record readRecord(ObjectInputStream o, int v2) throws IOException {
        Record r = new Record();
        r.id = o.readLong(); r.sessionId = o.readLong();
        r.appName = readStr(o, v2); r.appId = readStr(o, v2); r.method = readStr(o, v2);
        r.url = readStr(o, v2); r.host = readStr(o, v2); r.scheme = readStr(o, v2); r.protocol = readStr(o, v2);
        r.statusText = readStr(o, v2); r.state = readStr(o, v2); r.note = readStr(o, v2);
        r.serverAddr = readStr(o, v2); r.clientAddr = readStr(o, v2); r.tlsVersion = readStr(o, v2);
        r.tlsSni = readStr(o, v2); r.tlsAlpn = readStr(o, v2); r.tlsCipher = readStr(o, v2);
        r.certSubject = readStr(o, v2); r.certIssuer = readStr(o, v2); r.certValidity = readStr(o, v2);
        r.certSha1 = readStr(o, v2); r.certSerial = readStr(o, v2); r.remark = readStr(o, v2);
        r.statusCode = o.readInt();
        r.reqStart = o.readLong(); r.reqEnd = o.readLong(); r.respStart = o.readLong(); r.respEnd = o.readLong();
        r.reqRawSize = o.readLong(); r.respRawSize = o.readLong();
        r.favorite = o.readBoolean();
        r.reqHeaders = readHeaders(o, v2); r.respHeaders = readHeaders(o, v2);
        r.reqBody = readBytes(o); r.respBody = readBytes(o);
        if (v2 >= 3) {
            r.streamId = o.readLong(); r.connectionId = o.readLong();
            r.proxyProtocol = readStr(o, v2);
            r.reqHeadSize = o.readLong(); r.respHeadSize = o.readLong();
            if (v2 >= 4) r.rewriteHits = readStr(o, v2);
            if (v2 >= 5) {
                r.respTrailers = readHeaders(o, v2);
                r.respBodyTruncated = o.readBoolean();
                r.respBodyTotal = o.readLong();
                if (v2 >= 6) {
                    r.certSha256 = readStr(o, v2); r.certVersion = readStr(o, v2);
                    r.certSigAlg = readStr(o, v2); r.certNotBefore = readStr(o, v2);
                    r.certNotAfter = readStr(o, v2);
                    if (v2 >= 7) {
                        r.reqBodyTruncated = o.readBoolean();
                        r.reqBodyTotal = o.readLong();
                        if (v2 >= 9) r.read = o.readBoolean();
                    }
                }
            }
        }
        return r;
    }

    private static void writeHeaders(ObjectOutputStream o, List<String[]> hs) throws IOException {
        // Malformed rows (null / zero-length / null-or-empty name, as
        // imported or restored records can carry) must be skipped, not
        // NPE the whole save: saveFavorites/saveSession swallow the
        // exception, so one bad row silently lost every favorite /
        // the entire session file. Export already guards the same way.
        List<String[]> safe = new ArrayList<>();
        if (hs != null) for (String[] h : hs) {
            if (h == null || h.length == 0 || h[0] == null || h[0].isEmpty())
                continue;
            safe.add(h);
            if (safe.size() >= MAX_HEADERS_PER_RECORD) break;
        }
        o.writeInt(safe.size());
        for (String[] h : safe) {
            writeStr(o, h[0]); writeStr(o, h.length > 1 ? h[1] : "");
        }
    }
    private static List<String[]> readHeaders(ObjectInputStream o, int v2) throws IOException {
        int n = o.readInt();
        checkCount(n, MAX_HEADERS_PER_RECORD, "header");
        List<String[]> hs = new ArrayList<>();
        for (int i = 0; i < n; i++) hs.add(new String[]{readStr(o, v2), readStr(o, v2)});
        return hs;
    }
    private static void writeBytes(ObjectOutputStream o, byte[] b) throws IOException {
        int n = Math.min(b == null ? 0 : b.length, 2 * 1024 * 1024);
        o.writeInt(n);
        if (n > 0) o.write(b, 0, n);
    }
    private static byte[] readBytes(ObjectInputStream o) throws IOException {
        int n = o.readInt();
        // writeBytes caps at 2MB; reject negative/absurd lengths from a
        // corrupt or crafted file instead of NegativeArraySize/OOM.
        if (n < 0 || n > 2 * 1024 * 1024) throw new IOException("bad body length: " + n);
        byte[] b = new byte[n];
        o.readFully(b);
        return b;
    }
}
