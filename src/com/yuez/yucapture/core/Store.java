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
        if (plain.startsWith("enc1:")) return plain;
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
        public String hostsResolve(String host){
            if(hostsText==null||hostsText.isEmpty()||host==null)return null;
            for(String line:hostsText.split("\n")){
                String t=line.trim();
                if(t.isEmpty()||t.startsWith("#"))continue;
                String[] parts=t.split("\\s+");
                if(parts.length>=2&&parts[1].equalsIgnoreCase(host))return parts[0];
            }
            return null;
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
            for (String p : sslAllow) if (match(p, host)) return true;
            return sslAllow.isEmpty();
        }
        /** False when host hits the 永不记录名单 (forward raw, no record). */
        public boolean shouldRecord(String host) {
            if (host == null || host.isEmpty()) return true;
            for (String p : neverRecord)
                if (!p.trim().isEmpty() && match(p, host)) return false;
            return true;
        }
        static boolean match(String pattern, String host) {
            pattern = pattern.trim().toLowerCase(Locale.ROOT);
            host = host.toLowerCase(Locale.ROOT);
            if (pattern.equals("*") || pattern.equals(host)) return true;
            if (pattern.startsWith("*."))
                return host.equals(pattern.substring(2)) || host.endsWith(pattern.substring(1));
            return false;
        }
    }

    public interface Listener { void onChanged(); }

    public final Settings settings = new Settings();
    public final Rules rules = new Rules();
    public final List<Record> records = new CopyOnWriteArrayList<>();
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

    public void addListener(Listener l) { listeners.add(l); }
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
        while (records.size() > cap) {
            Record victim = null;
            for (Record x : records) if (!x.favorite) { victim = x; break; }
            if (victim == null) break;
            records.remove(victim); removed++;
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
            int guard = 0;
            while (records.size() > cap && guard++ < 100000) {
                Record victim = null;
                for (Record x : records) if (!x.favorite) { victim = x; break; }
                if (victim == null) break;
                records.remove(victim);
            }
        }
        // Total retained-body budget (~256MB): evict oldest non-favorites
        // even under the count cap so big bodies cannot OOM the process.
        if ((r.id & 63) == 0) {
            long bytes = 0;
            for (Record x : records) bytes += x.reqBody.length + x.respBody.length;
            int guard = 0;
            while (bytes > 256L * 1024 * 1024 && guard++ < 100000) {
                Record victim = null;
                for (Record x : records) if (!x.favorite) { victim = x; break; }
                if (victim == null) break;
                bytes -= victim.reqBody.length + victim.respBody.length;
                records.remove(victim);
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
    public void markDeleted(Record r){if(r!=null&&r.sessionId!=0)deletedKeys.add(recordKey(r));}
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
    public Runnable sessionSaver(File dir) {
        final long sid = currentSessionId;
        final long dur = System.currentTimeMillis() - sessionStart;
        final List<Record> mine = new ArrayList<>();
        for (Record r : records) if (r.sessionId == sid) mine.add(r.copy());
        final long seq = SESSION_SEQ.incrementAndGet();
        final java.util.Set<String> tomb=new java.util.HashSet<>(deletedKeys);
        return () -> {
            if (sid == 0) return;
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
                List<Record> merged=new ArrayList<>(mine);
                java.util.Set<String> seenKeys=new java.util.HashSet<>();
                for(Record m:merged)seenKeys.add(recordKey(m));
                for(Record r:loadSession(dir,sid)){
                    if(merged.size()>=MAX_RECORDS_PER_FILE)break;
                    String k=recordKey(r);
                    if(!seenKeys.contains(k)&&!tomb.contains(k)){
                        merged.add(r);seenKeys.add(k);
                    }
                }
                final List<Record> mergedFinal=merged.size()>MAX_RECORDS_PER_FILE
                    ?new ArrayList<>(merged.subList(0,MAX_RECORDS_PER_FILE)):merged;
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
                    if (nf.exists()) s.name = new String(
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
            List<Record> favs=new ArrayList<>();
            for(Record r:records)if(r.favorite)favs.add(r);
            if(explicit!=null)for(Record r:explicit){
                if(r==null||!r.favorite)continue;
                boolean dup=false;
                for(Record f:favs)if(sameRecord(f,r))dup=true;
                if(!dup)favs.add(r);
            }
            // merge previously saved favorites not in current records
            for(Record r:loadFavorites(dir)){
                boolean dup=false;
                for(Record f:favs)if(sameRecord(f,r))dup=true;
                // respect un-favorite: record present in current list (or passed
                // explicitly) with favorite=false
                for(Record f:records)if(sameRecord(f,r)&&!f.favorite)dup=true;
                if(explicit!=null)for(Record f:explicit)
                    if(f!=null&&sameRecord(f,r)&&!f.favorite)dup=true;
                if(!dup)favs.add(r);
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
    // ---- API collection persistence ----
    public static final class ApiItem {
        public String name="", method="GET", url="", headers="", body="", script="";
        public long updatedAt=0;
        public String folder="默认集合";
        public String authType="无",authVal="",doc="",protocol="自动",proxy="不使用";
        /** Decrypt failed on load: authVal holds the original enc1: cipher,
         *  must be written back verbatim and never sent as a credential. */
        public boolean authValLocked=false;
        public int redirects=10;public boolean useCookie=true,autoSave=true;
        public ApiItem copy(){
            ApiItem a=new ApiItem();
            a.name=name;a.method=method;a.url=url;a.headers=headers;a.body=body;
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
            for (String[] h : r.reqHeaders) {
                String n = h[0].toLowerCase(Locale.ROOT);
                if (n.equals("content-length") || n.equals("connection")
                        || n.equals("proxy-connection")) continue;
                hs.append(h[0]).append(": ").append(h.length > 1 ? h[1] : "").append('\n');
            }
            a.headers = hs.toString();
            a.body = r.reqBody == null ? "" : new String(r.reqBody, StandardCharsets.UTF_8);
            a.updatedAt = System.currentTimeMillis();
            a.folder = folder == null || folder.isEmpty() ? "默认集合" : folder;
            return a;
        }
    }
    public List<ApiItem> loadApiItems(File dir){
        List<ApiItem> out=new ArrayList<>();
        File f=new File(dir,"api-collection.bin");
        if(!f.exists())return out;
        try(ObjectInputStream o=new ObjectInputStream(new BufferedInputStream(new FileInputStream(f)))){
            int first=o.readInt();int v2=first==MAGIC_V8?8:first==MAGIC_V4?4:first==MAGIC_V3?3:first==MAGIC_V2?2:1;
            int n=v2>=2?o.readInt():first;
            checkCount(n,MAX_RECORDS_PER_FILE,"api item");
            for(int i=0;i<n;i++){
                ApiItem a=new ApiItem();
                a.name=readStr(o,v2);a.method=readStr(o,v2);a.url=readStr(o,v2);
                a.headers=readStr(o,v2);a.body=readStr(o,v2);a.updatedAt=o.readLong();
                try{a.folder=readStr(o,v2);}catch(Exception e){a.folder="默认集合";}
                if(v2>=3)try{a.script=readStr(o,v2);}catch(Exception e){a.script="";}
                if(v2>=4)try{a.authType=readStr(o,v2);
                    String storedAuth=readStr(o,v2);
                    a.authVal=decodeAuthVal(storedAuth);
                    if(a.authVal.isEmpty()&&storedAuth!=null
                            &&storedAuth.startsWith("enc1:")){
                        a.authVal=storedAuth;a.authValLocked=true;
                    }
                    a.doc=readStr(o,v2);
                    a.protocol=readStr(o,v2);a.redirects=o.readInt();
                    a.useCookie=o.readBoolean();a.autoSave=o.readBoolean();
                    if(v2>=8)a.proxy=readStr(o,v2);}catch(Exception ignored){}
                if(a.script==null)a.script="";
                if(a.folder==null||a.folder.isEmpty())a.folder="默认集合";
                out.add(a);
            }
        }catch(Exception e){backupCorrupt(f);}
        return out;
    }
    public boolean saveApiItems(File dir,List<ApiItem> items){synchronized(FILE_WRITE_LOCK){return saveApiItemsLocked(dir,items);}}
    private boolean saveApiItemsLocked(File dir,List<ApiItem> items){
        if(items.size()>MAX_RECORDS_PER_FILE)return false;
        try{
            preserveCorruptBeforeOverwrite(new File(dir,"api-collection.bin"));atomicWrite(new File(dir,"api-collection.bin"),o->{
                o.writeInt(MAGIC_V8);
                o.writeInt(items.size());
                for(ApiItem a:items){
                    writeStr(o,a.name);writeStr(o,a.method==null?"GET":a.method);
                    writeStr(o,a.url);writeStr(o,a.headers);
                    writeStr(o,a.body);o.writeLong(a.updatedAt);
                    writeStr(o,a.folder==null?"默认集合":a.folder);
                    writeStr(o,a.script==null?"":a.script);
                    writeStr(o,a.authType==null?"无":a.authType);writeStr(o,encodeAuthVal(a.authVal));
                    writeStr(o,a.doc==null?"":a.doc);writeStr(o,a.protocol==null?"自动":a.protocol);
                    o.writeInt(a.redirects);o.writeBoolean(a.useCookie);o.writeBoolean(a.autoSave);writeStr(o,a.proxy==null?"不使用":a.proxy);
                }
            });
            return true;
        }catch(Exception e){return false;}
    }
    /** Explicitly remove one favorite (works even when record not in current list). */
    public void removeFavorite(File dir,Record target){synchronized(FILE_WRITE_LOCK){removeFavoriteLocked(dir,target);}}
    private void removeFavoriteLocked(File dir,Record target){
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
    public void deleteSession(File dir,long id){
        new File(dir,"session-"+id+".bin").delete();
        new File(dir,"star-"+id).delete();
        new File(dir,"name-"+id).delete();
    }
    public void setSessionName(File dir,long id,String name){
        try{
            if(!dir.exists())dir.mkdirs();
            File f=new File(dir,"name-"+id);
            if(name==null||name.trim().isEmpty())f.delete();
            else java.nio.file.Files.write(f.toPath(),
                name.trim().getBytes(java.nio.charset.StandardCharsets.UTF_8));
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
        List<String[]> safe = hs == null ? Collections.<String[]>emptyList() : hs;
        int n = Math.min(safe.size(), MAX_HEADERS_PER_RECORD);
        o.writeInt(n);
        for (int i = 0; i < n; i++) { String[] h = safe.get(i);
            writeStr(o, h[0]); writeStr(o, h.length > 1 ? h[1] : ""); }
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
