package com.yuez.yucapture.core;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/**
 * Local MITM proxy: HTTP proxy + CONNECT + transparent (VPN) entry.
 * Decrypt failure -> host goes to session bypass, later connections tunnel raw.
 */
public final class Proxy {
    public interface Protector { boolean protect(Socket s); }
    public interface ProtectorUdp { boolean protect(DatagramSocket s); }

    public final Store store;
    private final Ca ca;
    private volatile Protector protector;
    private volatile ProtectorUdp protectorUdp;
    private ServerSocket server;
    private Thread acceptThread;
    // Bounded pool: max 128 connection threads + 64 queued; beyond that the
    // accepted socket is closed (AbortPolicy) instead of spawning unbounded
    // threads under a connection flood.
    private final ExecutorService pool = new ThreadPoolExecutor(16, 128, 60,
            TimeUnit.SECONDS, new SynchronousQueue<>(), r -> {
        Thread t = new Thread(r, "yc-proxy"); t.setDaemon(true); return t;
    }, new ThreadPoolExecutor.AbortPolicy());
    // Auxiliary relay/WS/tunnel threads share one bounded pool so total
    // thread count stays capped even with many long-lived connections.
    private final ExecutorService auxPool = new ThreadPoolExecutor(8, 192, 60,
            TimeUnit.SECONDS, new SynchronousQueue<>(), r -> {
        Thread t = new Thread(r, "yc-aux"); t.setDaemon(true); return t;
    }, new ThreadPoolExecutor.AbortPolicy());
    private void runAux(Runnable r, Runnable onReject) {
        try { auxPool.execute(r); }
        catch (RejectedExecutionException e) {
            store.log("辅助线程池已满，拒绝新中继");
            if (onReject != null) onReject.run();
        }
    }
    static final int SO_TIMEOUT_MS = 60000;          // plain HTTP / handshake idle
    static final int LONG_SO_TIMEOUT_MS = 30 * 60000; // WS/SSE/raw tunnel idle
    /** Every live client/origin/relay socket, so stop() can force-close
     *  connections whose threads are blocked in read(). */
    private final Set<Socket> active = ConcurrentHashMap.newKeySet();
    private final java.util.concurrent.atomic.AtomicInteger trackCount =
            new java.util.concurrent.atomic.AtomicInteger();
    private <T extends Socket> T track(T s) {
        if (s != null) {
            active.add(s);
            // Prune closed sockets only every 256 tracks: removeIf on
            // every accept past 512 open sockets was an O(n) scan per
            // connection under exactly the load that fills the set.
            if (active.size() > 512 && (trackCount.incrementAndGet() & 255) == 0)
                active.removeIf(Socket::isClosed);
        }
        return s;
    }
    private static void setTimeout(Socket s, int ms) {
        try { if (s != null) s.setSoTimeout(ms); } catch (Exception ignored) {}
    }
    /** Client-connection sequence for Record.connectionId (process-wide). */
    private final java.util.concurrent.atomic.AtomicLong nextConnectionId =
            new java.util.concurrent.atomic.AtomicLong(0);
    public volatile boolean running = false;
    public volatile long generation = 0;
    public volatile int boundPort = 0;
    public final java.util.Map<String,Integer> clients = new ConcurrentHashMap<>();

    public Proxy(Store store, Ca ca) { this.store = store; this.ca = ca; }
    // SSL证书: optional client cert (mTLS) + extra upstream trust CA, set by AppState
    public volatile byte[] clientCertP12;
    public volatile char[] clientCertPassword;
    public volatile X509Certificate extraTrustCert;
    public void invalidateUpstreamFactory() { synchronized (factoryLock) { upstreamFactoryCache = null; } }
    public void setProtector(Protector p) { protector = p; }
    public void setProtectorUdp(ProtectorUdp p) { protectorUdp = p; }

    /** Loopback-only start (secure default; VPN mode uses this). */
    public synchronized void start(int port) throws IOException {
        start(port, false);
    }

    /**
     * @param lan true only in LAN proxy mode: bind wildcard so other LAN
     *            devices can use the proxy. VPN mode must pass false —
     *            TUN traffic reaches us via loopback pairs, and a wildcard
     *            bind would expose an open MITM proxy to the whole LAN.
     */
    public volatile int requestedPort = 0;
    private volatile boolean lanMode = false;
    public synchronized void start(int port, boolean lan) throws IOException {
        if (running) return; // idempotent: never re-bind while running
        requestedPort = port;
        lanMode = lan;
        boolean wildcard = lan && !store.settings.localOnly;
        BindException lastBind = null;
        // Port occupied (other app / stale socket): try next ports instead
        // of failing with a raw English EADDRINUSE.
        for (int i = 0; i <= 20; i++) {
            int p = port + i;
            if (p > 65535) break;
            ServerSocket ss = new ServerSocket();
            try {
                ss.setReuseAddress(true);
                ss.bind(wildcard ? new InetSocketAddress(p)
                        : new InetSocketAddress(InetAddress.getByName("127.0.0.1"), p));
                server = ss; lastBind = null; break;
            } catch (BindException e) {
                lastBind = e;
                try { ss.close(); } catch (IOException ignored) {}
            }
        }
        if (server == null) {
            throw new IOException("端口 " + port + " 起连续 21 个端口都被占用，请在设置里换一个代理端口后重试", lastBind);
        }
        if (server.getLocalPort() != port) {
            store.log("端口 " + port + " 被占用，已自动切换到 " + server.getLocalPort());
        }
        boundPort = server.getLocalPort();
        generation++;
        running = true;
        final ServerSocket srv = server;
        acceptThread = new Thread(() -> {
            while (running && server == srv && !srv.isClosed()) {
                try {
                    Socket s = track(srv.accept());
                    setTimeout(s, SO_TIMEOUT_MS);
                    final long gen = generation;
                    try {
                        pool.execute(() -> {
                            if (!running || generation != gen) { closeQuiet(s); return; }
                            handleProxyClient(s);
                        });
                    } catch (RejectedExecutionException e) {
                        closeQuiet(s); // pool+queue full: refuse, don't leak
                        store.log("代理连接过多，已拒绝新连接");
                    }
                } catch (IOException e) {
                    if (running && server == srv && !srv.isClosed()) sleep(50);
                    else break;
                }
            }
        }, "yc-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        startReverse();
    }

    // ---------- reverse proxy listeners ----------
    private final List<ServerSocket> reverseServers = new ArrayList<>();
    public volatile String reverseStatus = "";
    /** Parse "18081>http://host:port/base" lines; invalid lines skipped
     *  and reported in reverseStatus. Listeners bind loopback unless LAN
     *  proxy mode allows wildcard (same exposure rule as the main proxy). */
    public synchronized void startReverse() {
        stopReverse();
        if (!store.settings.reverseOn) { reverseStatus = ""; return; }
        StringBuilder status = new StringBuilder();
        int reverseCount = 0;
        for (String line : store.settings.reverseRules.split("\n")) {
            // Each rule pins a listener socket + accept thread; an
            // unbounded pasted list would exhaust both.
            if (reverseCount >= 32) {
                status.append("\n反向代理规则超过 32 条，其余已忽略");
                break;
            }
            line = line.trim();
            if (line.isEmpty()) continue;
            try {
                int gt = line.indexOf('>');
                if (gt <= 0) throw new IllegalArgumentException("格式应为 监听端口>目标URL");
                int listenPort = Integer.parseInt(line.substring(0, gt).trim());
                if (listenPort < 1 || listenPort > 65535)
                    throw new IllegalArgumentException("监听端口超出 1-65535");
                for (ServerSocket prev : reverseServers)
                    if (prev.getLocalPort() == listenPort)
                        throw new IllegalArgumentException("监听端口重复 " + listenPort);
                URI tu = URI.create(line.substring(gt + 1).trim());
                if (tu.getHost() == null
                        || !("http".equals(tu.getScheme()) || "https".equals(tu.getScheme())))
                    throw new IllegalArgumentException("目标必须是 http(s) URL");
                String scheme = tu.getScheme();
                String host = tu.getHost();
                int port = tu.getPort() > 0 ? tu.getPort()
                        : scheme.equals("https") ? 443 : 80;
                String prefix = tu.getRawPath() == null ? "" : tu.getRawPath();
                if (prefix.equals("/")) prefix = "";
                if (prefix.endsWith("/")) prefix = prefix.substring(0, prefix.length() - 1);
                ServerSocket ss = new ServerSocket();
                ss.setReuseAddress(true);
                // Same exposure rule as main proxy: wildcard only in
                // LAN mode; VPN mode reverse listeners stay loopback
                // (no unauthenticated LAN-facing forwarder).
                boolean wildcard = lanMode && !store.settings.localOnly;
                ss.bind(wildcard ? new InetSocketAddress(listenPort)
                        : new InetSocketAddress(InetAddress.getByName("127.0.0.1"), listenPort));
                reverseServers.add(ss); reverseCount++;
                final String fScheme = scheme, fHost = host, fPrefix = prefix;
                final int fPort = port;
                Thread t = new Thread(() -> {
                    while (running && !ss.isClosed()) {
                        try {
                            Socket c = track(ss.accept());
                            setTimeout(c, SO_TIMEOUT_MS);
                            long connId = nextConnectionId.incrementAndGet();
                            String remoteIp = c.getInetAddress().getHostAddress();
                            boolean isLocal = remoteIp.equals("127.0.0.1")
                                    || remoteIp.equals("::1");
                            Store.Settings st = store.settings;
                            if (st.accessOn && !isLocal
                                    && !st.accessAllow.trim().isEmpty()) {
                                boolean allowed = false;
                                for (String ip : st.accessAllow.split("[,\\s]+"))
                                    if (ip.trim().equals(remoteIp)) allowed = true;
                                if (!allowed) { closeQuiet(c); continue; }
                            }
                            try {
                                pool.execute(() -> {
                                    // LAN reverse clients are nonlocal:
                                    // SSRF/private-target guards apply.
                                    nonlocalClient.set(!isLocal);
                                    reverseTarget.set(fHost.toLowerCase(Locale.ROOT) + ":" + fPort);
                                    try {
                                        serveHttp(c, c.getInputStream(), c.getOutputStream(),
                                                fScheme, fHost, fPort, null, null,
                                                "反向代理", "", null, "反向代理", connId, fPrefix);
                                    } catch (Exception e) {
                                        store.log("反向代理连接异常: " + e);
                                        closeQuiet(c);
                                    } finally { nonlocalClient.remove(); reverseTarget.remove(); }
                                });
                            } catch (RejectedExecutionException e) { closeQuiet(c); }
                        } catch (IOException e) {
                            if (running && !ss.isClosed()) sleep(50);
                            else break;
                        }
                    }
                }, "yc-reverse-" + listenPort);
                t.setDaemon(true);
                t.start();
                if (status.length() > 0) status.append("\n");
                status.append(listenPort).append(" -> ").append(scheme)
                        .append("://").append(authority(host, port,
                                scheme.equals("https") ? 443 : 80)).append(prefix)
                        .append(" 监听中");
            } catch (Exception e) {
                if (status.length() > 0) status.append("\n");
                status.append(line).append(" 启动失败: ")
                        .append(e.getClass().getSimpleName()).append(" ")
                        .append(nz(e.getMessage()));
                store.log("反向代理启动失败 " + line + ": " + e);
            }
        }
        reverseStatus = status.toString();
    }
    public synchronized void stopReverse() {
        for (ServerSocket ss : reverseServers)
            try { ss.close(); } catch (Exception ignored) {}
        reverseServers.clear();
    }

    public synchronized void stop() {
        running = false;
        stopReverse();
        generation++; // in-flight delayed requests must not forward after stop
        store.rules.releaseAll("中断"); // stop: do not forward after capture ends
        try { if (server != null) server.close(); } catch (IOException ignored) {}
        server = null; boundPort = 0; requestedPort = 0;
        // Force-close every active client/origin/relay socket so threads
        // blocked in read() (tunnels, WS, keep-alive) actually exit.
        // The pool itself is not shut down: this Proxy is reused across
        // start/stop cycles, and closing the sockets drains its tasks.
        for (Socket s : new ArrayList<>(active)) closeQuiet(s);
        active.clear();
        clients.clear();
    }

    private void sleepDelay(long ms) {
        long end = System.currentTimeMillis() + Math.min(ms, 30000);
        long gen = generation;
        while (running && generation == gen && System.currentTimeMillis() < end) {
            try { Thread.sleep(Math.min(200, end - System.currentTimeMillis())); }
            catch (InterruptedException e) { return; }
        }
    }
    /** True while serving a non-loopback (LAN) proxy client on this thread. */
    private final ThreadLocal<Boolean> nonlocalClient = new ThreadLocal<>();
    /** User-configured reverse-proxy target (host:port): exempt from SSRF
     *  guard, since the user wrote it themselves; mapRemote redirects to
     *  other private hosts stay blocked. */
    private final ThreadLocal<String> reverseTarget = new ThreadLocal<>();
    static boolean isPrivateAddr(InetAddress a){
        if (a.isLoopbackAddress()||a.isSiteLocalAddress()||a.isLinkLocalAddress()
            ||a.isMulticastAddress()||a.isAnyLocalAddress()) return true;
        byte[] b = a.getAddress();
        if (b.length == 16) { // IPv4-mapped ::ffff:a.b.c.d -> judge the v4
            boolean mapped = true;
            for (int i = 0; i < 10; i++) if (b[i] != 0) mapped = false;
            if (mapped && b[10] == (byte) 0xff && b[11] == (byte) 0xff)
                b = new byte[]{b[12], b[13], b[14], b[15]};
            else if (b[0]==0x00 && b[1]==0x64 && b[2]==(byte)0xff && b[3]==(byte)0x9b)
                b = new byte[]{b[12], b[13], b[14], b[15]}; // NAT64 64:ff9b::/96
            else return (b[0] & 0xfe) == 0xfc; // fc00::/7 unique-local
        }
        if (b.length != 4) return false;
        int o1 = b[0] & 0xff, o2 = b[1] & 0xff;
        return o1 == 0                       // 0.0.0.0/8 "this host"
            || (o1 == 100 && o2 >= 64 && o2 <= 127) // 100.64/10 CGNAT
            || (o1 == 192 && o2 == 0)        // 192.0.0/24 + TEST-NET-1-ish
            || (o1 == 198 && (o2 == 18 || o2 == 19)) // benchmarking
            || o1 >= 240;                    // reserved / broadcast
    }
    /** Unwrap IPv4-mapped / NAT64 forms to the embedded IPv4 bytes. */
    private static byte[] unwrapV4(InetAddress a){
        byte[] b=a.getAddress();
        if(b.length==16){
            boolean mapped=true;
            for(int i=0;i<10;i++)if(b[i]!=0)mapped=false;
            if((mapped&&b[10]==(byte)0xff&&b[11]==(byte)0xff)
                    ||(b[0]==0x00&&b[1]==0x64&&b[2]==(byte)0xff&&b[3]==(byte)0x9b))
                return new byte[]{b[12],b[13],b[14],b[15]};
        }
        return b;
    }
    /** 198.18/15 benchmarking (Clash/surge fake-IP) and 100.64/10 CGNAT:
     *  these are how a fake-IP DNS answers public names, so they must NOT
     *  trigger the private-target upstream bypass -- bypassing dialed the
     *  fake address directly and the secondary proxy never saw the
     *  connection (batchF H1). They stay "private" for direct-dial SSRF
     *  purposes; only the upstream-bypass decision excludes them. */
    static boolean isFakeIpOrCgnatAddr(InetAddress a){
        byte[] b=unwrapV4(a);
        if(b.length!=4)return false;
        int o1=b[0]&0xff,o2=b[1]&0xff;
        return (o1==198&&(o2==18||o2==19))||(o1==100&&o2>=64&&o2<=127);
    }
    /** Secondary-proxy config error, or null when usable. Exact type
     *  match only: a lowercase "socks5" / imported junk type used to
     *  silently become HTTP CONNECT, and an empty host silently became
     *  a direct connection (batchF H2, fail-closed like Sender).
     *  "HTTP" is the legacy spelling of "HTTP CONNECT". */
    static String upstreamConfigError(Store.Settings st){
        if(st==null||st.upstreamHost==null||st.upstreamHost.trim().isEmpty())
            return "已选择二级代理，但未配置上游主机";
        if(st.upstreamPort<1||st.upstreamPort>65535)
            return "二级代理端口无效: "+st.upstreamPort;
        if(!"SOCKS5".equals(st.upstreamType)
                &&!"HTTP CONNECT".equals(st.upstreamType)
                &&!"HTTP".equals(st.upstreamType))
            return "二级代理类型无效: "+st.upstreamType+"（只能是 SOCKS5 / HTTP CONNECT）";
        return null;
    }
    static boolean upstreamUsable(Store.Settings st){
        return st!=null&&st.upstreamOn&&upstreamConfigError(st)==null;
    }
    /** Accept-Encoding to send upstream: the decodable subset (gzip /
     *  deflate) of what the client accepted. Absent header means any
     *  encoding is acceptable (RFC 9110), so both are offered; a client
     *  that accepted neither (identity, br-only, gzip;q=0, ...) gets
     *  identity upstream so it never receives a refused encoding. */
    public static String upstreamAcceptEncoding(String clientAe) {
        if (clientAe == null || clientAe.trim().isEmpty())
            return "gzip, deflate";
        java.util.Map<String, Double> q = new java.util.HashMap<>();
        for (String part : clientAe.split(",")) {
            String[] seg = part.trim().split(";");
            if (seg.length == 0 || seg[0].trim().isEmpty()) continue;
            double v = 1.0;
            for (int i = 1; i < seg.length; i++) {
                String p = seg[i].trim().toLowerCase(Locale.ROOT);
                if (p.startsWith("q=")) {
                    try { v = Double.parseDouble(p.substring(2)); }
                    catch (Exception ignored) { v = 0; }
                }
            }
            q.put(seg[0].trim().toLowerCase(Locale.ROOT), v);
        }
        StringBuilder sb = new StringBuilder();
        for (String enc : new String[]{"gzip", "deflate"}) {
            Double v = q.get(enc);
            if (v == null) v = q.get("*");
            if (v != null && v > 0) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(enc);
            }
        }
        return sb.length() > 0 ? sb.toString() : "identity";
    }
    /** True when host is localhost or resolves to any private address.
     *  Used to refuse LAN-client CONNECT/SOCKS5 before the success reply
     *  is sent (vc828: clients got "200 Connection Established" / SOCKS
     *  success, then a dead tunnel, for SSRF-guarded targets). Unknown
     *  hosts return false; DNS failure is reported by the caller and
     *  connectOrigin re-checks at dial time. */
    public static boolean hostResolvesPrivate(String host) {
        if (host == null || host.trim().isEmpty()) return true;
        String h = host.trim();
        if (h.startsWith("[") && h.endsWith("]"))
            h = h.substring(1, h.length() - 1);
        if (h.equalsIgnoreCase("localhost")
                || h.toLowerCase(Locale.ROOT).endsWith(".localhost"))
            return true;
        try {
            for (InetAddress a : InetAddress.getAllByName(h))
                if (isPrivateAddr(a)) return true;
            return false;
        } catch (Exception e) {
            return false;
        }
    }
    private boolean ssrfBlocked(String host) {
        if (!Boolean.TRUE.equals(nonlocalClient.get())) return false;
        Store.Settings st = store.settings;
        if (upstreamUsable(st)) {
            // The upstream dials by name: fake-IP/CGNAT answers from the
            // local resolver are not the real target and must not block
            // (batchF H1); true private / localhost still block. A name
            // only the upstream can resolve passes here and is judged
            // again in connectOrigin.
            String h = host == null ? "" : host.trim();
            if (h.startsWith("[") && h.endsWith("]"))
                h = h.substring(1, h.length() - 1);
            if (h.isEmpty() || h.equalsIgnoreCase("localhost")
                    || h.toLowerCase(Locale.ROOT).endsWith(".localhost"))
                return true;
            try {
                for (InetAddress a : InetAddress.getAllByName(h))
                    if (isPrivateAddr(a) && !isFakeIpOrCgnatAddr(a)) return true;
                return false;
            } catch (Exception e) {
                return false;
            }
        }
        // Hosts mapping is what will actually be dialed direct: a public
        // name mapped to loopback/private must block LAN clients here,
        // before the CONNECT 200 / SOCKS success reply (batchF H3).
        String hostsIp = st.hostsResolve(host);
        if (hostsIp != null) {
            try { return isPrivateAddr(InetAddress.getByName(hostsIp)); }
            catch (Exception e) { return true; }
        }
        return hostResolvesPrivate(host);
    }
    private Socket connectOrigin(String host, int port) throws IOException {
        Store.Settings st = store.settings;
        boolean ssrfExempt = (host.toLowerCase(Locale.ROOT) + ":" + port)
                .equals(reverseTarget.get());
        // Fail closed (batchF H2): upstream switched on but misconfigured
        // must error, never silently dial direct -- even for private
        // targets that would have bypassed a working upstream. The
        // user-configured reverse target never uses the upstream.
        if (st.upstreamOn && !ssrfExempt) {
            String cfgErr = upstreamConfigError(st);
            if (cfgErr != null) throw new IOException(cfgErr);
        }
        if (!ssrfExempt && Boolean.TRUE.equals(nonlocalClient.get())
                && (host.equalsIgnoreCase("localhost"))) {
            throw new IOException("已拦截：局域网客户端不能访问本机地址");
        }
        if (!ssrfExempt && Boolean.TRUE.equals(nonlocalClient.get())) {
            // SSRF guard applies upstream too: resolve locally and refuse
            // private targets before handing the name to the upstream.
            try {
                InetAddress[] resolved = InetAddress.getAllByName(host);
                boolean anyPrivate = false;
                for (InetAddress a : resolved)
                    if (isPrivateAddr(a)
                            && !(upstreamUsable(st) && isFakeIpOrCgnatAddr(a)))
                        anyPrivate = true;
                if (anyPrivate || resolved.length == 0)
                    throw new IOException("已拦截：局域网客户端不能访问本机/内网地址 " + host);
            } catch (java.net.UnknownHostException e) {
                String hostsIp0 = st.hostsResolve(host);
                if (hostsIp0 != null && !upstreamUsable(st)) {
                    // Name exists only in the Hosts mapping: judge the
                    // mapped address, not DNS (batchF H1/H3).
                    InetAddress ha;
                    try { ha = InetAddress.getByName(hostsIp0); }
                    catch (Exception bad) { throw e; }
                    if (isPrivateAddr(ha))
                        throw new IOException("已拦截：局域网客户端不能访问本机/内网地址 " + host);
                } else if (upstreamUsable(st)) {
                    // Name only resolvable upstream: still block literal
                    // private IPs / localhost spellings.
                    if (host.equalsIgnoreCase("localhost")
                            || host.startsWith("127.") || host.equals("::1")
                            || host.startsWith("10.") || host.startsWith("192.168.")
                            || host.startsWith("169.254.")
                            || host.matches("[0-9]+") || host.toLowerCase(Locale.ROOT).startsWith("0x")
                            || host.matches("0[0-9]+(\\.[0-9]+)*"))
                        throw new IOException("已拦截：局域网客户端不能访问本机/内网地址 " + host);
                } else throw e;
            }
        }
        boolean bypassUpstream = ssrfExempt;
        if (!bypassUpstream && upstreamUsable(st)) {
            // Private/loopback targets must not be handed to a secondary
            // upstream (it would resolve/connect inside its own network).
            // Fake-IP (198.18/15) and CGNAT (100.64/10) answers are how
            // fake-IP DNS names public hosts: they go to the upstream by
            // name, never bypass to a direct dial of the fake address.
            try {
                for (InetAddress a : InetAddress.getAllByName(host))
                    if (isPrivateAddr(a) && !isFakeIpOrCgnatAddr(a)) {
                        bypassUpstream = true; break;
                    }
            } catch (java.net.UnknownHostException ignored) {}
            if (host.equalsIgnoreCase("localhost")) bypassUpstream = true;
        }
        if (!bypassUpstream && upstreamUsable(st)) {
            Socket s = track(new Socket());
            try {
                if (protector != null && !protector.protect(s)) throw new IOException("protect failed");
                setTimeout(s, SO_TIMEOUT_MS);
                s.connect(new InetSocketAddress(st.upstreamHost.trim(), st.upstreamPort), 15000);
                s.setTcpNoDelay(true);
                if ("SOCKS5".equals(st.upstreamType)) socks5Handshake(st, s, host, port);
                else if ("HTTP CONNECT".equals(st.upstreamType)
                        || "HTTP".equals(st.upstreamType))
                    httpConnectHandshake(st, s, host, port);
                else throw new IOException("二级代理类型无效: " + st.upstreamType);
                return s;
            } catch (IOException | RuntimeException e) {
                closeQuiet(s); // handshake failure must not leak the socket
                throw e;
            }
        }
        String hostsIp = st.hostsResolve(host);
        if (hostsIp != null) {
            // LAN clients must not ride a Hosts mapping into this
            // device's loopback/private services (batchF H3); the
            // user-configured reverse target stays exempt.
            if (!ssrfExempt && Boolean.TRUE.equals(nonlocalClient.get())
                    && isPrivateAddr(InetAddress.getByName(hostsIp)))
                throw new IOException("已拦截：局域网客户端不能访问本机/内网地址 " + host);
            // Hosts 映射优先于 DNS（SNI/Host 头仍用原域名）
            Socket s = track(new Socket());
            try {
                if (protector != null && !protector.protect(s)) throw new IOException("protect failed");
                setTimeout(s, SO_TIMEOUT_MS);
                s.connect(new InetSocketAddress(InetAddress.getByName(hostsIp), port), 8000);
                s.setTcpNoDelay(true);
                return s;
            } catch (IOException e) { closeQuiet(s); throw e; }
        }
        // Try every resolved address, IPv4 first: some networks return AAAA
        // records that refuse connections while A works.
        InetAddress[] addrs = InetAddress.getAllByName(host);
        if (!ssrfExempt && Boolean.TRUE.equals(nonlocalClient.get())) {
            // LAN clients must not reach this device's loopback/private
            // services (e.g. MCP) or the LAN through the proxy (SSRF).
            java.util.List<InetAddress> pub = new java.util.ArrayList<>();
            for (InetAddress a : addrs) if (!isPrivateAddr(a)) pub.add(a);
            if (pub.isEmpty()) throw new IOException("已拦截：局域网客户端不能访问本机/内网地址 " + host);
            addrs = pub.toArray(new InetAddress[0]);
        }
        java.util.Arrays.sort(addrs, (a, b) ->
            Boolean.compare(a instanceof Inet6Address, b instanceof Inet6Address));
        IOException last = null;
        for (InetAddress addr : addrs) {
            Socket s = track(new Socket());
            try {
                if (protector != null && !protector.protect(s)) throw new IOException("protect failed");
                setTimeout(s, SO_TIMEOUT_MS);
                s.connect(new InetSocketAddress(addr, port), addrs.length > 2 ? 4000 : 8000);
                s.setTcpNoDelay(true);
                return s;
            } catch (IOException e) {
                last = e;
                closeQuiet(s);
            }
        }
        throw last != null ? last : new IOException("no address for " + host);
    }
    static void socks5Handshake(Store.Settings st, Socket s, String host, int port) throws IOException {
        OutputStream out = s.getOutputStream();
        InputStream in = s.getInputStream();
        String user = st.upstreamUser, pass = st.upstreamPass;
        boolean auth = user != null && !user.isEmpty();
        out.write(auth ? new byte[]{5, 2, 0, 2} : new byte[]{5, 1, 0}); out.flush();
        byte[] resp = readN(in, 2);
        if (resp[0] != 5) throw new IOException("SOCKS5 upstream auth rejected");
        if (resp[1] == 2) {
            if (!auth) throw new IOException("SOCKS5 upstream requires auth");
            byte[] ub = user.getBytes(StandardCharsets.UTF_8);
            byte[] pb = (pass == null ? "" : pass).getBytes(StandardCharsets.UTF_8);
            if (ub.length > 255 || pb.length > 255) throw new IOException("SOCKS5 credential too long");
            ByteArrayOutputStream a = new ByteArrayOutputStream();
            a.write(1); a.write(ub.length); a.write(ub); a.write(pb.length); a.write(pb);
            out.write(a.toByteArray()); out.flush();
            byte[] ar = readN(in, 2);
            if (ar[1] != 0) throw new IOException("SOCKS5 upstream username/password rejected");
        } else if (resp[1] != 0) throw new IOException("SOCKS5 upstream auth rejected");
        byte[] hb = host.getBytes(StandardCharsets.UTF_8);
        if (hb.length > 255) throw new IOException("SOCKS5 host too long");
        ByteArrayOutputStream req = new ByteArrayOutputStream();
        req.write(new byte[]{5, 1, 0, 3, (byte) hb.length});
        req.write(hb);
        req.write((port >> 8) & 0xff); req.write(port & 0xff);
        out.write(req.toByteArray()); out.flush();
        byte[] head = readN(in, 4);
        if (head[1] != 0) throw new IOException("SOCKS5 upstream connect failed: " + head[1]);
        int atyp = head[3] & 0xff;
        if (atyp == 1) readN(in, 6);
        else if (atyp == 3) { int len = in.read(); readN(in, len + 2); }
        else if (atyp == 4) readN(in, 18);
        else throw new IOException("SOCKS5 upstream bad atyp: " + atyp);
    }
    static void httpConnectHandshake(Store.Settings st, Socket s, String host, int port) throws IOException {
        OutputStream out = s.getOutputStream();
        String target = authority(host, port, -1);
        StringBuilder cb = new StringBuilder("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n");
        String user = st.upstreamUser;
        if (user != null && !user.isEmpty()) {
            String cred = user + ":" + (st.upstreamPass == null ? "" : st.upstreamPass);
            cb.append("Proxy-Authorization: Basic ").append(java.util.Base64.getEncoder()
                    .encodeToString(cred.getBytes(StandardCharsets.UTF_8))).append("\r\n");
        }
        cb.append("\r\n");
        out.write(cb.toString().getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
        // Head only, byte-wise on the raw stream: a 200 CONNECT response
        // has no body; reading a body would wait for close and a buffered
        // stream would swallow the origin's first TLS bytes.
        Http.Message resp = Http.readHead(s.getInputStream());
        if (resp == null || Http.statusCode(resp.startLine) / 100 != 2)
            throw new IOException("HTTP upstream CONNECT failed");
    }
    private static byte[] readN(InputStream in, int n) throws IOException {
        if (n < 0 || n > 65536) throw new IOException("bad length: " + n);
        byte[] b = new byte[n]; int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r == -1) throw new EOFException("upstream eof");
            off += r;
        }
        return b;
    }

    // ---------- proxy-protocol entry ----------
    private void handleProxyClient(Socket client) {
        if (Boolean.getBoolean("yc.debug")) System.err.println("YC proxy client " + client.getRemoteSocketAddress());
        long connId = nextConnectionId.incrementAndGet();
        track(client);
        setTimeout(client, SO_TIMEOUT_MS);
        try {
            client.setTcpNoDelay(true);
            String remoteIp = client.getInetAddress().getHostAddress();
            clients.merge(remoteIp,1,Integer::sum);
            store.log("代理客户端连接 " + remoteIp);
            Store.Settings st = store.settings;
            boolean isLocal = !Boolean.getBoolean("yc.test.nonlocal") && (remoteIp.equals("127.0.0.1") || remoteIp.equals("::1"));
            nonlocalClient.set(!isLocal);
            if (st.accessOn && !isLocal && !st.accessAllow.trim().isEmpty()) {
                boolean allowed = false;
                for (String ip : st.accessAllow.split("[,\\s]+"))
                    if (ip.trim().equals(remoteIp)) allowed = true;
                if (!allowed) { client.close(); return; }
            }
            PeekInputStream peek = new PeekInputStream(client.getInputStream(), client);
            byte[] head = peek.peek(1, 5000);
            if (head.length > 0 && head[0] == 0x05) { handleSocks5(client, peek, connId); return; }
            InputStream in = peek; // no buffering: CONNECT must not over-read ClientHello
            OutputStream out = client.getOutputStream();
            // Head first: LAN token auth runs before any body is read, so an
            // unauthenticated client cannot make us buffer a 32MB body.
            Http.Message first = Http.readHead(in);
            if (Boolean.getBoolean("yc.debug")) System.err.println("YC proxy first=" + (first == null ? null : first.startLine));
            // access token check (LAN proxy)
            if (st.accessOn && !isLocal && !st.accessToken.isEmpty()) {
                String auth = first == null ? null : first.header("Proxy-Authorization");
                boolean ok = false;
                if (auth != null) {
                    if (auth.equals("Bearer " + st.accessToken)) ok = true;
                    else if (auth.startsWith("Basic ")) {
                        try {
                            String decoded = new String(Base64.getDecoder().decode(auth.substring(6)), StandardCharsets.UTF_8);
                            if (decoded.endsWith(":" + st.accessToken) || decoded.equals(st.accessToken)) ok = true;
                        } catch (Exception ignored) {}
                    }
                }
                if (!ok) {
                    out.write(("HTTP/1.1 407 Proxy Authentication Required\r\n"
                        + "Proxy-Authenticate: Basic realm=\"YuCapture\"\r\nContent-Length: 0\r\n\r\n")
                        .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush(); client.close(); return;
                }
            }
            if (first == null) { client.close(); return; }
            // Body stays pending: serveHttp streams large uploads to the
            // origin chunk-by-chunk unless a rule needs it buffered.
            // CONNECT has no body; its "body" bytes are the ClientHello.
            String[] parts = first.startLine.split(" ");
            if (parts.length < 2) { client.close(); return; }
            String method = parts[0], target = parts[1];
            if (method.equalsIgnoreCase("CONNECT")) {
                String host; int port = 443;
                if (target.startsWith("[")) { // IPv6 literal: [::1] or [::1]:443
                    int close = target.indexOf(']');
                    if (close < 0) { writeBadRequest(out); client.close(); return; }
                    host = target.substring(1, close);
                    if (close + 1 < target.length() && target.charAt(close + 1) == ':')
                        port = parseInt(target.substring(close + 2), 443);
                } else if (target.indexOf(':') == target.lastIndexOf(':')
                        && target.lastIndexOf(':') > 0) {
                    int c = target.lastIndexOf(':');
                    host = target.substring(0, c);
                    port = parseInt(target.substring(c + 1), 443);
                } else {
                    host = target; // bare hostname or unbracketed IPv6, default port
                }
                if (host == null || host.trim().isEmpty()) {
                    writeBadRequest(out); client.close(); return;
                }
                host = host.trim();
                // Port must be numeric 1-65535; never silently coerce.
                String portStr=null;
                if(target.startsWith("[")){int cl=target.indexOf(']');
                    if(cl+1<target.length()&&target.charAt(cl+1)==':')portStr=target.substring(cl+2);}
                else if(target.indexOf(':')==target.lastIndexOf(':')&&target.lastIndexOf(':')>0)
                    portStr=target.substring(target.lastIndexOf(':')+1);
                if(portStr!=null){
                    try{port=Integer.parseInt(portStr.trim());
                        if(port<1||port>65535)throw new NumberFormatException();}
                    catch(Exception e){writeBadRequest(out);client.close();return;}
                }
                // 屏蔽管理-域名: refuse CONNECT itself (works even when
                // the host is on the decrypt-bypass list). The configured
                // block mode applies here too, not just in the HTTP stage:
                // disconnect = cut with no bytes, empty = established
                // tunnel that immediately EOFs (empty response), else 403.
                if (store.settings.blockDomainHit(host)) {
                    store.settings.blockHits++;
                    String bmode=store.settings.blockMode==null?"403"
                        :store.settings.blockMode.trim();
                    Record br = store.newRecord();
                    br.method="CONNECT"; br.scheme="https"; br.host=host;
                    br.url="https://"+host+(port==443?"":":"+port);
                    br.protocol="TLS"; br.state="失败";
                    br.statusCode=bmode.equals("empty")?200:403;
                    br.statusText=bmode.equals("empty")?"OK":"Forbidden";
                    br.note="屏蔽管理-域名 "+host
                        +(bmode.equals("disconnect")?"（断开连接）"
                          :bmode.equals("empty")?"（空响应）":"");
                    br.reqStart=System.currentTimeMillis(); br.respEnd=br.reqStart;
                    if (store.shouldRecord(host)) store.add(br);
                    if (bmode.equals("disconnect")) {
                        client.close(); return;
                    }
                    out.write((bmode.equals("empty")
                        ?"HTTP/1.1 200 Connection Established\r\n\r\n"
                        :"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                        .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush(); client.close(); return;
                }
                // Misconfigured secondary proxy: 502 before the 200,
                // never a fake established tunnel / silent direct (H2).
                if (store.settings.upstreamOn
                        && upstreamConfigError(store.settings) != null) {
                    out.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
                        .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();client.close();return;
                }
                // Resolve before 200: unreachable host gets 502, not a
                // fake established tunnel that dies on first byte. Skip
                // the local lookup when the upstream will resolve by
                // name or a Hosts mapping applies: upstream-only and
                // Hosts-only names must not 502 here, and local DNS
                // must not leak names the upstream was meant to hide.
                if (!upstreamUsable(store.settings)
                        && store.settings.hostsResolve(host) == null) {
                    try{InetAddress.getAllByName(host);}
                    catch(Exception e){
                        out.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
                            .getBytes(StandardCharsets.ISO_8859_1));
                        out.flush();client.close();return;
                    }
                }
                // SSRF guard before the 200: a LAN client CONNECTing to
                // this device's loopback/private services must get a
                // refusal, not an established-then-dead tunnel.
                if (ssrfBlocked(host)) {
                    out.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
                        .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();client.close();return;
                }
                out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
                handleTlsOrTunnel(client, in, out, host, port, "", "", null, peek.remainingBuffered(), "HTTP CONNECT", connId);
            } else {
                // absolute-form http://host/path
                URI uri = URI.create(target);
                String host = uri.getHost();
                String scheme = uri.getScheme() == null ? "http" : uri.getScheme().toLowerCase(Locale.ROOT);
                if (!scheme.equals("http") && !scheme.equals("https"))
                    throw new IOException("unsupported proxy scheme " + scheme);
                int port = uri.getPort() > 0 ? uri.getPort() : (scheme.equals("https") ? 443 : 80);
                String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
                if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();
                first.startLine = method + " " + path + " HTTP/1.1";
                serveHttp(client, in, out, scheme, host, port, first, null, "", "", null, "HTTP 代理", connId, "", true);
            }
        } catch (Throwable e) {
            store.log("代理连接异常: " + e);
            closeQuiet(client);
        } finally {
            nonlocalClient.remove();
            active.remove(client);
            String rip = client.getInetAddress() == null ? "" : client.getInetAddress().getHostAddress();
            clients.computeIfPresent(rip, (k, v) -> v > 1 ? v - 1 : null);
        }
    }

    // ---------- SOCKS5 entry (LAN proxy) ----------
    private void handleSocks5(Socket client, InputStream in, long connId) throws Exception {
        OutputStream out = client.getOutputStream();
        int ver = in.read(); int nMethods = in.read();
        if (ver != 5 || nMethods < 0) { client.close(); return; }
        byte[] methods = readN(in, nMethods);
        Store.Settings st = store.settings;
        boolean needAuth = st.accessOn && !st.accessToken.isEmpty()
                && (Boolean.getBoolean("yc.test.nonlocal") || !client.getInetAddress().isLoopbackAddress());
        boolean hasUserPass = false, hasNoAuth = false;
        for (byte m : methods) { if (m == 2) hasUserPass = true; if (m == 0) hasNoAuth = true; }
        if (needAuth) {
            if (!hasUserPass) { out.write(new byte[]{5, (byte) 0xff}); out.flush(); client.close(); return; }
            out.write(new byte[]{5, 2}); out.flush();
            int aver = in.read(); int ulen = in.read();
            String user = new String(readN(in, ulen), StandardCharsets.UTF_8);
            int plen = in.read();
            String pass = new String(readN(in, plen), StandardCharsets.UTF_8);
            boolean ok = pass.equals(st.accessToken) || user.equals(st.accessToken);
            out.write(new byte[]{1, (byte) (ok ? 0 : 1)}); out.flush();
            if (!ok) { client.close(); return; }
        } else if (!hasNoAuth) {
            // Client offered no no-auth method: selecting 0 anyway is a
            // protocol violation strict clients reject (vc828 batch2).
            out.write(new byte[]{5, (byte) 0xff}); out.flush();
            client.close(); return;
        } else {
            out.write(new byte[]{5, 0}); out.flush();
        }
        int rver = in.read(); int cmd = in.read(); in.read(); int atyp = in.read();
        String host; 
        if (atyp == 1) {
            byte[] a = readN(in, 4);
            host = (a[0]&0xff)+"."+(a[1]&0xff)+"."+(a[2]&0xff)+"."+(a[3]&0xff);
        } else if (atyp == 3) {
            int len = in.read();
            host = new String(readN(in, len), StandardCharsets.UTF_8);
        } else if (atyp == 4) {
            byte[] a = readN(in, 16);
            host = InetAddress.getByAddress(a).getHostAddress();
        } else { client.close(); return; }
        byte[] portBytes = readN(in, 2);
        int port = ((portBytes[0]&0xff) << 8) | (portBytes[1]&0xff);
        if (cmd == 3) { // UDP ASSOCIATE
            handleSocks5Udp(client, in, out, connId);
            return;
        }
        if (cmd != 1) {
            out.write(new byte[]{5, 7, 0, 1, 0,0,0,0, 0,0}); out.flush(); client.close(); return;
        }
        if (store.settings.upstreamOn
                && upstreamConfigError(store.settings) != null) {
            out.write(new byte[]{5, 1, 0, 1, 0,0,0,0, 0,0});
            out.flush(); client.close(); return;
        }
        // Same skip as CONNECT: upstream/Hosts-resolved names must not
        // fail the local pre-resolve (batchF H1).
        if (!upstreamUsable(store.settings)
                && store.settings.hostsResolve(host) == null) {
            try{InetAddress.getAllByName(host);}
            catch(Exception e){
                out.write(new byte[]{5, 4, 0, 1, 0,0,0,0, 0,0}); out.flush(); client.close(); return;
            }
        }
        // SSRF guard before the success reply (rep 2 = not allowed).
        if (ssrfBlocked(host)) {
            out.write(new byte[]{5, 2, 0, 1, 0,0,0,0, 0,0});
            out.flush(); client.close(); return;
        }
        out.write(new byte[]{5, 0, 0, 1, 0,0,0,0, 0,0}); out.flush();
        // reuse transparent handling: peek TLS SNI / HTTP, else tunnel
        PeekInputStream peek = new PeekInputStream(in, client);
        byte[] h = peek.peek(1024);
        if (h.length > 0 && h[0] == 0x16) {
            String sni = parseSni(h);
            handleTlsOrTunnel(client, peek, out, sni != null ? sni : host, port, "", "", null, peek.remainingBuffered(), "SOCKS5", connId);
        } else if (looksHttp(h)) {
            serveHttp(client, peek, out, "http", host, port, null, null, "", "", null, "SOCKS5", connId);
        } else {
            Socket origin = connectOrigin(host, port);
            tunnel(client, peek, origin);
        }
    }

    /** SOCKS5 UDP ASSOCIATE: relay datagrams until the TCP control
     *  connection closes. Client source must match the control peer IP;
     *  nonlocal clients get the same SSRF guard as TCP. */
    private void handleSocks5Udp(Socket client, InputStream in, OutputStream out,
                                 long connId) throws Exception {
        DatagramSocket relay = new DatagramSocket();
        try {
            if (protectorUdp != null) protectorUdp.protect(relay);
            InetAddress bindAddr = client.getLocalAddress();
            byte[] ba = bindAddr.getAddress();
            ByteArrayOutputStream resp = new ByteArrayOutputStream();
            resp.write(new byte[]{5, 0, 0, (byte) (ba.length == 16 ? 4 : 1)});
            resp.write(ba);
            resp.write((relay.getLocalPort() >> 8) & 0xff);
            resp.write(relay.getLocalPort() & 0xff);
            out.write(resp.toByteArray());
            out.flush();
            final InetAddress clientIp = client.getInetAddress();
            final boolean nonlocal = Boolean.TRUE.equals(nonlocalClient.get());
            final java.util.concurrent.atomic.AtomicBoolean open =
                    new java.util.concurrent.atomic.AtomicBoolean(true);
            // control connection watcher: EOF/error ends the association
            Thread watcher = new Thread(() -> {
                try {
                    while (true) {
                        try { if (in.read() == -1) break; }
                        catch (java.net.SocketTimeoutException e) { continue; }
                    }
                } catch (Exception ignored) {}
                open.set(false);
                relay.close();
            }, "yc-socks-udp-watch");
            watcher.setDaemon(true);
            watcher.start();
            Map<String, InetSocketAddress> peers = new ConcurrentHashMap<>();
            byte[] buf = new byte[65535];
            relay.setSoTimeout(60000);
            long lastActivity = System.currentTimeMillis();
            while (open.get() && running) {
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                try { relay.receive(pkt); }
                catch (java.net.SocketTimeoutException e) {
                    if (System.currentTimeMillis() - lastActivity > 600000) break; // control conn governs; 10min idle cap
                    continue;
                } catch (Exception e) { break; }
                lastActivity = System.currentTimeMillis();
                byte[] data = pkt.getData();
                int len = pkt.getLength();
                if (pkt.getAddress().equals(clientIp) && len >= 10
                        && data[0] == 0 && data[1] == 0 && data[2] == 0) {
                    // client -> target: parse SOCKS UDP header
                    int atyp = data[3] & 0xff;
                    String host = null;
                    int off = 4;
                    try {
                        if (atyp == 1 && len >= 10) {
                            host = (data[4] & 0xff) + "." + (data[5] & 0xff) + "."
                                    + (data[6] & 0xff) + "." + (data[7] & 0xff);
                            off = 8;
                        } else if (atyp == 3 && len >= 5) {
                            int hl = data[4] & 0xff;
                            if (len < 5 + hl + 2) continue;
                            host = new String(data, 5, hl, StandardCharsets.UTF_8);
                            off = 5 + hl;
                        } else if (atyp == 4 && len >= 22) {
                            host = InetAddress.getByAddress(
                                    Arrays.copyOfRange(data, 4, 20)).getHostAddress();
                            off = 20;
                        }
                    } catch (Exception ignored) {}
                    if (host == null || off + 2 > len) continue;
                    int port = ((data[off] & 0xff) << 8) | (data[off + 1] & 0xff);
                    InetAddress target;
                    try { target = InetAddress.getByName(host); }
                    catch (Exception e) { continue; }
                    if (nonlocal && isPrivateAddr(target)) continue; // SSRF guard
                    if (peers.size() >= 256) peers.clear(); // bound memory
                    peers.put(target.getHostAddress() + ":" + port,
                            new InetSocketAddress(pkt.getAddress(), pkt.getPort()));
                    try {
                        relay.send(new DatagramPacket(data, off + 2, len - off - 2, target, port));
                    } catch (Exception sendErr) { continue; }
                } else {
                    // target -> client: wrap with SOCKS UDP header
                    InetSocketAddress clientAddr = peers.get(
                            pkt.getAddress().getHostAddress() + ":" + pkt.getPort());
                    if (clientAddr == null) continue;
                    byte[] src = pkt.getAddress().getAddress();
                    ByteArrayOutputStream wrap = new ByteArrayOutputStream();
                    wrap.write(new byte[]{0, 0, 0, (byte) (src.length == 16 ? 4 : 1)});
                    wrap.write(src);
                    wrap.write((pkt.getPort() >> 8) & 0xff);
                    wrap.write(pkt.getPort() & 0xff);
                    wrap.write(data, 0, len);
                    byte[] wb = wrap.toByteArray();
                    try { relay.send(new DatagramPacket(wb, wb.length, clientAddr)); }
                    catch (Exception sendErr) { continue; }
                }
            }
        } finally {
            relay.close();
            closeQuiet(client);
        }
    }

    // ---------- transparent (VPN) entry ----------
    public void handleTunneled(Socket client, String destIp, int destPort,
                               String appName, String appId) {
        track(client);
        setTimeout(client, SO_TIMEOUT_MS);
        final long gen = generation;
        try {
            pool.execute(() -> {
            if (!running || generation != gen) { closeQuiet(client); return; }
            nonlocalClient.set(false);
            long connId = nextConnectionId.incrementAndGet();
            try {
                PeekInputStream in = new PeekInputStream(client.getInputStream(), client);
                OutputStream out = client.getOutputStream();
                byte[] head = in.peek(1024, (destPort==443||destPort==80||destPort==8080||destPort==8443)?5000:600);
                if (head.length > 0 && head[0] == 0x16) {
                    String sni = parseSni(head);
                    String host = sni != null ? sni : destIp;
                    handleTlsOrTunnel(client, in, out, host, destPort, appName, appId, destIp, in.remainingBuffered(), "VPN 直通", connId);
                } else if (looksHttp(head)) {
                    serveHttp(client, in, out, "http", null, destPort, null, null,
                            appName, appId, destIp, "VPN 直通", connId);
                } else {
                    Socket origin = connectOrigin(destIp, destPort);
                    tunnel(client, in, origin);
                }
            } catch (Exception e) {
                closeQuiet(client);
            } finally {
                active.remove(client);
            }
            });
        } catch (RejectedExecutionException e) {
            closeQuiet(client); // pool+queue full
            store.log("代理连接过多，已拒绝 TUN 连接");
        }
    }

    /** Layer TLS server over client. Android Conscrypt does not support
     *  createSocket(Socket, InputStream, boolean), so when bytes were
     *  already peeked (ClientHello) relay through a loopback pair.
     *  On any failure every socket created here (listener/relay/inner) is
     *  closed before rethrowing; the caller owns closing {@code client}. */
    private SSLSocket wrapTls(SSLSocketFactory f, Socket client, byte[] consumed,
                              String host, int port) throws IOException {
        if (consumed == null || consumed.length == 0)
            return (SSLSocket) f.createSocket(client, host, port, true);
        ServerSocket ss = null;
        Socket relay = null, inner = null;
        try {
            ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
            relay = track(new Socket());
            setTimeout(relay, LONG_SO_TIMEOUT_MS);
            relay.connect(new InetSocketAddress("127.0.0.1", ss.getLocalPort()), 3000);
            inner = track(ss.accept());
            ss.close(); ss = null;
            relay.setTcpNoDelay(true); inner.setTcpNoDelay(true);
            // Long-lived decrypted connections (WS/SSE/h2 idle) must not
            // be killed by the 60s handshake timeout on the real client
            // socket feeding the relay, nor on the inner TLS socket.
            setTimeout(client, LONG_SO_TIMEOUT_MS);
            setTimeout(inner, LONG_SO_TIMEOUT_MS);
            final Socket relayF = relay;
            Thread up = new Thread(() -> {
                try {
                    OutputStream o = relayF.getOutputStream();
                    o.write(consumed); o.flush();
                    InputStream i = client.getInputStream();
                    byte[] buf = new byte[16384]; int r;
                    while ((r = i.read(buf)) != -1) { o.write(buf, 0, r); o.flush(); }
                } catch (IOException ignored) {}
                try { relayF.shutdownOutput(); } catch (IOException ignored) {}
            }, "yc-tls-relay-up");
            Thread down = new Thread(() -> {
                try {
                    InputStream i = relayF.getInputStream();
                    OutputStream o = client.getOutputStream();
                    byte[] buf = new byte[16384]; int r;
                    while ((r = i.read(buf)) != -1) { o.write(buf, 0, r); o.flush(); }
                } catch (IOException ignored) {}
                try { client.shutdownOutput(); } catch (IOException ignored) {}
                closeQuiet(relayF); // TLS side done: don't leave relay half-open
            }, "yc-tls-relay-down");
            runAux(up, () -> { closeQuiet(client); closeQuiet(relayF); });
            runAux(down, () -> { closeQuiet(client); closeQuiet(relayF); });
            return (SSLSocket) f.createSocket(inner, host, port, true);
        } catch (IOException | RuntimeException e) {
            closeQuiet(inner);
            closeQuiet(relay);
            if (ss != null) try { ss.close(); } catch (IOException ignored) {}
            if (e instanceof IOException) throw (IOException) e;
            throw new IOException(e);
        }
    }

    /** True only for certificate-validation rejections by the client
     *  (TLS alert certificate_unknown/bad_certificate/unknown_ca/... from
     *  CA distrust or pinning). Disconnects, timeouts, resets and protocol
     *  errors are transient/config issues and must not bypass the host. */
    static boolean isCertRejection(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            String m = (t.getClass().getName() + " " + String.valueOf(t.getMessage()))
                    .toLowerCase(Locale.ROOT);
            if (m.contains("certificate") || m.contains("unknown_ca")
                    || m.contains("bad_certificate") || m.contains("cert_unknown")
                    || m.contains("untrusted"))
                return true;
        }
        return false;
    }

    private void handleTlsOrTunnel(Socket client, InputStream in, OutputStream out,
                                   String host, int port, String appName, String appId,
                                   String destIp, byte[] consumed,
                                   String proxyProtocol, long connId) throws Exception {
        // 屏蔽管理-域名 (VPN/TUN/SOCKS entry): cut before any tunnel/MITM.
        // No HTTP response channel exists here, so disconnect and empty
        // both end as an immediate close (empty = EOF with no bytes,
        // which is what the client sees); 403 likewise cannot be sent
        // on a raw TLS stream. The record note carries the mode so the
        // configured behavior is at least visible/truthful, and the
        // HTTP CONNECT entry above implements all three on the wire.
        if (store.settings.blockDomainHit(host)) {
            store.settings.blockHits++;
            String bmode=store.settings.blockMode==null?"403"
                :store.settings.blockMode.trim();
            Record br = store.newRecord();
            br.appName=appName; br.appId=appId; br.connectionId=connId; br.proxyProtocol=proxyProtocol;
            br.method="CONNECT"; br.scheme="https"; br.host=host;
            br.url="https://"+host+(port==443?"":":"+port);
            br.protocol="TLS"; br.state="失败";
            br.statusCode=bmode.equals("empty")?200:403;
            br.statusText=bmode.equals("empty")?"OK":"Forbidden";
            br.note="屏蔽管理-域名 "+host
                +(bmode.equals("disconnect")?"（断开连接）"
                  :bmode.equals("empty")?"（空响应）":"");
            br.reqStart=System.currentTimeMillis(); br.respEnd=br.reqStart;
            if (store.shouldRecord(host)) store.add(br);
            closeQuiet(client);
            return;
        }
        // 暂停记录 / 永不记录名单: tunnel raw, generate NO record at all
        // (unlike 永不解密 below, which still records a 直通 entry). The
        // client negotiates TLS directly with the origin; an already-open
        // tunnel stays unrecorded until it reconnects after resume.
        if (!store.shouldRecord(host)) {
            Socket origin;
            if (destIp != null && !destIp.equals(host)) {
                try { origin = connectOrigin(destIp, port); }
                catch (IOException e) { origin = connectOrigin(host, port); }
            } else origin = connectOrigin(host, port);
            tunnel(client, in, origin);
            return;
        }
        boolean decrypt = store.settings.shouldDecrypt(host)
                && !store.isSessionBypass(host);
        if (!decrypt) {
            Record r = store.newRecord();
            r.appName = appName; r.appId = appId;
            r.connectionId = connId; r.proxyProtocol = proxyProtocol;
            r.method = "CONNECT"; r.scheme = "https"; r.host = host;
            r.url = "https://" + host + (port == 443 ? "" : ":" + port);
            r.protocol = "TLS 直通"; r.state = "直通";
            r.note = store.settings.decrypt ? "绕行名单，未解密" : "增强模式已关，未解密";
            r.reqStart = System.currentTimeMillis();
            if (store.shouldRecord(host)) store.add(r); // paused mid-connect race
            Socket origin;
            if (destIp != null && !destIp.equals(host)) {
                try { origin = connectOrigin(destIp, port); }
                catch (IOException e) { origin = connectOrigin(host, port); }
            } else origin = connectOrigin(host, port);
            r.serverAddr = origin.getRemoteSocketAddress().toString();
            r.clientAddr = client.getRemoteSocketAddress().toString();
            tunnel(client, in, origin);
            r.respEnd = System.currentTimeMillis();
            store.notifyChanged();
            return;
        }
        // MITM: TLS server side with leaf cert
        SSLSocket tls = null;
        try {
            SSLSocketFactory f = ca.serverContext(host).getSocketFactory();
            tls = track(wrapTls(f, client, consumed, host, port));
            setTimeout(tls, SO_TIMEOUT_MS); // bound the handshake + idle reads
            SSLParameters params = tls.getSSLParameters();
            try { params.setApplicationProtocols(new String[]{"h2","http/1.1"}); } catch (Throwable ignored) {}
            tls.setSSLParameters(params);
            tls.setUseClientMode(false);
            tls.startHandshake();
        } catch (Exception e) {
            store.log("MITM 握手失败 host=" + host + " err=" + e);
            // Only certificate-validation rejections (CA distrust/pinning)
            // bypass this host for the session. Client disconnects, timeouts
            // and other transient failures must not: the next connection
            // may succeed, and bypassing would silently stop decryption.
            boolean certRejection = isCertRejection(e);
            if (certRejection)
                store.addSessionBypass(host); // Store canonicalizes (case/dot/brackets)
            store.log("MITM 握手失败" + (certRejection ? "直通 " : "（未绕行）") + host + " : " + e.getMessage());
            Record r = store.newRecord();
            r.appName = appName; r.appId = appId;
            r.connectionId = connId; r.proxyProtocol = proxyProtocol;
            r.method = "CONNECT"; r.scheme = "https"; r.host = host;
            r.url = "https://" + host;
            r.protocol = "TLS"; r.state = "直通";
            String em = e.getMessage();
            if (em != null) em = em.replaceAll("ssl=0x[0-9a-fA-F]+", "ssl")
                    .replaceAll("\\s+", " ").trim();
            r.note = (certRejection
                    ? "解密失败（证书不被信任/锁定），下次连接将直通"
                    : "解密失败（客户端断开/超时等，未加入绕行名单，下次重试）")
                    + (em == null || em.isEmpty() ? "" : "：" + (em.length() > 80 ? em.substring(0, 80) : em));
            r.reqStart = System.currentTimeMillis(); r.respEnd = r.reqStart;
            // paused mid-handshake: suppress the record (bypass list above
            // is still updated so later connections tunnel correctly)
            if (store.shouldRecord(host)) store.add(r);
            closeQuiet(tls);    // also closes inner/relay underlying socket
            closeQuiet(client); // unblocks relay threads still reading client
            return;
        }
        Map<String, String> tlsInfo = new HashMap<>();
        try {
            SSLSession sess = tls.getSession();
            tlsInfo.put("version", sess.getProtocol());
            tlsInfo.put("cipher", sess.getCipherSuite());
            tlsInfo.put("sni", host);
            String alpn = "";
            try { alpn = tls.getApplicationProtocol(); } catch (Throwable ignored) {}
            tlsInfo.put("alpn", alpn == null ? "" : alpn);
        } catch (Exception ignored) {}
        String alpn = tlsInfo.get("alpn");
        if ("h2".equals(alpn)) {
            setTimeout(tls, LONG_SO_TIMEOUT_MS); // h2 connections idle between streams
            final String fHost = host; final int fPort = port;
            final String fApp = appName, fAppId = appId, fDest = destIp;
            final Map<String,String> fTls = tlsInfo;
            final boolean fNonlocal = Boolean.TRUE.equals(nonlocalClient.get());
            new Http2(tls.getInputStream(), tls.getOutputStream(),
                new Http2.StreamHandler() {
                    public Http.Message handle(int streamId, String method, String path,
                            List<String[]> headers, byte[] body) throws Exception {
                        return h2Loopback(streamId, method, path, headers, body,
                                Collections.<String[]>emptyList(),
                                fHost, fPort, fApp, fAppId, fDest, fTls, fNonlocal,
                                proxyProtocol, connId, null);
                    }
                    public Http.Message handle(int streamId, String method, String path,
                            List<String[]> headers, byte[] body,
                            List<String[]> trailers) throws Exception {
                        return h2Loopback(streamId, method, path, headers, body,
                                trailers,
                                fHost, fPort, fApp, fAppId, fDest, fTls, fNonlocal,
                                proxyProtocol, connId, null);
                    }
                    public boolean handleStreaming(int streamId, String method, String path,
                            List<String[]> headers, byte[] body,
                            List<String[]> trailers,
                            Http2.ResponseSink sink) throws Exception {
                        h2Loopback(streamId, method, path, headers, body,
                                trailers,
                                fHost, fPort, fApp, fAppId, fDest, fTls, fNonlocal,
                                proxyProtocol, connId, sink);
                        return true;
                    }
                }, "https").serve();
            closeQuiet(tls);
            closeQuiet(client);
            return;
        }
        // MQTT over TLS sniff (ProxyPin MQTT_CAPTURE behaviour reference,
        // Apache-2.0; independent implementation): first decrypted bytes
        // are an MQTT CONNECT -> relay bytes unchanged to origin TLS and
        // frame packets into one record. Parse failure stops capture,
        // never the relay.
        BufferedInputStream peek = new BufferedInputStream(tls.getInputStream(), 65536);
        peek.mark(65536);
        byte[] head = new byte[64];
        int hn = 0;
        try {
            tls.setSoTimeout(3000);
            int r = peek.read(head);
            if (r > 0) hn = r;
        } catch (Exception ignored) {}
        if (hn > 0 && Mqtt.isConnect(head, 0, hn)) {
            handleMqtt(tls, peek, head, hn, host, port, appName, appId, destIp, proxyProtocol, connId);
            closeQuiet(client);
            return;
        }
        if (hn > 0) peek.reset();
        setTimeout(tls, SO_TIMEOUT_MS);
        serveHttp(tls, peek, tls.getOutputStream(),
                "https", host, port, null, tlsInfo, appName, appId, destIp, proxyProtocol, connId);
        closeQuiet(client); // unblock TLS relay thread reading the real client
    }


    /** h2 MITM stream -> loopback serveHttp pipeline. sink==null:
     *  buffered Message return (legacy). sink!=null (vc831 batch5):
     *  head/body chunks/trailers forwarded live to the h2 client so
     *  server-streaming gRPC and no-Accept SSE are not held to
     *  END_STREAM; returns null. */
    private Http.Message h2Loopback(int streamId, String method, String path,
            List<String[]> headers, byte[] body, List<String[]> trailers,
            String fHost, int fPort,
            String fApp, String fAppId, String fDest, Map<String,String> fTls,
            boolean fNonlocal, String proxyProtocol, long connId,
            Http2.ResponseSink sink) throws Exception {
        ServerSocket ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        Socket mine = track(new Socket());
        mine.connect(new InetSocketAddress("127.0.0.1", ss.getLocalPort()), 3000);
        Socket theirs = track(ss.accept()); ss.close();
        mine.setSoTimeout(sink != null ? LONG_SO_TIMEOUT_MS : 60000);
        setTimeout(theirs, sink != null ? LONG_SO_TIMEOUT_MS : SO_TIMEOUT_MS);
        Thread t = new Thread(() -> {
            nonlocalClient.set(fNonlocal);
            try {
                Map<String,String> info = new HashMap<>(fTls);
                info.put("alpn", "h2");
                info.put("streamId", String.valueOf(streamId));
                serveHttp(theirs, new BufferedInputStream(theirs.getInputStream()),
                    theirs.getOutputStream(), "https", fHost, fPort, null, info, fApp, fAppId, fDest,
                    proxyProtocol, connId);
            } catch (Exception ignored) {}
        });
        runAux(t, () -> { closeQuiet(mine); closeQuiet(theirs); });
        List<String[]> hs = new ArrayList<>(headers);
        hs.removeIf(h -> h[0].equalsIgnoreCase("expect"));
        String authHost=null;boolean seenHost=false;
        java.util.Iterator<String[]> hit=hs.iterator();
        while(hit.hasNext()){String[] h=hit.next();
            if(h[0].equalsIgnoreCase("host")){
                if(seenHost){hit.remove();continue;}
                seenHost=true;authHost=h[1];
            }}
        if(authHost!=null){
            String ah=authHost.trim();
            String aHost=ah; int aPort=-1; boolean aBad=false;
            if(ah.startsWith("[")){
                int close=ah.indexOf(']');
                if(close<0)aBad=true;
                else{
                    aHost=ah.substring(1,close);
                    String rest=ah.substring(close+1);
                    if(!rest.isEmpty()){
                        if(!rest.startsWith(":"))aBad=true;
                        else try{aPort=Integer.parseInt(rest.substring(1));}
                            catch(Exception e){aBad=true;}
                    }
                }
            }else if(ah.indexOf(':')==ah.lastIndexOf(':')&&ah.lastIndexOf(':')>0){
                int hc=ah.lastIndexOf(':');
                aHost=ah.substring(0,hc);
                try{aPort=Integer.parseInt(ah.substring(hc+1));}
                catch(Exception e){aBad=true;}
            }
            // Authority port must match the CONNECT/TUN port actually
            // dialed; host-only comparison let example.com:8443 ride a
            // :443 connection to the wrong vhost (batchF H7).
            if(aBad||!aHost.equalsIgnoreCase(fHost)
                    ||(aPort!=-1&&(aPort<1||aPort>65535||aPort!=fPort))){
                byte[] bb=("authority "+ah+" does not match "+fHost)
                        .getBytes(StandardCharsets.UTF_8);
                closeQuiet(mine);
                if (sink != null) {
                    sink.head(421, Collections.singletonList(
                            new String[]{"content-type","text/plain"}), false);
                    sink.data(bb, 0, bb.length);
                    sink.trailers(null);
                    return null;
                }
                Http.Message bad=new Http.Message();
                bad.startLine="HTTP/1.1 421 Misdirected Request";
                bad.headers=new ArrayList<>();
                bad.body=bb;
                return bad;
            }
        }
        if (!seenHost) hs.add(0, new String[]{"Host", fHost});
        hs.add(new String[]{"Connection", "close"});
        // Request trailers ride as chunked trailers, apart from the
        // headers, so serveHttp records/forwards them as trailers.
        mine.getOutputStream().write(trailers != null && !trailers.isEmpty()
                ? Http.buildWithTrailers(method + " " + path + " HTTP/1.1",
                        hs, body, null, trailers)
                : Http.build(method + " " + path + " HTTP/1.1", hs, body, null));
        mine.getOutputStream().flush();
        BufferedInputStream min = new BufferedInputStream(mine.getInputStream());
        if (sink == null) {
            Http.Message resp = Http.read(min, true, method);
            closeQuiet(mine);
            return resp;
        }
        try {
            Http.Message head = Http.readHead(min);
            if (head == null) {
                sink.head(502, Collections.singletonList(
                        new String[]{"content-type","text/plain"}), true);
                return null;
            }
            int status = Http.statusCode(head.startLine);
            if (Http.noBody(head, true, method)) {
                sink.head(status, head.headers, true);
                return null;
            }
            sink.head(status, head.headers, false);
            Http.PumpResult pr = Http.pumpBody(head, min, true, method,
                    (b, off, len) -> {
                        try { sink.data(b, off, len); }
                        catch (Exception e) { throw new IOException(e); }
                    });
            sink.trailers(pr.trailers);
            return null;
        } finally {
            closeQuiet(mine);
        }
    }

    /** Expand Map Remote $1..$n / ${name} / $$ in one pass (captured
     *  text is inserted verbatim, never rescanned). $10 means group 10
     *  when it exists, else group 1 + "0". Unknown names/groups throw
     *  instead of leaving the placeholder in the target (batchF H4). */
    static String expandMapRemoteTarget(String target,
            java.util.regex.Matcher m) throws IOException {
        StringBuilder tb = new StringBuilder();
        for (int i = 0; i < target.length(); i++) {
            char c = target.charAt(i);
            if (c != '$' || i + 1 >= target.length()) { tb.append(c); continue; }
            char n = target.charAt(i + 1);
            if (n == '$') { tb.append('$'); i++; continue; }
            if (n == '{') {
                int close = target.indexOf('}', i + 2);
                if (close < 0)
                    throw new IOException("Map Remote 占位符 ${...} 缺少 }");
                String name = target.substring(i + 2, close);
                String v;
                try { v = m.group(name); }
                catch (Exception e) {
                    throw new IOException("Map Remote 占位符 ${" + name
                            + "} 没有同名捕获组");
                }
                tb.append(v == null ? "" : v);
                i = close;
                continue;
            }
            if (Character.isDigit(n)) {
                int j = i + 1;
                while (j < target.length()
                        && Character.isDigit(target.charAt(j))) j++;
                int used = -1; String v = null;
                for (int k = j; k > i + 1; k--) {
                    long g;
                    try { g = Long.parseLong(target.substring(i + 1, k)); }
                    catch (Exception e) { continue; }
                    if (g <= m.groupCount()) {
                        used = k; v = m.group((int) g); break;
                    }
                }
                if (used < 0)
                    throw new IOException("Map Remote 占位符 $"
                            + target.substring(i + 1, j) + " 超出捕获组数");
                tb.append(v == null ? "" : v);
                i = used - 1;
                continue;
            }
            tb.append(c);
        }
        return tb.toString();
    }
    static boolean hasMapRemotePlaceholder(String target) {
        for (int i = 0; i + 1 < target.length(); i++)
            if (target.charAt(i) == '$'
                    && (target.charAt(i + 1) == '{'
                        || Character.isDigit(target.charAt(i + 1))))
                return true;
        return false;
    }

    /** Upload pump aborted because the origin already sent a final
     *  response (413/401/redirect/...): stop sending the body and
     *  deliver that response instead (batchF H5). */
    static final class EarlyResponseException extends IOException {
        EarlyResponseException() { super("origin early response"); }
    }
    /** Client-body stream that polls a stop flag on socket timeouts
     *  (caller sets a short SoTimeout during the upload pump), so a
     *  pump blocked waiting for more upload bytes can be aborted when
     *  the origin's early response arrives on the reader thread. */
    static final class PollingInputStream extends InputStream {
        private final InputStream delegate;
        private final java.util.function.BooleanSupplier stop;
        PollingInputStream(InputStream delegate,
                java.util.function.BooleanSupplier stop) {
            this.delegate = delegate; this.stop = stop;
        }
        public int read() throws IOException {
            while (true) {
                if (stop.getAsBoolean()) throw new EarlyResponseException();
                try { return delegate.read(); }
                catch (SocketTimeoutException e) {
                    if (stop.getAsBoolean())
                        throw new EarlyResponseException();
                }
            }
        }
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            while (true) {
                if (stop.getAsBoolean()) throw new EarlyResponseException();
                try { return delegate.read(b, off, len); }
                catch (SocketTimeoutException e) {
                    if (stop.getAsBoolean())
                        throw new EarlyResponseException();
                }
            }
        }
        public int available() throws IOException { return delegate.available(); }
        public void close() throws IOException { delegate.close(); }
    }
    /** Concurrent origin response-head reader during a streaming
     *  upload. A final response with status >= 300 (or EOF/error)
     *  before the upload finishes means: stop pumping, forward this
     *  head. A 2xx head keeps pumping (full-duplex streaming). */
    static final class EarlyHeadReader {
        volatile Http.Message head;
        volatile Exception error;
        volatile boolean done;
        private Thread thread;
        private String method;
        void start(BufferedInputStream oIn, String method) {
            this.method = method;
            thread = new Thread(() -> {
                // Patient: origin silence during a long upload is
                // normal and must not abort the pump (socket timeout /
                // head deadline would otherwise fire mid-upload).
                try { head = Http.readHeadPatient(oIn); }
                catch (Exception e) { error = e; }
                done = true;
            }, "yc-early-head");
            thread.setDaemon(true);
            thread.start();
        }
        boolean shouldStopUpload() {
            if (!done) return false;
            if (error != null || head == null) return true;
            return Http.statusCode(head.startLine) >= 300
                    || Http.noBody(head, true, method)
                    || (Http.contentLength(head) == 0
                        && !Http.isChunked(head));
        }
        void joinQuiet() {
            if (thread == null) return;
            try { thread.join(); }
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        /** Bounded post-upload wait for the head; false = still
         *  waiting (caller closes the origin socket to unblock). */
        boolean joinQuiet(long ms) {
            if (thread == null) return true;
            try { thread.join(ms); }
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return done;
        }
    }

    // ---------- HTTP serving (plain or decrypted TLS) ----------
    private void serveHttp(Socket client, InputStream in, OutputStream out, String scheme,
                           String host, int port, Http.Message first,
                           Map<String, String> tlsInfo, String appName, String appId,
                           String destIp, String proxyProtocol, long connId) throws Exception {
        serveHttp(client, in, out, scheme, host, port, first, tlsInfo, appName, appId,
                destIp, proxyProtocol, connId, "", false);
    }
    private void serveHttp(Socket client, InputStream in, OutputStream out, String scheme,
                           String host, int port, Http.Message first,
                           Map<String, String> tlsInfo, String appName, String appId,
                           String destIp, String proxyProtocol, long connId,
                           String pathPrefix) throws Exception {
        serveHttp(client, in, out, scheme, host, port, first, tlsInfo, appName, appId,
                destIp, proxyProtocol, connId, pathPrefix, false);
    }
    private void serveHttp(Socket client, InputStream in, OutputStream out, String scheme,
                           String host, int port, Http.Message first,
                           Map<String, String> tlsInfo, String appName, String appId,
                           String destIp, String proxyProtocol, long connId,
                           String pathPrefix, boolean firstPending) throws Exception {
        BufferedInputStream bin = in instanceof BufferedInputStream
                ? (BufferedInputStream) in : new BufferedInputStream(in);
        Http.Message req = first;
        boolean pendingBody = firstPending && first != null;
        long streamSeq = 0; // HTTP/1.1 per-connection request sequence (流ID)
        while (true) {
            if (req == null) {
                // Head first: large request bodies stream to the origin
                // unless a rule/breakpoint needs them buffered.
                try { req = Http.readHead(bin); } catch (Exception e) { break; }
                if (req == null) break;
                pendingBody = true;
            }
            String[] parts = req.startLine.split(" ");
            String method = parts.length > 0 ? parts[0] : "";
            String path = parts.length > 1 ? parts[1] : "/";
            // Reverse proxy LAN clients must pass the same access token
            // as the main proxy (IP allowlist alone is not auth).
            if ("反向代理".equals(proxyProtocol)
                    && Boolean.TRUE.equals(nonlocalClient.get())
                    && store.settings.accessOn
                    && !store.settings.accessToken.isEmpty()) {
                String auth = req.header("Proxy-Authorization");
                if (auth == null) auth = req.header("Authorization");
                boolean ok = false;
                if (auth != null) {
                    if (auth.equals("Bearer " + store.settings.accessToken)) ok = true;
                    else if (auth.startsWith("Basic ")) {
                        try {
                            String decoded = new String(Base64.getDecoder()
                                    .decode(auth.substring(6)), StandardCharsets.UTF_8);
                            if (decoded.endsWith(":" + store.settings.accessToken)
                                    || decoded.equals(store.settings.accessToken)) ok = true;
                        } catch (Exception ignored) {}
                    }
                }
                if (!ok) {
                    out.write(("HTTP/1.1 407 Proxy Authentication Required\r\n"
                        + "Proxy-Authenticate: Basic realm=\"YuCapture\"\r\nContent-Length: 0\r\n\r\n")
                        .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    return;
                }
            }
            // Per-request effective scheme/dest: Map Remote or an
            // absolute-form target on a keep-alive connection must not
            // leak into the next request on the same connection.
            String effScheme = scheme;
            String effDestIp = destIp;
            String reqHost = host;
            int reqPort = port;
            if ((path.startsWith("http://") || path.startsWith("https://"))
                    && tlsInfo == null
                    && !"反向代理".equals(proxyProtocol)) {
                try {
                    URI au = URI.create(path);
                    if (au.getHost() != null) {
                        effScheme = au.getScheme();
                        reqHost = au.getHost();
                        reqPort = au.getPort() > 0 ? au.getPort()
                                : "https".equals(effScheme) ? 443 : 80;
                        path = (au.getRawPath() == null || au.getRawPath().isEmpty()
                                ? "/" : au.getRawPath())
                                + (au.getRawQuery() != null ? "?" + au.getRawQuery() : "");
                        if (effDestIp != null && !effDestIp.equals(reqHost))
                            effDestIp = null;
                    }
                } catch (Exception ignored) {}
            }
            if ("反向代理".equals(proxyProtocol)
                    && (path.startsWith("http://") || path.startsWith("https://"))) {
                try {
                    URI au = URI.create(path);
                    path = (au.getRawPath() == null || au.getRawPath().isEmpty()
                            ? "/" : au.getRawPath())
                            + (au.getRawQuery() != null ? "?" + au.getRawQuery() : "");
                } catch (Exception e) { path = "/"; }
            }
            // Normalize dot segments so /prefix/../ cannot escape prefix.
            if (pathPrefix != null && !pathPrefix.isEmpty() && path.startsWith("/")) {
                String q = "";
                int qi = path.indexOf('?');
                String pp = qi >= 0 ? path.substring(0, qi) : path;
                if (qi >= 0) q = path.substring(qi);
                java.util.Deque<String> seg = new java.util.ArrayDeque<>();
                for (String part : pp.split("/")) {
                    if (part.isEmpty() || part.equals(".")) continue;
                    if (part.equals("..")) seg.pollLast(); else seg.addLast(part);
                }
                path = "/" + String.join("/", seg) + q;
            }
            if (pathPrefix != null && !pathPrefix.isEmpty() && path.startsWith("/"))
                path = pathPrefix + path;
            if (reqHost == null || reqHost.trim().isEmpty()) {
                String h = req.header("Host");
                if (h != null && !h.trim().isEmpty()) {
                    h = h.trim();
                    if (h.startsWith("[")) { // IPv6 literal [::1][:port]
                        int close = h.indexOf(']');
                        if (close > 0) {
                            reqHost = h.substring(1, close);
                            if (close + 1 < h.length() && h.charAt(close + 1) == ':')
                                reqPort = parseInt(h.substring(close + 2), port);
                        } else reqHost = h;
                    } else if (h.indexOf(':') == h.lastIndexOf(':')
                            && h.lastIndexOf(':') > 0) {
                        int c = h.lastIndexOf(':');
                        reqHost = h.substring(0, c);
                        reqPort = parseInt(h.substring(c + 1), port);
                    } else reqHost = h; // bare hostname / unbracketed IPv6
                } else reqHost = destIp;
            }
            if (reqHost != null) {
                reqHost = reqHost.trim();
                if (reqHost.startsWith("[") && reqHost.endsWith("]"))
                    reqHost = reqHost.substring(1, reqHost.length() - 1);
            }
            // 暂停记录 / 永不记录名单: forward without creating a record.
            // Rules/breakpoints are skipped too (a breakpoint needs a record
            // to show); the original Accept-Encoding is forwarded as-is.
            if (!store.shouldRecord(reqHost)) {
                boolean keepOpen = forwardUnrecorded(client, bin, out, effScheme, host,
                        req, method, path, reqHost, reqPort, effDestIp, pendingBody, out);
                if (!keepOpen) break;
                req = null; continue;
            }
            Record r = store.newRecord();
            r.appName = appName; r.appId = appId;
            r.connectionId = connId; r.proxyProtocol = proxyProtocol;
            r.streamId = tlsInfo != null && tlsInfo.get("streamId") != null
                    ? parseInt(tlsInfo.get("streamId"), 0) : ++streamSeq;
            r.reqHeadSize = req.rawHead.length;
            r.method = method; r.scheme = effScheme; r.host = reqHost == null ? "" : reqHost;
            r.url = r.host.isEmpty() ? path
                    : effScheme + "://" + authority(r.host, reqPort,
                            effScheme.equals("https") ? 443 : 80) + path;
            r.protocol = (tlsInfo != null && "h2".equals(tlsInfo.get("alpn"))) ? "h2" : "HTTP/1.1";
            r.reqHeaders = new ArrayList<>();
            for (String[] h : req.headers) {
                if (h[0].equalsIgnoreCase("Proxy-Authorization")) continue;
                if ("反向代理".equals(proxyProtocol)
                        && h[0].equalsIgnoreCase("Authorization")
                        && store.settings.accessOn
                        && !store.settings.accessToken.isEmpty()
                        && (h[1].equals("Bearer " + store.settings.accessToken)
                            || h[1].startsWith("Basic "))) continue;
                r.reqHeaders.add(h);
            }
            { byte[] dec = Http.decodeContent(req.body, req.header("Content-Encoding"));
              r.reqBodyTotal = dec == null ? 0 : dec.length;
              r.reqBodyTruncated = dec != null && dec.length > 2 * 1024 * 1024;
              r.reqBody = cap(dec); }
            r.reqRawSize = req.rawSize;
            r.reqStart = System.currentTimeMillis();
            r.clientAddr = String.valueOf(client.getRemoteSocketAddress());
            if (tlsInfo != null) {
                r.tlsVersion = nz(tlsInfo.get("version"));
                r.tlsCipher = nz(tlsInfo.get("cipher"));
                r.tlsSni = nz(tlsInfo.get("sni"));
                r.tlsAlpn = nz(tlsInfo.get("alpn"));
            }
            store.add(r);
            if (reqHost == null || reqHost.isEmpty()) {
                // No Host header, no CONNECT/absolute-form host, no TUN dest:
                // reject instead of silently connecting to localhost.
                r.state = "失败"; r.note = "缺少 Host，已拒绝（400）";
                r.statusCode = 400; r.statusText = "Bad Request";
                r.respEnd = System.currentTimeMillis();
                store.notifyChanged();
                writeBadRequest(out);
                break;
            }
            // ---- rewrite rules / breakpoints (request stage) ----
            String fullUrl = r.url;
            Rules.Rule blockRule = store.rules.firstOfType(fullUrl, method, reqHost, "request", "block");
            if (blockRule == null) {
                String brsn = store.settings.blockReason(fullUrl, reqHost,
                        req.header("Accept"), req.header("Sec-Fetch-Dest"));
                if (brsn != null) {
                    Rules.Rule b = new Rules.Rule();
                    b.type = "block"; b.name = "屏蔽管理-" + brsn;
                    b.arg1 = store.settings.blockMode == null ? "403" : store.settings.blockMode;
                    blockRule = b; store.settings.blockHits++;
                }
            }
            Rules.Rule mapRule = store.rules.firstOfType(fullUrl, method, reqHost, "request", "mapLocal");
            Rules.Rule redirRule = store.rules.firstOfType(fullUrl, method, reqHost, "request", "redirect");
            // Streaming upload decision: buffer only when a rule actually
            // needs the body (reqBody/script/breakpoint). Header/delay/
            // throttle/mapRemote/block/mapLocal/redirect stream or drain.
            boolean streamUpload = false;
            if (pendingBody) {
                boolean needsBody = store.rules.needsBreakpoint(fullUrl, method, reqHost, true);
                if (!needsBody) for (Rules.Rule rule
                        : store.rules.matching(fullUrl, method, reqHost, "request"))
                    if (rule.type.equals("reqBody") || rule.type.equals("script") || rule.type.equals("reqCrypto"))
                        needsBody = true;
                boolean hasBody = Http.isChunked(req) || Http.contentLength(req) > 0;
                if (needsBody) {
                    try {
                        req = Http.readBody(req, bin, false, null, out, 0);
                    } catch (Exception e) {
                        r.state = "失败"; r.note = "读取请求体失败: " + nz(e.getMessage());
                        r.respEnd = System.currentTimeMillis();
                        store.notifyChanged();
                        break;
                    }
                    { byte[] dec = Http.decodeContent(req.body, req.header("Content-Encoding"));
              r.reqBodyTotal = dec == null ? 0 : dec.length;
              r.reqBodyTruncated = dec != null && dec.length > 2 * 1024 * 1024;
              r.reqBody = cap(dec); }
                    r.reqRawSize = req.rawSize;
                    if (req.trailers != null)
                        r.reqTrailers = new ArrayList<>(req.trailers);
                    pendingBody = false;
                } else if (hasBody) {
                    streamUpload = true;
                } else {
                    pendingBody = false;
                }
            }
            // delay simulation (request stage): sleep before touching origin.
            // stage=both delays HERE only (once, one hit); response-stage
            // loops skip both-rules, stage=response delays there instead.
            for (Rules.Rule rule : store.rules.matching(fullUrl, method, reqHost, "request")) {
                if (rule.type.equals("delay") && rule.delayMs > 0) {
                    Rules.markHit(rule, r);
                    sleepDelay(rule.delayMs);
                }
            }
            byte[] sendBody = req.body;
            List<String[]> sendHeaders = new ArrayList<>(req.headers);
            boolean reqBodyTouched = false;
            for (Rules.Rule rule : store.rules.matching(fullUrl, method, reqHost, "request")) {
                if (rule.type.equals("reqHeader")) {
                    sendHeaders = Rules.applyHeaderRule(sendHeaders, rule);
                    Rules.markHit(rule, r);
                } else if (rule.type.equals("reqBody")) {
                    if (!Http.canDecode(req.header("Content-Encoding"))) {
                        r.note = (r.note.isEmpty() ? "" : r.note + " ") + "请求体编码不支持解码，改写跳过";
                        continue;
                    }
                    byte[] decReq = Http.decodeContentStrict(sendBody, req.header("Content-Encoding"));
                    if (decReq == null) {
                        r.note = (r.note.isEmpty() ? "" : r.note + " ") + "请求体解码失败/超限，改写跳过";
                        continue;
                    }
                    Rules.markHit(rule, r);
                    sendBody = Rules.applyBodyReplace(decReq, rule.arg1, rule.arg2, rule.regex);
                    reqBodyTouched = true;
                } else if (rule.type.equals("reqCrypto")) {
                    Rules.markHit(rule, r);
                    sendBody = Crypto.apply(sendBody, rule.arg1, rule.arg2, true);
                    reqBodyTouched = true;
                }
            }
            for (Rules.Rule rule : store.rules.matching(fullUrl, method, reqHost, "request")) {
                if (rule.type.equals("script")) {
                    Rules.markHit(rule, r);
                    byte[] decReq2 = Http.decodeContentStrict(sendBody, req.header("Content-Encoding"));
                    boolean decodable = decReq2 != null;
                    Script.Result sr = Script.run(rule.arg1, true, sendHeaders,
                            decodable ? decReq2 : sendBody,
                            new Script.Context(method, fullUrl, 0));
                    sendHeaders = sr.headers;
                    if (decodable) { sendBody = sr.body; reqBodyTouched = true; }
                    if (!sr.logs.isEmpty()) r.note = (r.note.isEmpty() ? "" : r.note + " ") + "脚本: " + String.join("; ", sr.logs);
                    if (sr.block && blockRule == null) {
                        Rules.Rule b = new Rules.Rule(); b.type = "block"; blockRule = b;
                    }
                    if (!sr.redirect.isEmpty() && redirRule == null) {
                        Rules.Rule rd = new Rules.Rule(); rd.type = "redirect"; rd.arg1 = sr.redirect; redirRule = rd;
                    }
                }
            }
            if (store.rules.needsBreakpoint(fullUrl, method, reqHost, true)) {
                Rules.Pending bp = store.rules.awaitBreakpoint("请求", r, sendHeaders, sendBody);
                if (bp.decision.equals("中断")) {
                    r.state = "失败"; r.note = "断点中断"; r.respEnd = System.currentTimeMillis();
                    store.notifyChanged();
                    try {
                        out.write(Http.build("HTTP/1.1 503 Service Unavailable",
                            Collections.<String[]>singletonList(new String[]{"Content-Type","text/plain; charset=utf-8"}),
                            "YuCapture breakpoint aborted".getBytes(StandardCharsets.UTF_8), null));
                        out.flush();
                    } catch (Exception ignored) {}
                    break;
                }
                if (bp.editedHeaders != null) sendHeaders = bp.editedHeaders;
                if (bp.editedBody != null) { sendBody = bp.editedBody; reqBodyTouched = true; }
                if (bp.editedMethod != null && !bp.editedMethod.isEmpty()) { method = bp.editedMethod; r.method = method; }
                if (bp.editedUrl != null && !bp.editedUrl.isEmpty() && !bp.editedUrl.equals(r.url)) {
                    try {
                        URI u = URI.create(bp.editedUrl);
                        String newScheme = u.getScheme() == null ? effScheme
                                : u.getScheme().toLowerCase(java.util.Locale.ROOT);
                        if ((newScheme.equals("http") || newScheme.equals("https"))
                                && u.getHost() != null) {
                            effScheme = newScheme;
                            reqHost = u.getHost(); r.host = reqHost; r.scheme = effScheme;
                            reqPort = u.getPort() > 0 ? u.getPort()
                                    : effScheme.equals("https") ? 443 : 80;
                            effDestIp = null; // TUN dest no longer applies
                            path = (u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath())
                                + (u.getRawQuery() != null ? "?" + u.getRawQuery() : "");
                            r.url = bp.editedUrl;
                            fullUrl = r.url;
                            sendHeaders = Rules.applyHeader(sendHeaders, "Host",
                                    authority(reqHost, reqPort,
                                            effScheme.equals("https") ? 443 : 80));
                        }
                    } catch (Exception ignored) {}
                }
            }
            if (reqBodyTouched)
                sendHeaders = Rules.applyHeader(sendHeaders, "Content-Encoding", "");
            if (blockRule != null || mapRule != null || redirRule != null) {
                int code; String statusLine; List<String[]> rh = new ArrayList<>(); byte[] rb;
                if (blockRule != null) {
                    Rules.markHit(blockRule, r);
                    String mode = blockRule.arg1 == null ? "" : blockRule.arg1.trim();
                    if (mode.equals("disconnect")) {
                        // cut the connection without any response bytes
                        r.state = "失败"; r.note = blockRule.name.startsWith("屏蔽管理")?blockRule.name+"（断开连接）":"规则屏蔽（断开连接）";
                        r.respEnd = System.currentTimeMillis();
                        store.notifyChanged();
                        break;
                    } else if (mode.equals("empty")) {
                        code = 200; statusLine = "HTTP/1.1 200 OK";
                        rh.add(new String[]{"Content-Type","text/plain; charset=utf-8"});
                        rb = new byte[0];
                        r.note = blockRule.name.startsWith("屏蔽管理")?blockRule.name+"（空响应）":"规则屏蔽（空响应）";
                    } else {
                        code = 403; statusLine = "HTTP/1.1 403 Forbidden";
                        rh.add(new String[]{"Content-Type","text/plain; charset=utf-8"});
                        rb = "YuCapture: blocked by rule".getBytes(StandardCharsets.UTF_8);
                        r.note = blockRule.name.startsWith("屏蔽管理")?blockRule.name:"规则屏蔽";
                    }
                } else if (redirRule != null) {
                    Rules.markHit(redirRule, r);
                    code = 302; statusLine = "HTTP/1.1 302 Found";
                    rh.add(new String[]{"Location", redirRule.arg1});
                    rb = new byte[0];
                    r.note = "规则重定向 -> " + redirRule.arg1;
                } else {
                    Rules.markHit(mapRule, r);
                    code = 200; statusLine = "HTTP/1.1 200 OK";
                    rh.add(new String[]{"Content-Type", mapRule.arg2.isEmpty() ? "text/plain; charset=utf-8" : mapRule.arg2});
                    rb = null;
                    if (mapRule.mapFile != null && !mapRule.mapFile.trim().isEmpty()) {
                        try {
                            java.io.File mf = new java.io.File(mapRule.mapFile.trim());
                            // Only files the editor copied into files/maplocal/
                            // may be served; anything else (CA key, prefs)
                            // is refused even if a rule was tampered with.
                            String canon = mf.getCanonicalPath();
                            if (!canon.contains("/maplocal/"))
                                throw new java.io.IOException("mapLocal path not allowed");
                            // Bounded during the read: length()-then-
                            // readAllBytes raced a growing file into OOM.
                            if (mf.isFile()) rb = readCappedFile(mf, 10 * 1024 * 1024);
                        } catch (Exception ignored) {}
                    }
                    if (rb == null) rb = mapRule.arg1.getBytes(StandardCharsets.UTF_8);
                    r.note = "Map Local 本地响应";
                }
                if (pendingBody) {
                    // Drain the upload so keep-alive framing stays intact;
                    // capture head cap for the record, discard the rest.
                    try {
                        send100Continue(req, out);
                        final ByteArrayOutputStream capB = new ByteArrayOutputStream();
                        Http.PumpResult pr = Http.pumpBody(req, bin, false, null, (b, off, len) -> {
                            int room = 2 * 1024 * 1024 - capB.size();
                            if (room > 0) capB.write(b, off, Math.min(room, len));
                        });
                        r.reqBody = capB.toByteArray();
                        r.reqRawSize = req.rawHead.length + pr.rawBytes;
                    } catch (Exception drainErr) {
                        r.state = "失败"; r.note = "排空请求体失败: " + nz(drainErr.getMessage());
                        r.respEnd = System.currentTimeMillis();
                        store.notifyChanged();
                        break;
                    }
                    pendingBody = false;
                }
                r.statusCode = code; r.statusText = statusLine.split(" ",3)[2];
                r.respHeaders = rh; r.respBody = cap(rb); r.respRawSize = rb.length;
                r.respHeadSize = Record.estimateHeadSize(statusLine, rh);
                r.reqEnd = r.respStart = r.respEnd = System.currentTimeMillis();
                r.state = "完成";
                out.write(Http.build(statusLine, rh, rb, null));
                out.flush();
                store.notifyChanged();
                if (clientWantsClose(req)) break;
                req = null; continue;
            }
            // ---- Map Remote: transparent remap to another origin ----
            Rules.Rule mapRemoteRule = store.rules.firstOfType(fullUrl, method, reqHost, "request", "mapRemote");
            if (mapRemoteRule != null) {
                String target = mapRemoteRule.arg1.trim();
                try {
                    if (mapRemoteRule.regex) {
                        java.util.regex.Pattern pat = Rules.compiled(mapRemoteRule.match);
                        java.util.regex.Matcher m = pat == null ? null
                                : pat.matcher(fullUrl);
                        if (m != null && m.find()) {
                            target = expandMapRemoteTarget(target, m);
                        } else if (hasMapRemotePlaceholder(target)) {
                            throw new IOException(
                                    "Map Remote 正则未命中，无法展开占位符");
                        }
                    } else if (hasMapRemotePlaceholder(target)) {
                        throw new IOException(
                                "Map Remote 占位符需开启正则匹配");
                    }
                    URI tu = URI.create(target);
                    if (tu.getHost() == null)
                        throw new IOException("Map Remote 目标缺少主机");
                    String tScheme = tu.getScheme() == null ? effScheme
                            : tu.getScheme().toLowerCase(Locale.ROOT);
                    if (!tScheme.equals("http") && !tScheme.equals("https"))
                        throw new IOException("Map Remote 目标 scheme 无效");
                    if (tu.getRawFragment() != null)
                        throw new IOException("Map Remote 目标不能含 #fragment");
                    Rules.markHit(mapRemoteRule, r);
                    String orig = effScheme + "://" + authority(reqHost, reqPort,
                            effScheme.equals("https") ? 443 : 80) + path;
                    effScheme = tScheme;
                    reqHost = tu.getHost();
                    reqPort = tu.getPort() > 0 ? tu.getPort()
                            : effScheme.equals("https") ? 443 : 80;
                    // Host-only / root target keeps the original
                    // path+query (Charles/Reqable host mapping); a
                    // target query replaces the original query. A
                    // non-root target path replaces the path as before.
                    String origPath = path, origQuery = null;
                    int oq = path.indexOf('?');
                    if (oq >= 0) {
                        origPath = path.substring(0, oq);
                        origQuery = path.substring(oq + 1);
                    }
                    if (origPath.isEmpty()) origPath = "/";
                    String tPath = tu.getRawPath(), tQuery = tu.getRawQuery();
                    if (tPath == null || tPath.isEmpty() || tPath.equals("/")) {
                        String q = tQuery != null ? tQuery : origQuery;
                        path = origPath + (q != null ? "?" + q : "");
                    } else {
                        path = tPath + (tQuery != null ? "?" + tQuery : "");
                    }
                    effDestIp = null; // TUN dest no longer applies
                    if (!"keep".equals(mapRemoteRule.arg2.trim()))
                        sendHeaders = Rules.applyHeader(sendHeaders, "Host",
                                authority(reqHost, reqPort,
                                        effScheme.equals("https") ? 443 : 80));
                    // userinfo becomes Basic auth instead of being
                    // silently dropped; the note shows the mapped URL
                    // without credentials.
                    if (tu.getUserInfo() != null && !tu.getUserInfo().isEmpty())
                        sendHeaders = Rules.applyHeader(sendHeaders,
                                "Authorization", "Basic " + Base64.getEncoder()
                                    .encodeToString(tu.getUserInfo()
                                        .getBytes(StandardCharsets.UTF_8)));
                    r.note = (r.note.isEmpty() ? "" : r.note + " ")
                            + "Map Remote " + orig + " -> " + effScheme + "://"
                            + authority(reqHost, reqPort,
                                    effScheme.equals("https") ? 443 : 80) + path;
                } catch (Exception e) {
                    // Never silently forward to the original address:
                    // the user configured a remap, a broken target is
                    // a visible 502 (batchF H4).
                    r.state = "失败"; r.statusCode = 502; r.statusText = "Bad Gateway";
                    r.note = (r.note.isEmpty() ? "" : r.note + " ")
                            + "Map Remote 目标无效，已拒绝转发: "
                            + nz(e.getMessage()).replace(target, "<target>")
                                    .replace(mapRemoteRule.arg1.trim(), "<target>");
                    r.respEnd = System.currentTimeMillis();
                    store.notifyChanged();
                    try {
                        byte[] body = ("YuCapture: " + r.note)
                                .getBytes(StandardCharsets.UTF_8);
                        out.write(Http.build("HTTP/1.1 502 Bad Gateway",
                                Arrays.asList(
                                    new String[]{"Content-Type",
                                        "text/plain; charset=utf-8"},
                                    new String[]{"Connection", "close"}),
                                body, null));
                        out.flush();
                    } catch (Exception ignored) {}
                    break;
                }
            }
            // ---- weak-network throttle （弱网模拟） ----
            List<Rules.Rule> throttles = new ArrayList<>();
            // All stages: request-stage throttles shape the upload,
            // response-stage ones the download; both = both directions.
            for (Rules.Rule rule : store.rules.matching(fullUrl, method, reqHost, null))
                if (rule.type.equals("throttle")) throttles.add(rule);
            int downKbps = 0, upKbps = 0;
            boolean dropped = false;
            for (Rules.Rule t : throttles) {
                Rules.markHit(t, r);
                if (t.downKbps > 0 && !"request".equals(t.stage))
                    downKbps = downKbps == 0 ? t.downKbps
                        : Math.min(downKbps, t.downKbps);
                if (t.upKbps > 0 && !"response".equals(t.stage))
                    upKbps = upKbps == 0 ? t.upKbps
                        : Math.min(upKbps, t.upKbps);
                long lat = t.delayMs;
                if (t.jitterMs > 0)
                    lat += (long) ((Math.random() * 2 - 1) * t.jitterMs);
                if (lat > 0) sleepDelay(lat);
                if (t.dropPercent > 0 && Math.random() * 100 < t.dropPercent)
                    dropped = true;
            }
            if (dropped) {
                r.state = "失败"; r.note = (r.note.isEmpty() ? "" : r.note + " ")
                        + "弱网模拟：丢包断开";
                r.respEnd = System.currentTimeMillis();
                store.notifyChanged();
                break;
            }
            if (!throttles.isEmpty())
                r.note = (r.note.isEmpty() ? "" : r.note + " ") + "弱网模拟"
                        + (downKbps > 0 ? " 下行" + downKbps + "kbps" : "")
                        + (upKbps > 0 ? " 上行" + upKbps + "kbps" : "");
            final int fDownKbps = downKbps, fUpKbps = upKbps;
            boolean clientClose = clientWantsClose(req);
            Socket origin = null;
            // vc831 batch5 h2 streaming state (visible to catch below)
            final boolean[] h2StreamHeadSent = {false};
            final ByteArrayOutputStream h2Capture = new ByteArrayOutputStream();
            boolean h2StreamedDone = false;
            try {
                origin = openOrigin(reqHost, reqPort, effScheme, host, effDestIp, r, "websocket".equalsIgnoreCase(nz(req.header("Upgrade")))
                        || nz(req.header("Accept")).toLowerCase(Locale.ROOT).contains("text/event-stream"));
                r.reqEnd = System.currentTimeMillis();
                OutputStream oOut = origin.getOutputStream();
                // "expect" dropped: body is already fully read (we answered
                // 100-continue to the client), origin must not wait for it.
                Set<String> drop = new HashSet<>(Arrays.asList(
                        "proxy-connection", "connection", "keep-alive", "expect", "proxy-authorization"));
                List<String[]> fwdHeaders = new ArrayList<>(sendHeaders);
                // Hop-by-hop / proxy credentials must not leak to the origin.
                fwdHeaders.removeIf(h -> h[0].equalsIgnoreCase("Proxy-Authorization")
                        || h[0].equalsIgnoreCase("Proxy-Connection")
                        || (h[0].equalsIgnoreCase("Authorization")&&isProxyCredential(h[1])));
                boolean wsReq = "websocket".equalsIgnoreCase(nz(req.header("Upgrade")));
                // Connection must reach origin for WS (RFC6455): drop set
                // would strip it in Http.build, so exempt + dedupe.
                fwdHeaders.removeIf(h -> h[0].equalsIgnoreCase("Connection"));
                if (wsReq) drop.remove("connection");
                fwdHeaders.add(new String[]{"Connection", wsReq ? "Upgrade" : "close"});
                // Narrow Accept-Encoding to what we can decode, but never
                // widen it past what the client accepted: a client that
                // sent "identity" (or br-only / gzip;q=0) used to receive
                // a gzip body it explicitly refused (vc828 batch2).
                String clientAe = null;
                for (String[] h : fwdHeaders)
                    if (h[0].equalsIgnoreCase("Accept-Encoding"))
                        clientAe = clientAe == null ? h[1] : clientAe + "," + h[1];
                List<String[]> clean = new ArrayList<>();
                for (String[] h : fwdHeaders)
                    if (!h[0].equalsIgnoreCase("Accept-Encoding")) clean.add(h);
                clean.add(new String[]{"Accept-Encoding",
                        upstreamAcceptEncoding(clientAe)});
                // ---- upstream HTTP/2 (ALPN negotiated h2) ----
                String upstreamAlpn = "";
                if (origin instanceof SSLSocket)
                    try { upstreamAlpn = nz(((SSLSocket) origin).getApplicationProtocol()); }
                    catch (Throwable ignored) {}
                Http.Message prebuiltResp = null;
                // vc829: SSE over upstream h2 hung forever -- exchange()
                // buffers until END_STREAM, which an event stream never
                // sends, so the client got no headers at all and the
                // record stuck at waiting. Reopen forcing HTTP/1.1 so
                // the wantSse streamForward path below handles it.
                if (upstreamAlpn.equals("h2")
                        && nz(req.header("Accept")).toLowerCase(Locale.ROOT)
                                .contains("text/event-stream")) {
                    closeQuiet(origin);
                    origin = openOrigin(reqHost, reqPort, effScheme, host, effDestIp, r, true);
                    oOut = origin.getOutputStream();
                    upstreamAlpn = "http/1.1";
                    r.protocol = "HTTP/1.1";
                }
                if (upstreamAlpn.equals("h2")) {
                    if (wsReq) throw new IOException("WebSocket over upstream h2 not supported");
                    // Http2Client manages its own 120s idle; the 60s socket
                    // timeout would kill long-poll/gRPC streams first.
                    setTimeout(origin, LONG_SO_TIMEOUT_MS);
                    r.protocol = "h2";
                    Http2Client h2c = new Http2Client(origin.getInputStream(), oOut,
                            Http.MAX_BODY_BYTES);
                    final byte[] fSendBody = sendBody;
                    Http2Client.BodySource bodySource = null;
                    if (streamUpload) {
                        send100Continue(req, out);
                        final Http.Message fReq = req;
                        final ByteArrayOutputStream capB = new ByteArrayOutputStream();
                        final Pacer upPacer = fUpKbps > 0 ? new Pacer(fUpKbps) : null;
                        bodySource = sink -> {
                            try {
                                Http.PumpResult pr = Http.pumpBody(fReq,
                                        new PollingInputStream(bin,
                                                h2c::shouldStopUpload),
                                        false, null,
                                        (b, off, len) -> {
                                            sink.write(b, off, len);
                                            if (upPacer != null) upPacer.await(len);
                                            int room = 2 * 1024 * 1024 - capB.size();
                                            if (room > 0) capB.write(b, off, Math.min(room, len));
                                        });
                                r.reqBody = capB.toByteArray();
                                r.reqTrailers = new ArrayList<>(pr.trailers);
                                r.reqRawSize = fReq.rawHead.length + pr.rawBytes;
                                return pr.trailers;
                            } catch (EarlyResponseException early) {
                                r.reqBody = capB.toByteArray();
                                r.note = (r.note.isEmpty() ? "" : r.note + " ")
                                        + "源站早期响应，已停止上传";
                                return null;
                            } catch (IOException pumpErr) {
                                if (h2c.shouldStopUpload()) {
                                    r.reqBody = capB.toByteArray();
                                    return null;
                                }
                                throw pumpErr;
                            }
                        };
                    } else if (fSendBody.length > 0) {
                        bodySource = sink -> { sink.write(fSendBody, 0, fSendBody.length); return null; };
                    }
                    r.respStart = System.currentTimeMillis();
                    // vc831 batch5: stream upstream h2 responses live
                    // unless a response-stage rule/breakpoint needs the
                    // whole body (respBody/script/crypto/...). Fixes
                    // server-streaming gRPC + SSE without Accept:
                    // text/event-stream hanging to END_STREAM, and
                    // >32MB h2 downloads truncating. Head-only rules
                    // (delay/respHeader/status/throttle) still apply.
                    boolean h2Buffered = req.startLine.endsWith("HTTP/1.0")
                            || store.rules.needsBreakpoint(fullUrl, method, reqHost, false);
                    if (!h2Buffered) for (Rules.Rule rule
                            : store.rules.matching(fullUrl, method, reqHost, "response"))
                        if (!rule.type.equals("throttle") && !rule.type.equals("delay")
                                && !rule.type.equals("respHeader") && !rule.type.equals("status"))
                            h2Buffered = true;
                    final Pacer h2Pacer = fDownKbps > 0 ? new Pacer(fDownKbps) : null;
                    final long[] h2LastNotify = {0};
                    final String[] h2ContentEncoding = {""};
                    final String fFullUrl = fullUrl, fMethod = method, fReqHost = reqHost;
                    Http2Client.Listener h2Listener = h2Buffered ? null
                            : new Http2Client.Listener() {
                        public void onHead(int status, List<String[]> headers)
                                throws IOException {
                            String line = "HTTP/1.1 " + status + " " + statusTextOf(status);
                            List<String[]> hdrs = headers;
                            int code = status;
                            for (Rules.Rule rule : store.rules.matching(
                                    fFullUrl, fMethod, fReqHost, "response")) {
                                if (rule.type.equals("delay") && rule.delayMs > 0 && !"both".equals(rule.stage)) {
                                    Rules.markHit(rule, r);
                                    sleepDelay(rule.delayMs);
                                } else if (rule.type.equals("respHeader")) {
                                    hdrs = Rules.applyHeaderRule(hdrs, rule);
                                    Rules.markHit(rule, r);
                                } else if (rule.type.equals("status")) {
                                    Rules.markHit(rule, r);
                                    code = parseInt(rule.arg1, code);
                                    r.statusText = rule.arg2.isEmpty()
                                            ? statusTextOf(code) : rule.arg2;
                                    line = "HTTP/1.1 " + code + " " + r.statusText;
                                }
                            }
                            r.statusCode = code;
                            if (r.statusText == null || r.statusText.isEmpty())
                                r.statusText = statusTextOf(code);
                            r.respHeaders = hdrs;
                            for (String[] h : hdrs) {
                                if (h[0].equalsIgnoreCase("Content-Encoding"))
                                    h2ContentEncoding[0] = h[1];
                                if (h[0].equalsIgnoreCase("Content-Type")
                                        && h[1].toLowerCase(Locale.ROOT)
                                                .contains("text/event-stream"))
                                    r.protocol = "SSE";
                            }
                            byte[] headBytes = Http.buildStreamHead(line, hdrs,
                                    new HashSet<>(Arrays.asList(
                                            "connection", "keep-alive")));
                            r.respHeadSize = headBytes.length;
                            // HEAD/204/304: no chunked body allowed;
                            // defer to the buffered prebuiltResp path.
                            if ("HEAD".equalsIgnoreCase(fMethod)
                                    || code == 204 || code == 304) return;
                            setTimeout(client, LONG_SO_TIMEOUT_MS);
                            out.write(headBytes); out.flush();
                            h2StreamHeadSent[0] = true;
                            store.notifyChanged();
                        }
                        public void onData(byte[] b, int off, int len)
                                throws IOException {
                            if (!h2StreamHeadSent[0]) return; // deferred no-body
                            if (h2Pacer != null) h2Pacer.await(len);
                            Http.writeChunk(out, b, off, len);
                            out.flush();
                            int room = 2 * 1024 * 1024 - h2Capture.size();
                            if (room > 0) h2Capture.write(b, off, Math.min(room, len));
                            long now = System.currentTimeMillis();
                            if (now - h2LastNotify[0] >= 500) {
                                h2LastNotify[0] = now;
                                r.respBody = cap(h2Capture.toByteArray());
                                store.notifyChanged();
                            }
                        }
                    };
                    Http2Client.Response h2resp;
                    int origClientTimeoutH2 = 0;
                    try { origClientTimeoutH2 = client.getSoTimeout(); }
                    catch (Exception ignored) {}
                    if (streamUpload) setTimeout(client, 200);
                    try {
                        h2resp = h2c.exchange(method, effScheme,
                                authority(reqHost, reqPort, effScheme.equals("https") ? 443 : 80),
                                path, clean, bodySource, h2Listener);
                    } catch (Exception h2e) {
                        if (h2StreamHeadSent[0]) throw h2e; // partial stream sent
                        // Fall back to HTTP/1.1 on a fresh connection when
                        // the request is safely replayable: idempotent
                        // method and fully buffered body (not streaming).
                        boolean idempotent = method.equals("GET") || method.equals("HEAD")
                                || method.equals("OPTIONS") || method.equals("PUT")
                                || method.equals("DELETE");
                        if (streamUpload || !idempotent) throw h2e;
                        closeQuiet(origin);
                        origin = openOrigin(reqHost, reqPort, effScheme, host, effDestIp, r, true);
                        oOut = origin.getOutputStream();
                        r.protocol = "HTTP/1.1";
                        r.note = (r.note.isEmpty() ? "" : r.note + " ")
                                + "上游h2失败已回退HTTP/1.1";
                        h2resp = null;
                    } finally {
                        if (streamUpload)
                            setTimeout(client, origClientTimeoutH2);
                    }
                    if (h2resp == null) {
                        // fall through to the HTTP/1.1 send path below
                    } else if (h2StreamHeadSent[0]) {
                        pendingBody = false;
                        Http.writeLastChunk(out, h2resp.trailers);
                        r.respTrailers = h2resp.trailers;
                        r.respBodyTotal = h2resp.bodyTotal;
                        r.respBodyTruncated = h2resp.bodyTotal > h2Capture.size();
                        r.respBody = r.respBodyTruncated ? h2Capture.toByteArray()
                                : cap(Http.decodeContent(h2Capture.toByteArray(),
                                        h2ContentEncoding[0]));
                        if (r.respBodyTruncated)
                            r.note = (r.note.isEmpty() ? "" : r.note + " ")
                                    + "大Body流式转发，记录仅保留前2MB（共"
                                    + h2resp.bodyTotal + "字节）";
                        r.respRawSize = r.respHeadSize + h2resp.bodyTotal;
                        r.respEnd = System.currentTimeMillis();
                        r.state = "完成";
                        h2StreamedDone = true;
                    } else {
                    pendingBody = false;
                    prebuiltResp = new Http.Message();
                    prebuiltResp.startLine = "HTTP/1.1 " + h2resp.status + " "
                            + statusTextOf(h2resp.status);
                    prebuiltResp.headers = h2resp.headers;
                    prebuiltResp.trailers = h2resp.trailers;
                    prebuiltResp.body = h2resp.body;
                    prebuiltResp.rawHead = Http.buildStreamHead(
                            prebuiltResp.startLine, h2resp.headers, null);
                    prebuiltResp.rawSize = prebuiltResp.rawHead.length + h2resp.bodyTotal;
                    if (h2resp.truncated)
                        r.note = (r.note.isEmpty() ? "" : r.note + " ")
                                + "上游h2响应超过32MB，记录与转发截断（共" + h2resp.bodyTotal + "字节）";
                    }
                }
                if (h2StreamedDone) {
                    closeQuiet(origin);
                    store.notifyChanged();
                    if (clientClose) break;
                    req = null; continue;
                }
                BufferedInputStream oIn = null;
                Http.Message earlyHead = null;
                if (prebuiltResp == null && streamUpload) {
                    // Chunked head + pumped body; record keeps 2MB cap.
                    // The origin response head is read concurrently: an
                    // early final response (413/401/...) stops the pump
                    // and is forwarded, instead of waiting for the whole
                    // upload while the client waits for the response.
                    send100Continue(req, out);
                    oOut.write(Http.buildStreamHead(method + " " + path + " HTTP/1.1", clean, drop));
                    oOut.flush();
                    oIn = new BufferedInputStream(origin.getInputStream());
                    boolean longLived = wsReq || nz(req.header("Accept"))
                            .toLowerCase(Locale.ROOT)
                            .contains("text/event-stream");
                    if (longLived) setTimeout(origin, LONG_SO_TIMEOUT_MS);
                    EarlyHeadReader reader = new EarlyHeadReader();
                    reader.start(oIn, method);
                    final ByteArrayOutputStream capB = new ByteArrayOutputStream();
                    final Pacer upPacer = fUpKbps > 0 ? new Pacer(fUpKbps) : null;
                    final OutputStream fOOut = oOut;
                    final long[] pumpedBytes = {0};
                    int origClientTimeout = 0;
                    try { origClientTimeout = client.getSoTimeout(); }
                    catch (Exception ignored) {}
                    setTimeout(client, 200);
                    boolean earlyStopped = false;
                    try {
                        Http.PumpResult pr = Http.pumpBody(req,
                                new PollingInputStream(bin,
                                        reader::shouldStopUpload),
                                false, null, (b, off, len) -> {
                            Http.writeChunk(fOOut, b, off, len);
                            fOOut.flush();
                            if (upPacer != null) upPacer.await(len);
                            pumpedBytes[0] += len;
                            int room = 2 * 1024 * 1024 - capB.size();
                            if (room > 0) capB.write(b, off, Math.min(room, len));
                        });
                        Http.writeLastChunk(oOut, pr.trailers);
                        r.reqTrailers = new ArrayList<>(pr.trailers);
                        r.reqRawSize = req.rawHead.length + pr.rawBytes;
                        if (pr.bodyBytes > capB.size())
                            r.note = (r.note.isEmpty() ? "" : r.note + " ")
                                    + "大请求体流式上传，记录仅保留前2MB（共" + pr.bodyBytes + "字节）";
                    } catch (EarlyResponseException early) {
                        earlyStopped = true;
                    } catch (Exception pumpErr) {
                        if (reader.head != null
                                && Http.statusCode(reader.head.startLine) >= 300) {
                            earlyStopped = true; // origin closed after early reply
                        } else {
                            closeQuiet(origin); // unblock head reader
                            reader.joinQuiet();
                            throw pumpErr;
                        }
                    } finally {
                        setTimeout(client, longLived
                                ? LONG_SO_TIMEOUT_MS : origClientTimeout);
                    }
                    if (!reader.joinQuiet(35000)) {
                        closeQuiet(origin); // head wait bound, as readHead had
                        reader.joinQuiet();
                    }
                    earlyHead = reader.head;
                    r.reqBody = capB.toByteArray();
                    r.reqBodyTotal = Math.max(r.reqBodyTotal, pumpedBytes[0]);
                    if (earlyStopped) {
                        // Unread upload bytes remain on the client
                        // connection: it cannot carry another request.
                        clientClose = true;
                        r.note = (r.note.isEmpty() ? "" : r.note + " ")
                                + "源站早期响应，已停止上传";
                    }
                    pendingBody = false;
                } else if (prebuiltResp == null) {
                    byte[] reqBytes = Http.build(method + " " + path + " HTTP/1.1", clean, sendBody, drop);
                    if (fUpKbps > 0) writePaced(oOut, reqBytes, fUpKbps);
                    else oOut.write(reqBytes);
                    oOut.flush();
                }
                r.respStart = System.currentTimeMillis();
                if (oIn == null)
                    oIn = new BufferedInputStream(origin.getInputStream());
                boolean wantWs = "websocket".equalsIgnoreCase(nz(req.header("Upgrade")));
                boolean wantSse = nz(req.header("Accept")).toLowerCase(Locale.ROOT).contains("text/event-stream");
                if (prebuiltResp == null && (wantWs || wantSse)) {
                    setTimeout(client, LONG_SO_TIMEOUT_MS); // long-lived: ping/heartbeat cadence
                    setTimeout(origin, LONG_SO_TIMEOUT_MS);
                    Http.Message head = earlyHead != null ? earlyHead
                            : Http.readHead(oIn); // skips interim 1xx, keeps 101
                    if (head == null) throw new EOFException("empty response");
                    r.statusCode = Http.statusCode(head.startLine);
                    String[] hsp = head.startLine.split(" ", 3);
                    r.statusText = hsp.length > 2 ? hsp[2] : "";
                    r.respHeaders = head.headers;
                    r.respHeadSize = head.rawHead.length;
                    boolean isSse = nz(head.header("Content-Type"))
                            .toLowerCase(Locale.ROOT).contains("text/event-stream");
                    r.protocol = (wantWs && r.statusCode == 101) ? "WebSocket"
                            : isSse ? "SSE" : r.protocol;
                    out.write(head.rawHead); out.flush();
                    store.notifyChanged();
                    if (wantWs && r.statusCode == 101) {
                        tunnelWebSocket(client, bin, origin, oIn, r);
                    } else {
                        // SSE / streaming: forward chunked or raw, recording text
                        streamForward(oIn, out, r, head);
                    }
                    r.state = "完成";
                    r.respEnd = System.currentTimeMillis();
                    store.notifyChanged();
                    closeQuiet(origin);
                    break;
                }
                // ---- streaming response path: no response-stage rules /
                // breakpoint => forward body chunk-by-chunk, never buffer
                // it whole (large downloads / media). Record keeps a 2MB
                // head cap + total size + trailers.
                boolean respRules = store.rules.needsBreakpoint(fullUrl, method, reqHost, false);
                if (!respRules) for (Rules.Rule rule
                        : store.rules.matching(fullUrl, method, reqHost, "response"))
                    // throttle/delay/respHeader/status don't need the body
                    // buffered: applied to the head before streaming.
                    if (!rule.type.equals("throttle") && !rule.type.equals("delay")
                            && !rule.type.equals("respHeader"))
                        respRules = true; // status too: 204/304/1xx must not stream chunked body
                if (req.startLine.endsWith("HTTP/1.0")) respRules = true; // 1.0 cannot read chunked
                Http.Message respHead = (respRules || prebuiltResp != null)
                        ? null : earlyHead != null ? earlyHead
                        : Http.readHead(oIn);
                if (respHead != null && !Http.noBody(respHead, true, method)) {
                    r.statusCode = Http.statusCode(respHead.startLine);
                    String[] ssp = respHead.startLine.split(" ", 3);
                    r.statusText = ssp.length > 2 ? ssp[2] : "";
                    // Head-only response rules applied before streaming.
                    String streamLine = respHead.startLine;
                    List<String[]> streamHeaders = respHead.headers;
                    for (Rules.Rule rule : store.rules.matching(fullUrl, method, reqHost, "response")) {
                        if (rule.type.equals("delay") && rule.delayMs > 0 && !"both".equals(rule.stage)) {
                            Rules.markHit(rule, r);
                            sleepDelay(rule.delayMs);
                        } else if (rule.type.equals("respHeader")) {
                            streamHeaders = Rules.applyHeaderRule(streamHeaders, rule);
                            Rules.markHit(rule, r);
                        } else if (rule.type.equals("status")) {
                            Rules.markHit(rule, r);
                            int c = parseInt(rule.arg1, r.statusCode);
                            r.statusText = rule.arg2.isEmpty() ? r.statusText : rule.arg2;
                            streamLine = "HTTP/1.1 " + c + " " + r.statusText;
                            r.statusCode = c;
                        }
                    }
                    r.respHeaders = streamHeaders;
                    r.respHeadSize = respHead.rawHead.length;
                    // vc831 batch5: SSE without Accept: text/event-stream
                    // already streamed live here, but was labelled
                    // HTTP/1.1 and the record body stayed empty until
                    // the stream ended. Label by Content-Type and
                    // publish the capture live (500ms throttle).
                    boolean streamIsSse = nz(respHead.header("Content-Type"))
                            .toLowerCase(Locale.ROOT).contains("text/event-stream");
                    if (streamIsSse) {
                        r.protocol = "SSE";
                        setTimeout(client, LONG_SO_TIMEOUT_MS);
                        setTimeout(origin, LONG_SO_TIMEOUT_MS);
                    }
                    store.notifyChanged();
                    out.write(Http.buildStreamHead(streamLine, streamHeaders,
                            new HashSet<>(Arrays.asList("connection", "keep-alive"))));
                    out.flush();
                    final ByteArrayOutputStream capture = new ByteArrayOutputStream();
                    final Pacer pacer = fDownKbps > 0 ? new Pacer(fDownKbps) : null;
                    final long[] streamLastNotify = {0};
                    Http.PumpResult pr;
                    try {
                        pr = Http.pumpBody(respHead, oIn, true, method, (b, off, len) -> {
                            Http.writeChunk(out, b, off, len);
                            out.flush();
                            if (pacer != null) pacer.await(len);
                            int room = 2 * 1024 * 1024 - capture.size();
                            if (room > 0) capture.write(b, off, Math.min(room, len));
                            if (streamIsSse) {
                                long now = System.currentTimeMillis();
                                if (now - streamLastNotify[0] >= 500) {
                                    streamLastNotify[0] = now;
                                    r.respBody = cap(capture.toByteArray());
                                    store.notifyChanged();
                                }
                            }
                        });
                        Http.writeLastChunk(out, pr.trailers);
                    } catch (Exception streamErr) {
                        // Head + partial body already sent: framing cannot be
                        // repaired with a 502; close and record the failure.
                        r.state = "失败";
                        r.note = "流式转发中断: " + streamErr.getClass().getSimpleName()
                                + ": " + nz(streamErr.getMessage());
                        r.respBody = capture.toByteArray();
                        r.respBodyTruncated = true;
                        r.respEnd = System.currentTimeMillis();
                        store.notifyChanged();
                        closeQuiet(origin);
                        break;
                    }
                    r.respTrailers = pr.trailers;
                    r.respBodyTotal = pr.bodyBytes;
                    r.respBodyTruncated = pr.bodyBytes > capture.size();
                    r.respBody = r.respBodyTruncated ? capture.toByteArray()
                            : cap(Http.decodeContent(capture.toByteArray(),
                                    respHead.header("Content-Encoding")));
                    if (r.respBodyTruncated)
                        r.note = (r.note.isEmpty() ? "" : r.note + " ")
                                + "大Body流式转发，记录仅保留前2MB（共" + pr.bodyBytes + "字节）";
                    r.respRawSize = respHead.rawHead.length + pr.rawBytes;
                    r.respEnd = System.currentTimeMillis();
                    r.state = "完成";
                    closeQuiet(origin);
                    store.notifyChanged();
                    if (clientClose) break;
                    req = null; continue;
                }
                Http.Message resp = prebuiltResp != null ? prebuiltResp
                        : respHead != null
                        ? Http.readBody(respHead, oIn, true, method, null, 0)
                        : earlyHead != null
                        ? Http.readBody(earlyHead, oIn, true, method, null, 0)
                        : Http.read(oIn, true, method);
                if (resp == null) throw new EOFException("empty response");
                r.statusCode = Http.statusCode(resp.startLine);
                String[] sp = resp.startLine.split(" ", 3);
                r.statusText = sp.length > 2 ? sp[2] : "";
                r.respHeaders = resp.headers;
                r.respTrailers = resp.trailers;
                r.respHeadSize = resp.rawHead.length;
                r.respBody = cap(Http.decodeContent(resp.body, resp.header("Content-Encoding")));
                r.respRawSize = resp.rawSize;
                r.respEnd = System.currentTimeMillis();
                r.state = "完成";
                // ---- rewrite rules / breakpoints (response stage) ----
                List<String[]> respHeadersOut = resp.headers;
                byte[] respBodyOut = resp.body;
                String respLineOut = resp.startLine;
                boolean bodyTouched = false;
                for (Rules.Rule rule : store.rules.matching(fullUrl, method, reqHost, "response")) {
                    if (rule.type.equals("delay") && rule.delayMs > 0 && !"both".equals(rule.stage)) {
                        Rules.markHit(rule, r);
                        sleepDelay(rule.delayMs);
                    } else if (rule.type.equals("respHeader")) {
                        respHeadersOut = Rules.applyHeaderRule(respHeadersOut, rule);
                        Rules.markHit(rule, r);
                    } else if (rule.type.equals("respBody")) {
                        if (!Http.canDecode(resp.header("Content-Encoding"))) {
                            r.note = (r.note.isEmpty() ? "" : r.note + " ") + "响应体编码不支持解码，改写跳过";
                            continue;
                        }
                        byte[] decoded = Http.decodeContentStrict(respBodyOut, resp.header("Content-Encoding"));
                        if (decoded == null) {
                            r.note = (r.note.isEmpty() ? "" : r.note + " ") + "响应体解码失败/超限，改写跳过";
                            continue;
                        }
                        Rules.markHit(rule, r);
                        respBodyOut = Rules.applyBodyReplace(decoded, rule.arg1, rule.arg2, rule.regex);
                        bodyTouched = true;
                    } else if (rule.type.equals("respCrypto")) {
                        Rules.markHit(rule, r);
                        respBodyOut = Crypto.apply(respBodyOut, rule.arg1, rule.arg2, false);
                        bodyTouched = true;
                    } else if (rule.type.equals("script")) {
                        Rules.markHit(rule, r);
                        byte[] decResp = Http.decodeContentStrict(respBodyOut, resp.header("Content-Encoding"));
                        boolean decodable = decResp != null;
                        byte[] decoded = decodable ? decResp : respBodyOut;
                        Script.Result sr = Script.run(rule.arg1, false, respHeadersOut, decoded,
                                new Script.Context(method, fullUrl, r.statusCode));
                        respHeadersOut = sr.headers;
                        if (decodable) { respBodyOut = sr.body; bodyTouched = true; }
                        if (!sr.logs.isEmpty()) r.note = (r.note.isEmpty() ? "" : r.note + " ") + "脚本: " + String.join("; ", sr.logs);
                        if (sr.status > 0) {
                            respLineOut = "HTTP/1.1 " + sr.status + " " + r.statusText;
                            r.statusCode = sr.status;
                        }
                    } else if (rule.type.equals("status")) {
                        Rules.markHit(rule, r);
                        int c = parseInt(rule.arg1, r.statusCode);
                        respLineOut = "HTTP/1.1 " + c + " " + (rule.arg2.isEmpty() ? r.statusText : rule.arg2);
                        r.statusCode = c;
                    }
                }
                if (store.rules.needsBreakpoint(fullUrl, method, reqHost, false)) {
                    Rules.Pending bp = store.rules.awaitBreakpoint("响应", r, respHeadersOut, respBodyOut);
                    if (bp.decision.equals("中断")) {
                        r.state = "失败"; r.note = "断点中断响应";
                        store.notifyChanged();
                        break;
                    }
                    if (bp.editedHeaders != null) respHeadersOut = bp.editedHeaders;
                    if (bp.editedBody != null) { respBodyOut = bp.editedBody; bodyTouched = true; }
                    if (bp.editedStatus > 0) {
                        respLineOut = "HTTP/1.1 " + bp.editedStatus + " " + r.statusText;
                        r.statusCode = bp.editedStatus;
                    }
                }
                if (bodyTouched) {
                    respHeadersOut = Rules.applyHeader(respHeadersOut, "Content-Encoding", "");
                    r.respBody = cap(respBodyOut);
                }
                // Record shows what the client actually received (rewritten
                // headers/status included), not the pre-rewrite origin values.
                r.respHeaders = respHeadersOut;
                String[] spOut = respLineOut.split(" ", 3);
                if (spOut.length > 2) r.statusText = spOut[2];
                if ("HEAD".equalsIgnoreCase(method) || req.startLine.endsWith("HTTP/1.0"))
                    out.write(Http.build(respLineOut, respHeadersOut, respBodyOut,
                            new HashSet<>(Arrays.asList("connection", "keep-alive")), true));
                else
                    out.write(Http.buildWithTrailers(respLineOut, respHeadersOut, respBodyOut,
                            new HashSet<>(Arrays.asList("connection", "keep-alive")),
                            resp.trailers));
                out.flush();
                closeQuiet(origin);
            } catch (Exception e) {
                closeQuiet(origin); // upstream/handshake/read failure: no leak
                r.state = "失败";
                r.note = (h2StreamHeadSent[0] ? "h2流式转发中断: " : "")
                        + e.getClass().getSimpleName() + ": " + nz(e.getMessage());
                if (h2StreamHeadSent[0]) {
                    r.respBody = h2Capture.toByteArray();
                    r.respBodyTruncated = true;
                }
                r.respEnd = System.currentTimeMillis();
                store.notifyChanged();
                if (h2StreamHeadSent[0]) break; // framing already sent, no 502
                try {
                    byte[] body = ("YuCapture upstream error: " + r.note).getBytes(StandardCharsets.UTF_8);
                    out.write(Http.build("HTTP/1.1 502 Bad Gateway",
                            Collections.<String[]>singletonList(new String[]{"Content-Type", "text/plain; charset=utf-8"}),
                            body, null));
                    out.flush();
                } catch (Exception ignored) {}
                break;
            }
            store.notifyChanged();
            if (clientClose) break;
            req = null;
        }
        closeQuiet(client);
    }

    /** Connect to the origin (TUN dest-IP fallback when the Host header
     *  disagrees) and wrap TLS for https. When {@code r} is non-null the
     *  server address / cert info are recorded on it; pass null for
     *  unrecorded forwarding. Caller owns closing the returned socket;
     *  on failure every socket opened here is closed before rethrowing. */
    private Socket openOrigin(String reqHost, int reqPort, String scheme,
                              String host, String destIp, Record r) throws Exception {
        return openOrigin(reqHost, reqPort, scheme, host, destIp, r, false);
    }
    private Socket openOrigin(String reqHost, int reqPort, String scheme,
                              String host, String destIp, Record r,
                              boolean forceHttp11) throws Exception {
        Socket originRaw;
        if (destIp != null && !destIp.equals(reqHost)) {
            // TUN: connect the IP the app actually dialed; SNI/verify name
            // stays reqHost. Fall back to DNS only if that IP is dead.
            try { originRaw = connectOrigin(destIp, reqPort); }
            catch (IOException e) { originRaw = connectOrigin(reqHost, reqPort); }
        } else originRaw = connectOrigin(reqHost, reqPort);
        if (r != null) r.serverAddr = String.valueOf(originRaw.getRemoteSocketAddress());
        if (!scheme.equals("https")) return originRaw;
        SSLSocket st = null;
        try {
            SSLSocketFactory sf = upstreamFactory();
            st = track((SSLSocket) sf.createSocket(originRaw, reqHost, reqPort, true));
            setTimeout(st, SO_TIMEOUT_MS); // bound upstream handshake/idle
            SSLParameters p = st.getSSLParameters();
            if (!isIpLiteral(reqHost))
                p.setServerNames(Collections.singletonList(new SNIHostName(reqHost)));
            // Endpoint identification always: IP literals verify iPAddress
            // SAN; skipping it accepted any trusted cert for IP targets.
            p.setEndpointIdentificationAlgorithm("HTTPS");
            try { p.setApplicationProtocols(forceHttp11
                    ? new String[]{"http/1.1"} : new String[]{"h2", "http/1.1"}); }
            catch (Throwable ignored) {}
            st.setSSLParameters(p);
            st.startHandshake();
            if (r != null) {
                fillCertInfo(r, st);
                if (r.tlsVersion.isEmpty()) r.tlsVersion = st.getSession().getProtocol();
                if (r.tlsCipher.isEmpty()) r.tlsCipher = st.getSession().getCipherSuite();
            }
            return st;
        } catch (Exception e) {
            closeQuiet(st);       // also closes originRaw (autoClose)
            closeQuiet(originRaw);
            throw e;
        }
    }

    /** Forward one request without recording （暂停记录/永不记录）: no record,
     *  no rewrite rules, no breakpoints, original headers (incl.
     *  Accept-Encoding) forwarded as-is. Returns true when the client
     *  connection may carry another request. */
    boolean isProxyCredential(String v){
        if(v==null||!store.settings.accessOn||store.settings.accessToken.isEmpty())return false;
        if(v.equals("Bearer "+store.settings.accessToken))return true;
        if(v.startsWith("Basic ")){
            try{String d=new String(Base64.getDecoder().decode(v.substring(6)),StandardCharsets.UTF_8);
                return d.endsWith(":"+store.settings.accessToken)||d.equals(store.settings.accessToken);
            }catch(Exception ignored){}
        }
        return false;
    }
    private boolean forwardUnrecorded(Socket client, BufferedInputStream bin,
                                      OutputStream out, String scheme, String host,
                                      Http.Message req, String method, String path,
                                      String reqHost, int reqPort, String destIp,
                                      boolean pendingBody, OutputStream clientOut) {
        if (reqHost == null || reqHost.isEmpty()) {
            writeBadRequest(out);
            return false;
        }
        boolean clientClose = clientWantsClose(req);
        Socket origin = null;
        try {
            origin = openOrigin(reqHost, reqPort, scheme, host, destIp, null, true);
            List<String[]> fwd = new ArrayList<>(req.headers);
            fwd.removeIf(h -> h[0].equalsIgnoreCase("Proxy-Authorization")
                    || (h[0].equalsIgnoreCase("Authorization")&&isProxyCredential(h[1])));
            boolean wsFwd = "websocket".equalsIgnoreCase(nz(req.header("Upgrade")));
            fwd.removeIf(h -> h[0].equalsIgnoreCase("Connection"));
            fwd.add(new String[]{"Connection", wsFwd ? "Upgrade" : "close"});
            OutputStream oOut = origin.getOutputStream();
            Set<String> dropH = new HashSet<>(Arrays.asList(
                    "proxy-connection", "connection", "keep-alive", "expect",
                    "proxy-authorization"));
            if (wsFwd) dropH.remove("connection");
            BufferedInputStream oIn = null;
            Http.Message earlyHead = null;
            if (pendingBody && (Http.isChunked(req) || Http.contentLength(req) > 0)) {
                send100Continue(req, clientOut);
                oOut.write(Http.buildStreamHead(method + " " + path + " HTTP/1.1", fwd, dropH));
                oOut.flush();
                // Same early-response handling as the recorded path.
                oIn = new BufferedInputStream(origin.getInputStream());
                EarlyHeadReader reader = new EarlyHeadReader();
                reader.start(oIn, method);
                int origClientTimeout = 0;
                try { origClientTimeout = client.getSoTimeout(); }
                catch (Exception ignored) {}
                setTimeout(client, 200);
                try {
                    Http.PumpResult pr = Http.pumpBody(req,
                            new PollingInputStream(bin,
                                    reader::shouldStopUpload),
                            false, null, (b, off, len) -> {
                        Http.writeChunk(oOut, b, off, len);
                        oOut.flush();
                    });
                    Http.writeLastChunk(oOut, pr.trailers);
                } catch (EarlyResponseException early) {
                    clientClose = true;
                } catch (Exception pumpErr) {
                    if (reader.head != null
                            && Http.statusCode(reader.head.startLine) >= 300) {
                        clientClose = true;
                    } else {
                        closeQuiet(origin);
                        reader.joinQuiet();
                        throw pumpErr;
                    }
                } finally {
                    setTimeout(client, origClientTimeout);
                }
                if (!reader.joinQuiet(35000)) {
                    closeQuiet(origin);
                    reader.joinQuiet();
                }
                earlyHead = reader.head;
            } else {
                oOut.write(Http.build(method + " " + path + " HTTP/1.1", fwd, req.body, dropH));
                oOut.flush();
            }
            if (oIn == null)
                oIn = new BufferedInputStream(origin.getInputStream());
            boolean wantWs = "websocket".equalsIgnoreCase(nz(req.header("Upgrade")));
            boolean wantSse = nz(req.header("Accept")).toLowerCase(Locale.ROOT).contains("text/event-stream");
            if (wantWs || wantSse) {
                setTimeout(client, LONG_SO_TIMEOUT_MS);
                setTimeout(origin, LONG_SO_TIMEOUT_MS);
                Http.Message head = earlyHead != null ? earlyHead
                        : Http.readHead(oIn);
                if (head == null) throw new EOFException("empty response");
                out.write(head.rawHead); out.flush();
                if (wantWs && Http.statusCode(head.startLine) == 101) {
                    // raw bidirectional copy; oIn may already buffer frames
                    final Socket originF = origin;
                    Thread up = new Thread(() -> {
                        try { copyStream(bin, originF.getOutputStream()); }
                        catch (Exception ignored) {}
                        try { originF.shutdownOutput(); } catch (Exception ignored) {}
                    }, "yc-ws-unrecorded-up");
                    runAux(up, () -> closeQuiet(originF));
                    copyStream(oIn, out);
                } else {
                    streamForward(oIn, out, null, head);
                }
                closeQuiet(origin);
                return false; // long-lived stream consumed the connection
            }
            Http.Message head = earlyHead != null ? earlyHead
                    : Http.readHead(oIn);
            if (head == null) throw new EOFException("empty response");
            if (req.startLine.endsWith("HTTP/1.0") && !Http.noBody(head, true, method)) {
                Http.Message resp = Http.readBody(head, oIn, true, method, null, 0);
                out.write(Http.build(resp.startLine, resp.headers, resp.body,
                        new HashSet<>(Arrays.asList("connection", "keep-alive"))));
                out.flush();
            } else if (Http.noBody(head, true, method)) {
                Http.Message resp = Http.readBody(head, oIn, true, method, null, 0);
                out.write(Http.build(resp.startLine, resp.headers, resp.body,
                        new HashSet<>(Arrays.asList("connection", "keep-alive")),
                        "HEAD".equalsIgnoreCase(method)));
                out.flush();
            } else {
                // stream without buffering (pause/never-record large bodies)
                out.write(Http.buildStreamHead(head.startLine, head.headers,
                        new HashSet<>(Arrays.asList("connection", "keep-alive"))));
                out.flush();
                Http.PumpResult pr = Http.pumpBody(head, oIn, true, method, (b, off, len) -> {
                    Http.writeChunk(out, b, off, len);
                    out.flush();
                });
                Http.writeLastChunk(out, pr.trailers);
            }
            closeQuiet(origin);
            return !clientClose;
        } catch (Exception e) {
            closeQuiet(origin);
            store.log("未记录转发失败 " + reqHost + ": " + e.getMessage());
            try {
                byte[] body = ("YuCapture upstream error: " + e.getClass().getSimpleName()
                        + ": " + nz(e.getMessage())).getBytes(StandardCharsets.UTF_8);
                out.write(Http.build("HTTP/1.1 502 Bad Gateway",
                        Collections.<String[]>singletonList(
                                new String[]{"Content-Type", "text/plain; charset=utf-8"}),
                        body, null));
                out.flush();
            } catch (Exception ignored) {}
            return false;
        }
    }
    static String statusTextOf(int code) {
        switch (code) {
            case 200: return "OK"; case 201: return "Created";
            case 204: return "No Content"; case 301: return "Moved Permanently";
            case 302: return "Found"; case 304: return "Not Modified";
            case 400: return "Bad Request"; case 401: return "Unauthorized";
            case 403: return "Forbidden"; case 404: return "Not Found";
            case 500: return "Internal Server Error"; case 502: return "Bad Gateway";
            case 503: return "Service Unavailable";
            default: return "";
        }
    }
    private static void send100Continue(Http.Message req, OutputStream out) {
        String expect = req.header("Expect");
        if (expect != null && expect.toLowerCase(Locale.ROOT).contains("100-continue")) {
            try {
                out.write("HTTP/1.1 100 Continue\r\n\r\n"
                        .getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
            } catch (Exception ignored) {}
        }
    }
    /** Token-bucket pacing for weak-network simulation. */
    final class Pacer {
        private final long bytesPerSec;
        private final long gen = generation;
        private long startMs = -1, sent = 0;
        Pacer(int kbps) { bytesPerSec = Math.max(1, kbps) * 1000L / 8; }
        void await(int len) {
            if (startMs < 0) { startMs = System.currentTimeMillis(); sent = 0; }
            sent += len;
            long targetMs = startMs + sent * 1000L / bytesPerSec;
            long wait;
            while (running && generation == gen
                    && (wait = targetMs - System.currentTimeMillis()) > 0)
                sleep(Math.min(wait, 200));
        }
    }
    private void writePaced(OutputStream out, byte[] data, int kbps)
            throws IOException {
        Pacer pacer = new Pacer(kbps);
        int off = 0;
        while (off < data.length) {
            int n = Math.min(8192, data.length - off);
            out.write(data, off, n);
            out.flush();
            pacer.await(n);
            off += n;
        }
    }
    private static void copyStream(InputStream in, OutputStream out) {
        try {
            byte[] buf = new byte[16384]; int r;
            while ((r = in.read(buf)) != -1) { out.write(buf, 0, r); out.flush(); }
        } catch (Exception ignored) {}
    }

    /** Frame-log recording cap: the StringBuilder must stop growing on a
     *  long-lived socket (cap() only truncated the copied respBody, the
     *  builder itself grew without bound and was re-copied per frame).
     *  Forwarding is unaffected; only the recorded log truncates, once,
     *  with a marker. Per-frame text is already capped by Ws.Frame.text(). */
    static final int WS_FRAME_LOG_MAX_CHARS = 512 * 1024;
    static void appendFrameRecord(StringBuilder frames, String arrow, Ws.Frame f) {
        if (frames.length() >= WS_FRAME_LOG_MAX_CHARS) return;
        String line = arrow + f.opcodeName() + ": " + f.text() + "\n";
        String marker = "…（帧记录已达上限，后续帧仅转发不再记录）\n";
        if (frames.length() + line.length() <= WS_FRAME_LOG_MAX_CHARS) {
            frames.append(line);
        } else {
            // Truncate the final line so the log (marker included) never
            // exceeds the cap by a whole frame's text.
            int room = WS_FRAME_LOG_MAX_CHARS - marker.length() - frames.length();
            if (room > 0) frames.append(line, 0, Math.min(room, line.length()));
            frames.append(marker);
        }
    }
    private void tunnelWebSocket(Socket client, InputStream clientIn, Socket origin,
                                 InputStream originIn, Record r) {
        StringBuilder frames = new StringBuilder();
        long[] lastNotify = {0};
        Thread up = new Thread(() -> {
            try {
                OutputStream oOut = origin.getOutputStream();
                while (true) {
                    // client frames are masked; parse for display, forward raw rebuilt masked
                    Ws.Frame f = Ws.forwardOne(clientIn, oOut, true);
                    if (f == null) break;
                    long nowN = System.currentTimeMillis();
                    synchronized (frames) {
                        appendFrameRecord(frames, "→ ", f);
                        // Copying the whole frame log per frame is O(n^2)
                        // on chatty sockets; refresh at notify cadence.
                        if (nowN - lastNotify[0] > 500)
                            r.respBody = cap(frames.toString().getBytes(StandardCharsets.UTF_8));
                    }
                    if (nowN - lastNotify[0] > 500) { lastNotify[0] = nowN; store.notifyChanged(); }
                    if (f.opcode == 8) break;
                }
            } catch (Exception ignored) {}
            synchronized (frames) {
                r.respBody = cap(frames.toString().getBytes(StandardCharsets.UTF_8));
            }
            try { origin.shutdownOutput(); } catch (Exception ignored) {}
            // grace for peer close echo, then force-close so down thread exits
            Thread killer = new Thread(() -> {
                try { Thread.sleep(5000); } catch (Exception ignored) {}
                closeQuiet(origin); closeQuiet(client);
            }, "yc-ws-kill");
            runAux(killer, null);
        }, "yc-ws-up");
        runAux(up, () -> { closeQuiet(origin); closeQuiet(client); });
        try {
            OutputStream cOut = client.getOutputStream();
            while (true) {
                Ws.Frame f = Ws.forwardOne(originIn, cOut, false);
                if (f == null) break;
                long nowN2 = System.currentTimeMillis();
                synchronized (frames) {
                    appendFrameRecord(frames, "← ", f);
                    if (nowN2 - lastNotify[0] > 500)
                        r.respBody = cap(frames.toString().getBytes(StandardCharsets.UTF_8));
                    r.respRawSize += f.totalLen>=0?f.totalLen:f.payload.length;
                }
                if (nowN2 - lastNotify[0] > 500) { lastNotify[0] = nowN2; store.notifyChanged(); }
                if (f.opcode == 8) break;
            }
        } catch (Exception ignored) {}
        synchronized (frames) {
            r.respBody = cap(frames.toString().getBytes(StandardCharsets.UTF_8));
        }
        store.notifyChanged();
    }
    private void streamForward(InputStream oIn, OutputStream out, Record r, Http.Message head) {
        ByteArrayOutputStream recorded = new ByteArrayOutputStream();
        long[] lastNotify = {0};
        // vc847: true-SSE (no CL/chunked) never set respRawSize/
        // respBodyTotal, so the list showed only the request size
        // (146 B for a 1.6 KB stream) and HAR bodySize was wrong.
        long[] totalBody = {0};
        long headSize = head != null && head.rawHead != null ? head.rawHead.length : 0;
        try {
            if (Http.isChunked(head) || Http.contentLength(head) >= 0) {
                // Validated framing (chunk size/trailing line/CL) via
                // pumpBody; re-chunk to client (head already sent raw
                // with its TE/CL: chunked stays chunked; CL body sent
                // as-is chunks would corrupt, so CL writes raw).
                boolean chunked = Http.isChunked(head);
                Http.PumpResult pr = Http.pumpBody(head, oIn, true, null,
                        (b, off, len) -> {
                            if (chunked) Http.writeChunk(out, b, off, len);
                            else out.write(b, off, len);
                            out.flush();
                            if (recorded.size() < 2 * 1024 * 1024)
                                recorded.write(b, off,
                                        Math.min(len, 2 * 1024 * 1024 - recorded.size()));
                            totalBody[0] += len;
                            long now = System.currentTimeMillis();
                            if (r != null && now - lastNotify[0] >= 500) {
                                lastNotify[0] = now;
                                r.respBody = cap(recorded.toByteArray());
                                r.respBodyTotal = totalBody[0];
                                r.respRawSize = headSize + totalBody[0];
                                store.notifyChanged();
                            }
                        });
                if (chunked) Http.writeLastChunk(out, pr.trailers);
                if (r != null) {
                    r.respTrailers = pr.trailers;
                    totalBody[0] = pr.bodyBytes;
                    r.respBodyTotal = pr.bodyBytes;
                    r.respRawSize = headSize + pr.rawBytes;
                }
            } else {
                // No CL, not chunked: stream until close (true SSE).
                byte[] buf = new byte[8192]; int n;
                while ((n = oIn.read(buf)) != -1) {
                    out.write(buf, 0, n); out.flush();
                    totalBody[0] += n;
                    if (recorded.size() < 2 * 1024 * 1024)
                        recorded.write(buf, 0,
                                Math.min(n, 2 * 1024 * 1024 - recorded.size()));
                    long now = System.currentTimeMillis();
                    if (r != null && now - lastNotify[0] >= 500) {
                        lastNotify[0] = now;
                        r.respBody = cap(recorded.toByteArray());
                        r.respBodyTotal = totalBody[0];
                        r.respRawSize = headSize + totalBody[0];
                        store.notifyChanged();
                    }
                }
                if (r != null) {
                    r.respBodyTotal = totalBody[0];
                    r.respRawSize = headSize + totalBody[0];
                }
            }
        } catch (Exception ignored) {}
        if (r != null) {
            r.respBody = cap(recorded.toByteArray());
            if (r.respBodyTotal < totalBody[0]) r.respBodyTotal = totalBody[0];
            if (r.respRawSize <= 0 && totalBody[0] > 0)
                r.respRawSize = headSize + totalBody[0];
            if (totalBody[0] > recorded.size()) {
                r.respBodyTruncated = true;
                String note = "大Body流式转发，记录仅保留前2MB（共"
                        + totalBody[0] + "字节）";
                if (!r.note.contains(note))
                    r.note = (r.note.isEmpty() ? "" : r.note + " ") + note;
            }
        }
    }
    private volatile SSLSocketFactory upstreamFactoryCache;
    private final Object factoryLock = new Object();
    /** Default trust + our own CA (local dev servers signed by YuCapture CA). */
    /** Shared upstream TLS factory (trust + client cert) for Sender. */
    public SSLSocketFactory senderFactory() { return upstreamFactory(); }
    private SSLSocketFactory upstreamFactory() {
        if (upstreamFactoryCache != null) return upstreamFactoryCache;
        synchronized (factoryLock) {
        if (upstreamFactoryCache != null) return upstreamFactoryCache;
        try {
            TrustManagerFactory def = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            def.init((java.security.KeyStore) null);
            X509TrustManager defTm = null;
            for (TrustManager tm : def.getTrustManagers())
                if (tm instanceof X509TrustManager) defTm = (X509TrustManager) tm;
            java.security.KeyStore ks = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
            ks.load(null, null);
            if (ca.cert() != null) ks.setCertificateEntry("yucapture-ca", ca.cert());
            if (extraTrustCert != null) ks.setCertificateEntry("extra-trust", extraTrustCert);
            TrustManagerFactory mine = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            mine.init(ks);
            X509TrustManager myTm = null;
            for (TrustManager tm : mine.getTrustManagers())
                if (tm instanceof X509TrustManager) myTm = (X509TrustManager) tm;
            final X509TrustManager d = defTm, m = myTm;
            // X509ExtendedTrustManager is REQUIRED: hostname endpoint
            // identification runs in the Socket/Engine overloads of the
            // platform TM; a plain X509TrustManager wrapper silently
            // skips it and accepts any trusted cert for any host.
            javax.net.ssl.X509ExtendedTrustManager composite =
                    new javax.net.ssl.X509ExtendedTrustManager() {
                private void server(X509Certificate[] c, String a,
                        java.util.function.Consumer<X509TrustManager> call)
                        throws java.security.cert.CertificateException {
                    // Consumer cannot throw checked; wrap via holder
                    java.security.cert.CertificateException[] err = new java.security.cert.CertificateException[1];
                    java.util.function.Consumer<X509TrustManager> safe = tm -> {
                        try { call.accept(tm); }
                        catch (RuntimeException re) {
                            if (re.getCause() instanceof java.security.cert.CertificateException)
                                err[0] = (java.security.cert.CertificateException) re.getCause();
                            else throw re;
                        }
                    };
                    if (d.getAcceptedIssuers().length == 0) { safe.accept(m); }
                    else {
                        safe.accept(d);
                        if (err[0] != null) { err[0] = null; safe.accept(m); }
                    }
                    if (err[0] != null) throw err[0];
                }
                private RuntimeException wrap(java.security.cert.CertificateException e) {
                    return new RuntimeException(e);
                }
                public void checkClientTrusted(X509Certificate[] c, String a) throws java.security.cert.CertificateException {
                    d.checkClientTrusted(c, a);
                }
                public void checkServerTrusted(X509Certificate[] c, String a) throws java.security.cert.CertificateException {
                    server(c, a, tm -> { try { tm.checkServerTrusted(c, a); }
                        catch (java.security.cert.CertificateException e) { throw wrap(e); } });
                }
                public void checkClientTrusted(X509Certificate[] c, String a, Socket s) throws java.security.cert.CertificateException {
                    if (d instanceof javax.net.ssl.X509ExtendedTrustManager)
                        ((javax.net.ssl.X509ExtendedTrustManager) d).checkClientTrusted(c, a, s);
                    else d.checkClientTrusted(c, a);
                }
                public void checkServerTrusted(X509Certificate[] c, String a, Socket s) throws java.security.cert.CertificateException {
                    // Own CA is for local dev servers only: a public host
                    // presenting a YuCapture-CA leaf is MITM, reject.
                    try {
                        if (c != null && c.length > 0 && ca.cert() != null
                                && c[c.length-1].getSubjectX500Principal()
                                    .equals(ca.cert().getSubjectX500Principal())
                                && s != null && s.getInetAddress() != null
                                && !s.getInetAddress().isLoopbackAddress()
                                && !s.getInetAddress().isSiteLocalAddress()
                                && !s.getInetAddress().isLinkLocalAddress())
                            throw new java.security.cert.CertificateException(
                                "YuCapture CA leaf from public address rejected");
                    } catch (java.security.cert.CertificateException e) { throw e; }
                    catch (Exception ignored) {}
                    server(c, a, tm -> { try {
                        if (tm instanceof javax.net.ssl.X509ExtendedTrustManager)
                            ((javax.net.ssl.X509ExtendedTrustManager) tm).checkServerTrusted(c, a, s);
                        else tm.checkServerTrusted(c, a);
                    } catch (java.security.cert.CertificateException e) { throw wrap(e); } });
                }
                public void checkClientTrusted(X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) throws java.security.cert.CertificateException {
                    if (d instanceof javax.net.ssl.X509ExtendedTrustManager)
                        ((javax.net.ssl.X509ExtendedTrustManager) d).checkClientTrusted(c, a, e);
                    else d.checkClientTrusted(c, a);
                }
                public void checkServerTrusted(X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) throws java.security.cert.CertificateException {
                    server(c, a, tm -> { try {
                        if (tm instanceof javax.net.ssl.X509ExtendedTrustManager)
                            ((javax.net.ssl.X509ExtendedTrustManager) tm).checkServerTrusted(c, a, e);
                        else tm.checkServerTrusted(c, a);
                    } catch (java.security.cert.CertificateException ex) { throw wrap(ex); } });
                }
                public X509Certificate[] getAcceptedIssuers() {
                    java.util.List<X509Certificate> all = new java.util.ArrayList<>();
                    java.util.Collections.addAll(all, d.getAcceptedIssuers());
                    java.util.Collections.addAll(all, m.getAcceptedIssuers());
                    return all.toArray(new X509Certificate[0]);
                }
            };
            KeyManager[] kms = null;
            if (clientCertP12 != null && clientCertP12.length > 0) {
                try {
                    Ca.ensureProvider();
                    java.security.KeyStore cks = java.security.KeyStore.getInstance("PKCS12", "BC");
                    cks.load(new ByteArrayInputStream(clientCertP12),
                            clientCertPassword == null ? new char[0] : clientCertPassword);
                    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                    kmf.init(cks, clientCertPassword == null ? new char[0] : clientCertPassword);
                    kms = wrapClientKeyManagers(kmf.getKeyManagers());
                } catch (Exception e) {
                    store.log("客户端证书加载失败: " + e.getMessage());
                }
            }
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kms, new TrustManager[]{composite}, new java.security.SecureRandom());
            upstreamFactoryCache = ctx.getSocketFactory();
        } catch (Exception e) {
            store.log("上游TLS工厂构建失败，本次用默认信任: " + e.getMessage());
            return (SSLSocketFactory) SSLSocketFactory.getDefault(); // not cached
        }
        return upstreamFactoryCache;
        }
    }
    /** Only present the client cert when the origin asks for an issuer
     *  that actually issued it; never volunteer identity to every host. */
    static KeyManager[] wrapClientKeyManagers(KeyManager[] raw) {
        if (raw == null) return null;
        KeyManager[] out = new KeyManager[raw.length];
        for (int i = 0; i < raw.length; i++) {
            if (!(raw[i] instanceof javax.net.ssl.X509KeyManager)) { out[i] = raw[i]; continue; }
            final javax.net.ssl.X509KeyManager d = (javax.net.ssl.X509KeyManager) raw[i];
            out[i] = new javax.net.ssl.X509ExtendedKeyManager() {
                private String pick(String[] keyType, java.security.Principal[] issuers) {
                    if (issuers == null || issuers.length == 0) return null;
                    for (String kt : keyType) {
                        String[] aliases = d.getClientAliases(kt, issuers);
                        if (aliases != null) for (String al : aliases) {
                            X509Certificate[] chain = d.getCertificateChain(al);
                            if (chain == null || chain.length == 0) continue;
                            for (java.security.Principal iss : issuers)
                                if (chain[0].getIssuerX500Principal().equals(iss)) return al;
                        }
                    }
                    return null;
                }
                public String chooseClientAlias(String[] k, java.security.Principal[] iss, Socket s) { return pick(k, iss); }
                public String chooseEngineClientAlias(String[] k, java.security.Principal[] iss, javax.net.ssl.SSLEngine e) { return pick(k, iss); }
                public String chooseServerAlias(String k, java.security.Principal[] iss, Socket s) { return d.chooseServerAlias(k, iss, s); }
                public String chooseEngineServerAlias(String k, java.security.Principal[] iss, javax.net.ssl.SSLEngine e) { return null; }
                public X509Certificate[] getCertificateChain(String a) { return d.getCertificateChain(a); }
                public String[] getClientAliases(String k, java.security.Principal[] iss) { return d.getClientAliases(k, iss); }
                public String[] getServerAliases(String k, java.security.Principal[] iss) { return d.getServerAliases(k, iss); }
                public java.security.PrivateKey getPrivateKey(String a) { return d.getPrivateKey(a); }
            };
        }
        return out;
    }
    private void fillCertInfo(Record r, SSLSocket st) {
        try {
            java.security.cert.Certificate[] certs = st.getSession().getPeerCertificates();
            if (certs.length > 0 && certs[0] instanceof X509Certificate) {
                X509Certificate c = (X509Certificate) certs[0];
                r.certSubject = c.getSubjectX500Principal().getName();
                r.certIssuer = c.getIssuerX500Principal().getName();
                SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.ROOT);
                r.certValidity = df.format(c.getNotBefore()) + " ~ " + df.format(c.getNotAfter());
                r.certSerial = c.getSerialNumber().toString(16);
                byte[] sha = MessageDigest.getInstance("SHA-1").digest(c.getEncoded());
                StringBuilder sb = new StringBuilder();
                for (byte bb : sha) sb.append(String.format(Locale.ROOT, "%02X:", bb));
                r.certSha1 = sb.substring(0, sb.length() - 1);
                byte[] sha2 = MessageDigest.getInstance("SHA-256").digest(c.getEncoded());
                StringBuilder sb2 = new StringBuilder();
                for (byte bb : sha2) sb2.append(String.format(Locale.ROOT, "%02X:", bb));
                r.certSha256 = sb2.substring(0, sb2.length() - 1);
                r.certVersion = "V" + c.getVersion();
                r.certSigAlg = c.getSigAlgName();
                SimpleDateFormat df2 = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT);
                r.certNotBefore = df2.format(c.getNotBefore());
                r.certNotAfter = df2.format(c.getNotAfter());
            }
        } catch (Exception ignored) {}
    }

    private void handleMqtt(Socket tls, InputStream clientIn, byte[] head, int hn,
                            String host, int port, String appName, String appId,
                            String destIp, String proxyProtocol, long connId) throws Exception {
        Record r = store.newRecord();
        r.appName = appName; r.appId = appId;
        r.connectionId = connId; r.proxyProtocol = proxyProtocol;
        r.method = "MQTT"; r.scheme = "mqtts"; r.host = host;
        r.url = "mqtts://" + host + (port == 8883 ? "" : ":" + port);
        r.protocol = "MQTT"; r.state = "完成"; r.statusCode = 0;
        r.reqStart = System.currentTimeMillis();
        if (store.shouldRecord(host)) store.add(r);
        Socket originRaw;
        if (destIp != null && !destIp.equals(host)) {
            try { originRaw = connectOrigin(destIp, port); }
            catch (IOException e) { originRaw = connectOrigin(host, port); }
        } else originRaw = connectOrigin(host, port);
        SSLSocket origin = track((SSLSocket) upstreamFactory().createSocket(originRaw, host, port, true));
        setTimeout(origin, LONG_SO_TIMEOUT_MS);
        setTimeout(tls, LONG_SO_TIMEOUT_MS);
        origin.startHandshake();
        StringBuilder log = new StringBuilder();
        Thread up = new Thread(() -> mqttPump(clientIn, origin, head, hn, "→", log, r), "yc-mqtt-up");
        runAux(up, () -> { closeQuiet(tls); closeQuiet(origin); });
        mqttPump(origin.getInputStream(), tls, null, 0, "←", log, r);
        r.respEnd = System.currentTimeMillis();
        r.note = log.length() > 4000 ? log.substring(0, 4000) : log.toString();
        store.notifyChanged();
        closeQuiet(tls); closeQuiet(origin);
    }
    private void mqttPump(InputStream in, Socket to, byte[] first, int firstLen,
                          String dir, StringBuilder log, Record r) {
        try {
            OutputStream out = to.getOutputStream();
            // Incremental pending buffer with offset: the old code
            // copied the whole pending packet (toByteArray) and
            // reparsed from byte 0 on EVERY socket read, O(n^2) on a
            // large/slow PUBLISH. Compact only when offset is large.
            byte[] pending = new byte[16384];
            int pOff = 0, pLen = 0;
            boolean capturing = true;
            long lastNotify = 0;
            if (first != null && firstLen > 0) {
                out.write(first, 0, firstLen); out.flush();
                if (firstLen > pending.length) pending = new byte[firstLen];
                System.arraycopy(first, 0, pending, 0, firstLen);
                pLen = firstLen;
                r.reqRawSize += firstLen;
            }
            byte[] buf = new byte[16384]; int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n); out.flush();
                if (dir.equals("→")) r.reqRawSize += n; else r.respRawSize += n;
                if (capturing) {
                    if (pOff + pLen + n > pending.length) {
                        if (pOff > 0) {
                            System.arraycopy(pending, pOff, pending, 0, pLen);
                            pOff = 0;
                        }
                        if (pLen + n > pending.length) {
                            byte[] np = new byte[Math.max(pending.length * 2, pLen + n)];
                            System.arraycopy(pending, 0, np, 0, pLen);
                            pending = np;
                        }
                    }
                    System.arraycopy(buf, 0, pending, pOff + pLen, n);
                    pLen += n;
                    java.util.List<Mqtt.Packet> pk = new java.util.ArrayList<>();
                    int used = Mqtt.frame(pending, pOff, pLen, pk);
                    if (!pk.isEmpty()) synchronized (log) {
                        for (Mqtt.Packet p : pk) {
                            if (log.length() >= 65536) break;
                            log.append(dir).append(' ').append(p.typeName)
                               .append(" len=").append(p.totalLength);
                            if (!p.topic.isEmpty()) log.append(" topic=").append(p.topic);
                            if (p.packetId >= 0) log.append(" id=").append(p.packetId);
                            if (p.connackCode >= 0) log.append(" connack=").append(p.connackCode);
                            log.append('\n');
                        }
                    }
                    pOff += used; pLen -= used;
                    if (pLen == 0) pOff = 0;
                    else if (pLen > 4 * 1024 * 1024) capturing = false; // oversize: relay only
                    long now = System.currentTimeMillis();
                    if (!pk.isEmpty() && now - lastNotify > 500) {
                        lastNotify = now;
                        store.notifyChanged();
                    }
                }
            }
        } catch (Exception ignored) {}
        try { to.shutdownOutput(); } catch (Exception ignored) {}
    }
    private void tunnel(Socket client, InputStream clientIn, Socket origin) {
        track(client); track(origin);
        setTimeout(client, LONG_SO_TIMEOUT_MS); // raw tunnel may idle (MQTT/SSH/...)
        setTimeout(origin, LONG_SO_TIMEOUT_MS);
        Thread t = new Thread(() -> copy(clientIn, origin), "yc-tunnel-up");
        runAux(t, () -> { closeQuiet(client); closeQuiet(origin); });
        copy(origin, client);
        closeQuiet(client); closeQuiet(origin);
    }

    private static void copy(InputStream in, Socket to) {
        try {
            OutputStream out = to.getOutputStream();
            byte[] buf = new byte[16384]; int r;
            while ((r = in.read(buf)) != -1) { out.write(buf, 0, r); out.flush(); }
        } catch (Exception ignored) {}
        try { to.shutdownOutput(); } catch (Exception ignored) {}
    }
    private static void copy(Socket from, Socket to) {
        try { copy(from.getInputStream(), to); } catch (Exception ignored) {}
    }

    static boolean looksHttp(byte[] h) {
        String s = new String(h, 0, Math.min(h.length, 64), StandardCharsets.ISO_8859_1);
        int sp = s.indexOf(' ');
        if (sp < 2 || sp > 16) return false;
        for (int i = 0; i < sp; i++) {
            char c = s.charAt(i);
            if (!(c >= 'A' && c <= 'Z')) return false;
        }
        return sp + 1 < s.length() && (s.charAt(sp + 1) == '/' || s.startsWith("http", sp + 1)
                || s.charAt(sp + 1) == '*');
    }

    /** Parse SNI from a TLS ClientHello record prefix. */
    static String parseSni(byte[] d) {
        try {
            if (d.length < 5 || d[0] != 0x16) return null;
            int p = 5;                       // record header
            if (d[p] != 0x01) return null;   // ClientHello
            p += 4;                          // handshake header
            p += 2 + 32;                     // version + random
            int sidLen = d[p] & 0xff; p += 1 + sidLen;
            int csLen = u16(d, p); p += 2 + csLen;
            int compLen = d[p] & 0xff; p += 1 + compLen;
            int extTotal = u16(d, p); p += 2;
            int end = Math.min(d.length, p + extTotal);
            while (p + 4 <= end) {
                int type = u16(d, p), len = u16(d, p + 2); p += 4;
                if (type == 0) {             // server_name
                    int q = p + 2;           // list length
                    if (d[q] == 0) {
                        int nlen = u16(d, q + 1);
                        return new String(d, q + 3, nlen, StandardCharsets.UTF_8);
                    }
                }
                p += len;
            }
        } catch (Exception ignored) {}
        return null;
    }

    private static int u16(byte[] d, int p) { return ((d[p] & 0xff) << 8) | (d[p + 1] & 0xff); }
    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return def; }
    }
    private static void writeBadRequest(OutputStream out) {
        try {
            out.write(Http.build("HTTP/1.1 400 Bad Request",
                    Collections.<String[]>singletonList(
                            new String[]{"Content-Type", "text/plain; charset=utf-8"}),
                    "YuCapture: missing Host".getBytes(StandardCharsets.UTF_8), null));
            out.flush();
        } catch (Exception ignored) {}
    }
    /** IPv4/IPv6 literal (brackets already stripped). Such hosts get no SNI
     *  and no HTTPS endpoint identification: the cert is usually issued for
     *  a domain name, so checking it against a bare IP would false-reject
     *  (e.g. VPN traffic without SNI where host fell back to dest IP). */
    static boolean hasToken(String v, String tok) {
        if (v == null) return false;
        for (String t : v.split(",")) if (t.trim().equalsIgnoreCase(tok)) return true;
        return false;
    }
    static boolean clientWantsClose(Http.Message req) {
        if (hasToken(req.header("Connection"), "close")) return true;
        // HTTP/1.0 defaults to close unless keep-alive token present
        return req.startLine.endsWith("HTTP/1.0")
                && !hasToken(req.header("Connection"), "keep-alive");
    }
    static boolean isIpLiteral(String h) {
        if (h == null) return false;
        if (h.contains(":")) return true; // IPv6
        return h.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }
    /** host[:port] for URLs / CONNECT authority, bracketing IPv6. */
    static String authority(String host, int port, int defaultPort) {
        String h = host != null && host.contains(":") && !host.startsWith("[")
                ? "[" + host + "]" : nz(host);
        return port == defaultPort ? h : h + ":" + port;
    }
    private static String nz(String s) { return s == null ? "" : s; }
    /** Whole file or null when it exceeds cap (checked while reading,
     *  so a file growing between length() and read cannot OOM us). */
    static byte[] readCappedFile(java.io.File f, long cap) {
        try (InputStream in = new java.io.FileInputStream(f)) {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            byte[] buf = new byte[32768]; int r;
            while ((r = in.read(buf)) != -1) {
                if (r > cap - o.size()) return null;
                o.write(buf, 0, r);
            }
            return o.toByteArray();
        } catch (Exception e) { return null; }
    }
    private static byte[] cap(byte[] b) {
        if (b == null) return new byte[0];
        return b.length > 8 * 1024 * 1024 ? Arrays.copyOf(b, 8 * 1024 * 1024) : b;
    }
    private void closeQuiet(Socket s) {
        if (s == null) return;
        active.remove(s);
        try { s.close(); } catch (Exception ignored) {}
    }
    private static void sleep(long ms) { try { Thread.sleep(ms); } catch (InterruptedException ignored) {} }

    /** InputStream that can peek without consuming.
     *  peek() loops until it has enough to classify the stream, instead
     *  of trusting a single read() (TCP may deliver the ClientHello /
     *  request line in several segments; a 1-segment peek misread SNI
     *  and HTTP methods and fell back to raw tunnel):
     *   - TLS (0x16): fill the whole first record (5 + record length,
     *     capped at 64KB) so SNI parsing sees the full ClientHello even
     *     when it is larger than the caller's nominal peek size;
     *   - HTTP: fill through the end of the method/request line;
     *   - anything else: return after the first chunk (no added delay).
     *  After the first chunk, further fills use a short socket timeout
     *  so a slow-drip peer cannot stall classification; whatever arrived
     *  is kept and replayed verbatim via read()/remainingBuffered(). */
    static final class PeekInputStream extends InputStream {
        static final int PEEK_FILL_TIMEOUT_MS = 300;
        static final int PEEK_MAX_BYTES = 64 * 1024;
        private final InputStream in;
        private final Socket socket; // may be null (tests / non-socket)
        private byte[] buf = new byte[0];
        private int pos = 0;
        PeekInputStream(InputStream in) { this(in, null); }
        PeekInputStream(InputStream in, Socket socket) {
            this.in = in; this.socket = socket;
        }
        byte[] remainingBuffered() { return Arrays.copyOfRange(buf, pos, buf.length); }
        byte[] peek(int max) throws IOException { return peek(max, 600); }
        byte[] peek(int max, int firstTimeoutMs) throws IOException {
            if (buf.length > 0) return buf;
            ByteArrayOutputStream acc = new ByteArrayOutputStream();
            byte[] tmp = new byte[8192];
            int r;
            // First-byte wait is short: server-first protocols (SSH/SMTP)
            // send banner before client speaks; timeout -> raw tunnel.
            int prevT = -1;
            try {
                if (socket != null) { prevT = socket.getSoTimeout(); socket.setSoTimeout(firstTimeoutMs); }
                r = in.read(tmp, 0, max <= 1 ? 1 : tmp.length);
            } catch (java.net.SocketTimeoutException e) {
                return new byte[0];
            } finally {
                if (socket != null && prevT >= 0)
                    try { socket.setSoTimeout(prevT); } catch (Exception ignored) {}
            }
            if (r <= 0) return new byte[0];
            acc.write(tmp, 0, r);
            if (max > 1) fill(acc, tmp);
            buf = acc.toByteArray();
            return buf;
        }
        /** Keep reading while classification needs more bytes. */
        private void fill(ByteArrayOutputStream acc, byte[] tmp) throws IOException {
            int prevTimeout = -1;
            boolean timeoutSet = false;
            try {
                while (needsMore(acc)) {
                    if (socket != null && !timeoutSet) {
                        try {
                            prevTimeout = socket.getSoTimeout();
                            socket.setSoTimeout(PEEK_FILL_TIMEOUT_MS);
                            timeoutSet = true;
                        } catch (Exception ignored) {}
                    }
                    int want = Math.min(tmp.length, PEEK_MAX_BYTES - acc.size());
                    if (want <= 0) break;
                    int r;
                    try { r = in.read(tmp, 0, want); }
                    catch (java.net.SocketTimeoutException e) { break; }
                    if (r <= 0) break;
                    acc.write(tmp, 0, r);
                }
            } finally {
                if (timeoutSet) {
                    try { socket.setSoTimeout(prevTimeout); } catch (Exception ignored) {}
                }
            }
        }
        private static boolean needsMore(ByteArrayOutputStream acc) {
            int n = acc.size();
            if (n == 0 || n >= PEEK_MAX_BYTES) return false;
            byte[] d = acc.toByteArray();
            if (d[0] == 0x16) { // TLS handshake record: fill it whole
                if (n < 5) return true;
                int recordLen = 5 + (((d[3] & 0xff) << 8) | (d[4] & 0xff));
                return n < Math.min(recordLen, PEEK_MAX_BYTES);
            }
            if (isHttpPrefix(d)) {
                for (int i = 0; i < n; i++) if (d[i] == '\n') return false;
                return n < 8192; // method line, generously capped
            }
            return false;
        }
        /** True while the bytes could still be an HTTP request line:
         *  a prefix of a known method, or a known method + space. */
        private static boolean isHttpPrefix(byte[] d) {
            String s = new String(d, 0, Math.min(d.length, 16),
                    StandardCharsets.ISO_8859_1);
            for (String m : new String[]{"GET", "POST", "PUT", "DELETE", "HEAD",
                    "OPTIONS", "PATCH", "CONNECT", "TRACE"}) {
                if (m.startsWith(s) || s.startsWith(m + " ")) return true;
            }
            return false;
        }
        @Override public int read() throws IOException {
            if (pos < buf.length) return buf[pos++] & 0xff;
            return in.read();
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (pos < buf.length) {
                int n = Math.min(len, buf.length - pos);
                System.arraycopy(buf, pos, b, off, n);
                pos += n;
                return n;
            }
            return in.read(b, off, len);
        }
    }
}
