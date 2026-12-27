
package com.yuez.yucapture;
import android.net.*;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import com.yuez.yucapture.core.*;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
/**
 * User-space TCP/UDP forwarding over the VPN TUN.
 * TCP connections are bridged to a loopback socket pair handed to the
 * MITM proxy (HTTP/TLS inspection, everything else raw tunnel).
 * UDP is forwarded with protected datagram sockets (incl. DNS).
 */
public final class TunEngine {
    public interface AppResolver{String[] resolve(int protocol,String srcIp,int srcPort,String dstIp,int dstPort);}
    private final ParcelFileDescriptor tun;
    private final com.yuez.yucapture.core.Proxy proxy;
    private final CaptureService svc;
    private final AppResolver resolver;
    private volatile boolean running=false;
    private FileOutputStream tunOut;
    private final Object writeLock=new Object();
    private final Map<String,TcpConn> tcp=new ConcurrentHashMap<>();
    private final Map<String,UdpFlow> udp=new ConcurrentHashMap<>();
    // Bounded pool: SynchronousQueue = zero queue, grows to max.
    // Each TCP uses 2 threads (pump+uplink); caps below match: 96 TCP
    // (192 threads) + 64 UDP = 256 max. submit() rejection closes flow.
    private final ExecutorService pool=new ThreadPoolExecutor(32,256,60,TimeUnit.SECONDS,
            new SynchronousQueue<>(),
            r->{Thread t=new Thread(r,"yc-tun");t.setDaemon(true);return t;},
            new ThreadPoolExecutor.AbortPolicy());
    private void submit(Runnable task,Runnable onRejected){
        try{pool.execute(task);}
        catch(RejectedExecutionException e){if(onRejected!=null)onRejected.run();}
    }
    public volatile long bytesIn=0,bytesOut=0;

    public TunEngine(ParcelFileDescriptor tun,com.yuez.yucapture.core.Proxy proxy,CaptureService svc,AppResolver resolver){
        this.tun=tun;this.proxy=proxy;this.svc=svc;this.resolver=resolver;
    }
    public void start(){
        running=true;
        tunOut=new FileOutputStream(tun.getFileDescriptor());
        Thread t=new Thread(this::readLoop,"yc-tun-read");t.setDaemon(true);t.start();
    }
    public void stop(){
        running=false;
        for(TcpConn c:new ArrayList<>(tcp.values()))c.close();
        for(UdpFlow f:new ArrayList<>(udp.values()))f.close();
        tcp.clear();udp.clear();
        pool.shutdownNow(); // engine is recreated per capture session
    }
    private void readLoop(){
        FileInputStream in=new FileInputStream(tun.getFileDescriptor());
        byte[] buf=new byte[32767];
        while(running){
            int n;
            try{n=in.read(buf);}catch(IOException e){break;}
            if(n<=0){if(n<0)break;continue;}
            bytesOut+=n;
            try{
                // parse inside try: one malformed packet must not kill
                // the TUN read thread (and with it all capture)
                Packets.Pkt p=Packets.parse(buf,n);
                if(p==null)continue;
                if(p.protocol==6)handleTcp(p);
                else if(p.protocol==17)handleUdp(p);
            }catch(Exception ignored){}
        }
    }
    void writeTun(byte[] pkt){
        synchronized(writeLock){
            try{tunOut.write(pkt);bytesIn+=pkt.length;}catch(IOException ignored){}
        }
    }
    /** Map a wire seq/ack near the reference (handles 32-bit wrap on
     *  connections transferring >4GB or with ISN near 2^32). */
    static long relSeq(long wire,long ref){
        long v=wire;
        while(v<ref-(1L<<31))v+=1L<<32;
        while(v>ref+(1L<<31))v-=1L<<32;
        return v;
    }
    static String key(Packets.Pkt p){return p.srcIp()+":"+p.srcPort+"->"+p.dstIp()+":"+p.dstPort;}
    // ---------------- TCP ----------------
    static final int FIN=1,SYN=2,RST=4,PSH=8,ACK=16;
    final class TcpConn{
        final Packets.Pkt first; final String key;
        long clientSeq;      // next expected from app
        long serverSeq;      // next seq we send to app
        Socket appSide;      // loopback socket we write app data into / read replies from
        volatile boolean closed=false,finSent=false;
        final TreeMap<Long,byte[]> ooo=new TreeMap<>();
        long oooBytes=0;
        // Downlink flow control + retransmission: the app advertises a
        // receive window in every ACK (no window scaling negotiated, our
        // SYN-ACK carries no options). Flooding past it drops segments at
        // the app kernel with no recovery, so pumpToApp waits for window
        // and unacked segments are kept for RTO / dup-ACK retransmit.
        long ackedSeq=1000;          // highest seq the app has ACKed
        long clientWindow=65535;     // last advertised window (scaled)
        int clientWscale=0;          // peer window shift from its SYN
        final TreeMap<Long,byte[]> unacked=new TreeMap<>();
        long lastProgressAt=System.currentTimeMillis();
        long lastAckAt=System.currentTimeMillis();
        volatile long lastActivityAt=System.currentTimeMillis();
        long lastAckSeen=1000; int dupAcks=0;
        // Uplink writes go through a per-connection queue+writer thread:
        // the single TUN read thread must never block on a full loopback
        // buffer (that stalls ACK processing for every connection and
        // deadlocks against pumpToApp's window wait).
        final java.util.concurrent.ArrayBlockingQueue<byte[]> upQueue=
                new java.util.concurrent.ArrayBlockingQueue<>(512);
        final java.util.concurrent.atomic.AtomicLong upQueuedBytes=new java.util.concurrent.atomic.AtomicLong();
        TcpConn(Packets.Pkt p,String k){first=p;key=k;clientSeq=p.seq+1;serverSeq=1000;clientWscale=p.wscale>=0?p.wscale:0;clientWindow=p.window;}
        void sendToApp(int flags,byte[] payload){
            byte[] pkt=(flags&(SYN|ACK))==(SYN|ACK)&&first.wscale>=0
                ? Packets.buildTcpSynAck(first.dst,first.dstPort,first.src,first.srcPort,
                        serverSeq,clientSeq)
                : Packets.buildTcpWindow(first.dst,first.dstPort,first.src,first.srcPort,
                        serverSeq,clientSeq,flags,payload,advertisedWindowField());
            writeTun(pkt);
            if(payload!=null&&payload.length>0){
                unacked.put(serverSeq,payload);
                serverSeq+=payload.length;
            }
            if((flags&FIN)!=0)serverSeq+=1;
            if((flags&SYN)!=0)serverSeq+=1;
        }
        /** Resend oldest unacked segment at its original seq. Caller holds lock. */
        void retransmitOldest(){
            if(unacked.isEmpty())return;
            Map.Entry<Long,byte[]> e=unacked.firstEntry();
            byte[] pkt=Packets.buildTcpWindow(first.dst,first.dstPort,first.src,first.srcPort,
                    e.getKey(),clientSeq,PSH|ACK,e.getValue(),advertisedWindowField());
            writeTun(pkt);
        }
        long unackedBytes(){return Math.max(0,serverSeq-ackedSeq);}
        /** Dynamic advertised window: shrinks as uplink queue fills so the
         *  app backs off instead of us closing at the 4MB queue cap.
         *  Field is pre-scale (SYN-ACK negotiated shift 7 when offered). */
        int advertisedWindowField(){
            long free=Math.max(0,4L*1024*1024-upQueuedBytes.get());
            if(first.wscale>=0)return (int)Math.min(65535,free>>7);
            return (int)Math.min(65535,free);
        }
        void close(){
            if(closed)return;closed=true;
            synchronized(this){
                // Release buffered payloads promptly: pump/uplink
                // threads may keep this conn reachable for a while.
                ooo.clear();oooBytes=0;unacked.clear();
                upQueue.clear();upQueuedBytes.set(0);
                notifyAll();
            }
            try{if(appSide!=null)appSide.close();}catch(Exception ignored){}
            tcp.remove(key,this);
        }
    }
    private void handleTcp(Packets.Pkt p) throws Exception {
        String k=key(p);
        if((p.tcpFlags&RST)!=0){TcpConn c=tcp.get(k);if(c!=null)c.close();return;}
        if((p.tcpFlags&SYN)!=0&&(p.tcpFlags&ACK)==0){
            TcpConn old=tcp.get(k);
            if(old!=null&&!old.closed&&old.first.seq==p.seq){
                // SYN retransmit (same ISN): resend SYN-ACK, keep connection
                // SYN-ACK must carry the original ISN (1000), not the
                // already-advanced serverSeq.
                synchronized(old){
                    // Resend with the original ISN even if data has
                    // already advanced serverSeq past it.
                    long cur=old.serverSeq;old.serverSeq=1000;
                    old.sendToApp(SYN|ACK,null);old.serverSeq=cur;
                }
                return;
            }
            if(old!=null)old.close();
            if(tcp.size()>=96){ // cap matches pool; RST so app fails fast, not SYN timeout
                writeTun(Packets.buildTcp(p.dst,p.dstPort,p.src,p.srcPort,0,p.seq+1,RST|ACK,null));
                return;
            }
            TcpConn c=new TcpConn(p,k);
            tcp.put(k,c);
            try{
            // loopback pair: accepted end goes to proxy, connect end stays here
            ServerSocket ss=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"));
            Socket mine=new Socket(); mine.connect(new InetSocketAddress("127.0.0.1",ss.getLocalPort()),3000);
            Socket theirs=ss.accept(); ss.close();
            mine.setTcpNoDelay(true); theirs.setTcpNoDelay(true);
            // App-side loopback may idle as long as the app connection does
            // (long-poll/WS); 30min idle cap instead of killing it at 120s.
            // Proxy sets its own timeout on `theirs` in handleTunneled.
            try{mine.setSoTimeout(30*60000);}catch(Exception ignored){}
            c.appSide=mine;
            String[] app=resolver!=null?resolver.resolve(OsConstants.IPPROTO_TCP,p.srcIp(),p.srcPort,p.dstIp(),p.dstPort):new String[]{"",""};
            proxy.handleTunneled(theirs,p.dstIp(),p.dstPort,app[0],app[1]);
            c.sendToApp(SYN|ACK,null);
            submit(()->pumpToApp(c),c::close);
            submit(()->uplinkWriter(c),c::close);
            }catch(Exception e){
                // setup failure must not leak a dead conn in the table
                c.close();
                writeTun(Packets.buildTcp(p.dst,p.dstPort,p.src,p.srcPort,0,p.seq+1,RST|ACK,null));
            }
            return;
        }
        TcpConn c=tcp.get(k);
        if(c==null){
            // unknown connection: RST so the app retries cleanly
            writeTun(Packets.buildTcp(p.dst,p.dstPort,p.src,p.srcPort,0,p.seq+(p.payload.length)+(((p.tcpFlags&FIN)!=0)?1:0),RST|ACK,null));
            return;
        }
        synchronized(c){
            if((p.tcpFlags&ACK)!=0){
                long ack=relSeq(p.ack,c.serverSeq);
                long prevWindow=c.clientWindow;
                c.clientWindow=(long)p.window<<c.clientWscale;
                c.lastActivityAt=System.currentTimeMillis();
                if(c.clientWindow>prevWindow)c.notifyAll();
                if(ack>c.ackedSeq&&ack<=c.serverSeq){
                    c.ackedSeq=ack;
                    c.lastProgressAt=System.currentTimeMillis();c.lastAckAt=c.lastProgressAt;
                    c.dupAcks=0;
                    while(!c.unacked.isEmpty()
                            &&c.unacked.firstKey()+c.unacked.firstEntry().getValue().length<=c.ackedSeq)
                        c.unacked.pollFirstEntry();
                    c.notifyAll();
                }else if(ack==c.lastAckSeen&&c.clientWindow==prevWindow
                        &&!c.unacked.isEmpty()&&p.payload.length==0){
                    if(++c.dupAcks>=3){c.dupAcks=0;c.retransmitOldest();}
                }
                c.lastAckSeen=Math.max(c.lastAckSeen,ack);
                if(c.finSent&&ack>=c.serverSeq){c.close();return;}
            }
            if(p.payload.length>0){
                c.lastActivityAt=System.currentTimeMillis();
                long seq=relSeq(p.seq,c.clientSeq);
                byte[] data=p.payload;
                if(seq<c.clientSeq){ // retransmit: trim already-seen prefix
                    long dup=c.clientSeq-seq;
                    if(dup>=data.length)data=new byte[0];
                    else{data=Arrays.copyOfRange(data,(int)dup,data.length);seq=c.clientSeq;}
                }
                if(data.length>0){
                    if(seq==c.clientSeq){
                        if(!writeApp(c,data))return;
                        c.clientSeq+=data.length;
                        // drain out-of-order buffer
                        while(!c.ooo.isEmpty()&&c.ooo.firstKey()<=c.clientSeq){
                            long ok2=c.ooo.firstKey();
                            byte[] b=c.ooo.remove(ok2);
                            c.oooBytes-=b.length;
                            long dup=c.clientSeq-ok2;
                            if(dup>=b.length)continue;
                            if(dup>0)b=Arrays.copyOfRange(b,(int)dup,b.length);
                            if(!writeApp(c,b))return;
                            c.clientSeq+=b.length;
                        }
                    }else if(seq>c.clientSeq){
                        // Bound out-of-order buffering by bytes AND gap:
                        // 64 segments x ~32KB x 96 conns was ~192MB of
                        // attacker/app-controlled retention, and a far-
                        // future seq could never drain. Dropped segments
                        // are retransmitted by the app; we never ACK
                        // past the hole.
                        byte[] prev=c.ooo.get(seq);
                        long newBytes=c.oooBytes-(prev==null?0:prev.length)+data.length;
                        if(seq-c.clientSeq<=1024*1024&&newBytes<=1024*1024
                                &&(prev!=null||c.ooo.size()<64)){
                            c.ooo.put(seq,data);c.oooBytes=newBytes;
                        }
                    }
                }
                c.sendToApp(ACK,null);
            }
            if((p.tcpFlags&FIN)!=0){
                long finSeq=relSeq(p.seq,c.clientSeq)+p.payload.length;
                if(finSeq<=c.clientSeq){
                    c.clientSeq=Math.max(c.clientSeq,finSeq+1);
                    if(!c.upQueue.offer(new byte[0]))c.close(); // FIN marker must not be lost
                }
                // gap before FIN: do not ACK past hole / truncate; app
                // retransmits missing data, FIN re-arrives after.
                c.sendToApp(ACK,null);
            }
        }
    }
    boolean writeApp(TcpConn c,byte[] data){
        // Non-blocking enqueue from TUN read thread; cap queued bytes so a
        // stalled proxy cannot grow memory without bound. False = dropped:
        // caller must not advance clientSeq / ACK data never delivered.
        if(c.upQueuedBytes.get()>4*1024*1024||!c.upQueue.offer(data)){c.close();return false;}
        c.upQueuedBytes.addAndGet(data.length);
        return true;
    }
    private void uplinkWriter(TcpConn c){
        try{
            OutputStream o=c.appSide.getOutputStream();
            while(!c.closed){
                byte[] data=c.upQueue.poll(1,TimeUnit.SECONDS);
                if(data==null){if(c.closed)break;continue;}
                if(data.length==0){try{c.appSide.shutdownOutput();}catch(Exception ignored){}continue;}
                // Decrement only AFTER the write lands: freeing the
                // budget before a blocking write let writeApp admit a
                // second 4MB while the first was still in flight
                // (~8MB retained per stalled connection).
                o.write(data);o.flush();
                long before=c.upQueuedBytes.get();
                c.upQueuedBytes.addAndGet(-data.length);
                // Window reopen: if queue was near-full (advertised ~0),
                // proactively ACK so the app resumes without persist timer.
                if(before>3L*1024*1024&&c.upQueuedBytes.get()<1024*1024){
                    try{synchronized(c){c.sendToApp(ACK,null);}}
                    catch(Exception ignored){}
                }
            }
        }catch(Exception e){c.close();}
    }
    private void pumpToApp(TcpConn c){
        byte[] buf=new byte[8192];
        try{
            InputStream in=c.appSide.getInputStream();
            // Short read timeout so RTO runs even when no new data is
            // flowing: a lost final segment/FIN otherwise never retries.
            try{c.appSide.setSoTimeout(1000);}catch(Exception ignored){}
            int n;
            while(!c.closed){
                try{n=in.read(buf);}
                catch(java.net.SocketTimeoutException te){
                    synchronized(c){
                        long idle=System.currentTimeMillis()-c.lastProgressAt;
                        long activityIdle=System.currentTimeMillis()-c.lastActivityAt;
                        if(!c.unacked.isEmpty()&&System.currentTimeMillis()-c.lastAckAt>60000
                                &&c.clientWindow>0&&activityIdle>60000){c.close();break;}
                        if(c.unacked.isEmpty()&&activityIdle>30*60000){c.close();break;}
                        if(!c.unacked.isEmpty()&&idle>=1000){
                            c.retransmitOldest();
                            c.lastProgressAt=System.currentTimeMillis();
                        }
                    }
                    continue;
                }
                if(n==-1)break;
                int off=0;
                while(off<n&&!c.closed){
                    synchronized(c){
                        // Wait for receive window; RTO-retransmit oldest
                        // unacked segment while stalled so a lost segment
                        // (not just a slow app) also recovers.
                        while(!c.closed&&c.unackedBytes()>=Math.max(0,Math.min(c.clientWindow,2*1024*1024))){
                            long waitMs=System.currentTimeMillis()-c.lastProgressAt;
                            if(waitMs>=1000&&!c.unacked.isEmpty()){
                                c.retransmitOldest();
                                c.lastProgressAt=System.currentTimeMillis();
                            }else if(waitMs>=1000&&c.unacked.isEmpty()
                                    &&c.clientWindow<=0){
                                // persist probe: 1 byte past zero window
                                // elicits a window-update ACK; seq not
                                // advanced, byte resent in-order later.
                                byte[] seg=Packets.buildTcp(c.first.dst,c.first.dstPort,
                                    c.first.src,c.first.srcPort,c.serverSeq,c.clientSeq,
                                    PSH|ACK,new byte[]{buf[off]});
                                writeTun(seg);
                                c.lastProgressAt=System.currentTimeMillis();
                            }
                            try{c.wait(200);}catch(InterruptedException ignored){}
                        }
                        if(c.closed)break;
                        int mssCap=c.first.mss>0?Math.min(1400,c.first.mss):1400;
                        int room=(int)Math.max(1,Math.min((long)mssCap,
                                Math.min(c.clientWindow,2*1024*1024)-c.unackedBytes()));
                        int chunk=Math.min(room,n-off);
                        c.sendToApp(PSH|ACK,Arrays.copyOfRange(buf,off,off+chunk));
                        off+=chunk;
                    }
                }
            }
        }catch(IOException ignored){}
        synchronized(c){if(!c.closed&&!c.finSent){c.finSent=true;c.sendToApp(FIN|ACK,null);}}
        // give app a moment to ACK FIN, then drop state
        submit(()->{
            for(int i=0;i<3&&!c.closed;i++){
                try{Thread.sleep(1000);}catch(Exception ignored){}
                synchronized(c){
                    if(!c.closed&&c.finSent&&c.ackedSeq<c.serverSeq)
                        writeTun(Packets.buildTcp(c.first.dst,c.first.dstPort,
                            c.first.src,c.first.srcPort,c.serverSeq-1,c.clientSeq,
                            FIN|ACK,null));
                }
            }
            c.close();
        },c::close);
    }
    // ---------------- UDP ----------------
    final class UdpFlow{
        final Packets.Pkt first; final String key; DatagramSocket sock; volatile long last=System.currentTimeMillis();
        UdpFlow(Packets.Pkt p,String k){first=p;key=k;}
        void close(){try{if(sock!=null)sock.close();}catch(Exception ignored){}udp.remove(key,this);}
    }
    private void handleUdp(Packets.Pkt p) throws Exception {
        // QUIC (UDP/443) cannot be decrypted; dropping it makes browsers/apps
        // fall back to TCP TLS which we can capture. Only while decrypting.
        if (p.dstPort == 443 && proxy.store.settings.decrypt && proxy.store.settings.blockQuic) return;
        String k=key(p);
        UdpFlow f=udp.get(k);
        if(f==null){
            if(udp.size()>=64)return; // flow cap matches pool
            f=new UdpFlow(p,k);
            f.sock=new DatagramSocket();
            try{f.sock.setSoTimeout(5000);}catch(Exception ignored){} // wake to reap idle flows
            svc.protect(f.sock); // best-effort: self excluded from VPN, false is expected
            udp.put(k,f);
            final UdpFlow ff=f;
            submit(()->{
                byte[] buf=new byte[65535];
                while(!ff.sock.isClosed()){
                    DatagramPacket dp=new DatagramPacket(buf,buf.length);
                    try{ff.sock.receive(dp);}
                    catch(SocketTimeoutException e){
                        if(System.currentTimeMillis()-ff.last>(ff.first.dstPort==53?20000:120000))break; // DNS short, other UDP keep NAT mapping
                        continue;
                    }catch(IOException e){break;}
                    // Only accept replies from the flow's destination
                    // (prevents LAN spoofing/DNS race injection).
                    if(dp.getPort()!=ff.first.dstPort
                            ||!Arrays.equals(dp.getAddress().getAddress(),ff.first.dst))
                        continue;
                    ff.last=System.currentTimeMillis();
                    byte[] payload=Arrays.copyOf(dp.getData(),dp.getLength());
                    int maxPayload=ff.first.dst.length==4?1472:1452; // MTU1500-IP/UDP hdr
                    if(payload.length>maxPayload){
                        // DNS: truncate with TC bit so client retries TCP.
                        if(ff.first.dstPort==53&&payload.length>12){
                            payload=Arrays.copyOf(payload,512);
                            payload[2]|=0x02; // TC
                            // Zero AN/NS/AR counts: the truncated body
                            // no longer holds those records, and a
                            // parser trusting the counts reads garbage
                            // instead of retrying over TCP.
                            for(int i=6;i<12;i++)payload[i]=0;
                        }else continue; // cannot fragment; drop oversize
                    }
                    writeTun(Packets.buildUdp(ff.first.dst,ff.first.dstPort,ff.first.src,ff.first.srcPort,payload));
                }
                ff.close();
            },ff::close);
            // no per-flow cleanup thread: receive timeout reaps idle flows
        }
        f.last=System.currentTimeMillis();
        InetAddress dst=InetAddress.getByAddress(p.dst);
        try{
            f.sock.send(new DatagramPacket(p.payload,p.payload.length,dst,p.dstPort));
        }catch(IOException e){
            // Flow was reaped (idle) or submit-rejected between lookup
            // and send: drop it so the next packet recreates the flow
            // instead of every send throwing into the TUN read loop.
            f.close();
        }
    }
}
