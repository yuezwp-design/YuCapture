package com.yuez.yucapture.core;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
/**
 * HTTP/2 server side for MITM: frames + HPACK decode, each stream is
 * translated to HTTP/1.1 through the proxy pipeline (records/rules),
 * response encoded back as h2 HEADERS/DATA.
 */
public final class Http2 {
    public interface StreamHandler {
        /** Returns HTTP/1.1 response message for the given request. */
        Http.Message handle(int streamId,String method,String path,List<String[]> headers,byte[] body) throws Exception;
        /** Streaming variant (vc831 batch5): write head/data/trailers
         *  live via sink and return true, so server-streaming gRPC /
         *  SSE over an h2 client is not buffered to END_STREAM.
         *  Return false to fall back to handle(). */
        default boolean handleStreaming(int streamId,String method,String path,
                List<String[]> headers,byte[] body,ResponseSink sink) throws Exception {
            return false;
        }
        /** Trailers-aware variants (batchF H7): request trailers are
         *  delivered separately, never merged into the header list
         *  (a trailer authorization/content-length used to override
         *  the real headers downstream). Forbidden framing/routing
         *  trailers are already filtered out. */
        default Http.Message handle(int streamId,String method,String path,
                List<String[]> headers,byte[] body,
                List<String[]> trailers) throws Exception {
            return handle(streamId,method,path,headers,body);
        }
        default boolean handleStreaming(int streamId,String method,String path,
                List<String[]> headers,byte[] body,
                List<String[]> trailers,ResponseSink sink) throws Exception {
            return handleStreaming(streamId,method,path,headers,body,sink);
        }
    }
    public interface ResponseSink {
        void head(int status,List<String[]> headers,boolean endStream) throws Exception;
        void data(byte[] b,int off,int len) throws Exception;
        /** Ends the stream; empty list sends an empty DATA END_STREAM
         *  unless head already ended it. */
        void trailers(List<String[]> trailers) throws Exception;
        boolean headSent();
        boolean ended();
    }
    private final InputStream in;
    private final OutputStream out;
    private final StreamHandler handler;
    /** Scheme this connection actually is ("https" for MITM TLS), or
     *  null when unknown (plain test/origin servers): a :scheme that
     *  disagrees is a protocol error, not a hint (batchF H7). */
    private final String expectedScheme;
    private final Hpack decoder=new Hpack();
    private final Object writeLock=new Object();
    private final Map<Integer,StreamState> streams=new ConcurrentHashMap<>();
    // send-side flow control (RFC 7540 §6.9): peer's INITIAL_WINDOW_SIZE
    // per stream + connection window, topped up by WINDOW_UPDATE frames.
    // DATA must not exceed either, or strict clients RST the stream.
    private final Map<Integer,StreamState> sendStreams=new ConcurrentHashMap<>();
    private final Object flowLock=new Object();
    private int peerInitialWindow=65535;
    private int peerMaxFrame=16384;
    private long connSendWindow=65535;
    private boolean closed=false;
    // Bounded pool: max 32 stream handlers + 64 queued; a rejected stream
    // gets RST_STREAM instead of unbounded threads.
    private final ExecutorService pool=new ThreadPoolExecutor(8,32,60,TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(64),r->{
        Thread t=new Thread(r,"yc-h2");t.setDaemon(true);return t;},
            new ThreadPoolExecutor.AbortPolicy());
    static final class StreamState{
        List<String[]> headers; List<String[]> trailers=new ArrayList<>();
        ByteArrayOutputStream body=new ByteArrayOutputStream();
        ByteArrayOutputStream headerBlock=new ByteArrayOutputStream();
        boolean endStream=false; boolean dispatched=false; boolean headersDone=false;
        boolean trailersSeen=false;
        long headerBytes=0;
        long sendWindow=65535; boolean rst=false;
    }
    private int highestClientStream=0;
    private StreamState stateFor(int streamId){
        return streams.computeIfAbsent(streamId,k->{
            StreamState st=new StreamState();
            synchronized(flowLock){st.sendWindow=peerInitialWindow;}
            sendStreams.put(k,st);
            return st;
        });
    }
    public Http2(InputStream in,OutputStream out,StreamHandler handler){
        this(in,out,handler,null);
    }
    public Http2(InputStream in,OutputStream out,StreamHandler handler,
            String expectedScheme){
        this.in=in;this.out=out;this.handler=handler;
        this.expectedScheme=expectedScheme;
    }
    /** Collect one trailer block: pseudo-headers and forbidden
     *  framing/routing fields (authorization, content-length, host,
     *  transfer-encoding, ...) are dropped, the rest are kept apart
     *  from the request headers (batchF H7). */
    private static void collectTrailers(StreamState st,List<String[]> decoded){
        for(String[] th:decoded){
            if(th==null||th.length<2||th[0]==null||th[1]==null)continue;
            String n=th[0].toLowerCase(Locale.ROOT);
            if(!th[0].equals(n))continue; // h2 field names are lowercase
            if(n.startsWith(":")||Http.forbiddenTrailer(n))continue;
            if(Http.sanitizeName(n)==null)continue;
            if(st.trailers.size()<256)st.trailers.add(th);
        }
    }
    public void serve() throws Exception {
        byte[] preface=readN(24);
        String expected="PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        if(!expected.equals(new String(preface,StandardCharsets.ISO_8859_1)))
            throw new IOException("bad h2 preface");
        // our SETTINGS: max frame 16384, initial window 1MB
        writeFrame(0x4,0,0,settingsPayload());
        writeFrame(0x8,0,0,int32(1<<20)); // WINDOW_UPDATE connection
        int expectContinuation=-1; // stream awaiting CONTINUATION
        boolean firstFrame=true;
        try{
        while(true){
            byte[] head=readN(9);
            if(head==null)break;
            int len=((head[0]&0xff)<<16)|((head[1]&0xff)<<8)|(head[2]&0xff);
            int type=head[3]&0xff, flags=head[4]&0xff;
            int streamId=((head[5]&0x7f)<<24)|((head[6]&0xff)<<16)|((head[7]&0xff)<<8)|(head[8]&0xff);
            if(len>16384)throw new IOException("h2 frame exceeds MAX_FRAME_SIZE");
            // RFC 9113 6.5: the client's first frame MUST be SETTINGS.
            if(firstFrame&&type!=0x4)
                throw new IOException("h2 first frame not SETTINGS");
            firstFrame=false;
            byte[] payload=readN(len);
            if(payload==null)break;
            if(expectContinuation>=0&&!(type==0x9&&streamId==expectContinuation))
                throw new IOException("h2 frame interleaved in header block");
            if(expectContinuation<0&&type==0x9)
                throw new IOException("h2 unexpected CONTINUATION");
            if(type==0x5)throw new IOException("h2 PUSH_PROMISE from client");
            switch(type){
                case 0x4: // SETTINGS
                    if(streamId!=0)throw new IOException("h2 SETTINGS on stream "+streamId);
                    if((flags&0x1)!=0&&len!=0)throw new IOException("h2 SETTINGS ACK with payload");
                    if(len%6!=0)throw new IOException("h2 SETTINGS length not multiple of 6");
                    if((flags&0x1)==0){
                        // peer send-window / max-frame for our DATA
                        synchronized(flowLock){
                            for(int i=0;i+6<=payload.length;i+=6){
                                int id=((payload[i]&0xff)<<8)|(payload[i+1]&0xff);
                                int val=((payload[i+2]&0xff)<<24)|((payload[i+3]&0xff)<<16)
                                        |((payload[i+4]&0xff)<<8)|(payload[i+5]&0xff);
                                if(id==0x2&&val!=0&&val!=1)
                                    throw new IOException("h2 bad ENABLE_PUSH "+val);
                                if(id==0x4){ // INITIAL_WINDOW_SIZE
                                    if(val<0)throw new IOException("h2 INITIAL_WINDOW_SIZE too large");
                                    int delta=val-peerInitialWindow;
                                    peerInitialWindow=val;
                                    for(StreamState s:sendStreams.values()){
                                        s.sendWindow+=delta;
                                        if(s.sendWindow>Integer.MAX_VALUE)
                                            throw new IOException("h2 stream window overflow");
                                    }
                                }else if(id==0x5){
                                    if(val<16384||val>16777215)
                                        throw new IOException("h2 bad MAX_FRAME_SIZE "+val);
                                    peerMaxFrame=val;
                                }
                            }
                            flowLock.notifyAll();
                        }
                        writeFrame(0x4,0x1,0,new byte[0]);
                    }
                    break;
                case 0x8: { // WINDOW_UPDATE: top up send windows
                    if(payload.length!=4)throw new IOException("h2 WINDOW_UPDATE length "+payload.length);
                    int inc=((payload[0]&0x7f)<<24)|((payload[1]&0xff)<<16)
                            |((payload[2]&0xff)<<8)|(payload[3]&0xff);
                    if(inc<=0)throw new IOException("h2 WINDOW_UPDATE increment 0");
                    synchronized(flowLock){
                        if(streamId==0){
                            connSendWindow+=inc;
                            if(connSendWindow>Integer.MAX_VALUE)
                                throw new IOException("h2 connection window overflow");
                        }else{
                            StreamState s=sendStreams.get(streamId);
                            if(s!=null){
                                s.sendWindow+=inc;
                                if(s.sendWindow>Integer.MAX_VALUE)
                                    throw new IOException("h2 stream window overflow");
                            }
                        }
                        flowLock.notifyAll();
                    }
                    break;
                }
                case 0x6: // PING
                    if(streamId!=0||len!=8)throw new IOException("h2 bad PING");
                    if((flags&0x1)==0)writeFrame(0x6,0x1,0,payload);
                    break;
                case 0x1: { // HEADERS
                    if(streamId==0||(streamId&1)==0)
                        throw new IOException("h2 HEADERS on bad stream "+streamId);
                    // Stream ids are monotonic: a reused/older id that is
                    // not a live stream is a protocol error, not a new
                    // request (prevents double dispatch / state overwrite).
                    if(!streams.containsKey(streamId)){
                        if(streamId<=highestClientStream){
                            writeFrame(0x3,0,streamId,int32(0x1));break;
                        }
                        highestClientStream=streamId;
                    }
                    if(sendStreams.size()>=128&&!streams.containsKey(streamId)){
                        writeFrame(0x3,0,streamId,int32(0x7));break; // REFUSED_STREAM
                    }
                    StreamState st=stateFor(streamId);
                    // Trailers must be the final block and carry
                    // END_STREAM; a second header block without it (or
                    // after trailers) is a protocol error, not more
                    // headers to merge into the request.
                    if(st.trailersSeen||(st.headersDone&&(flags&0x1)==0)){
                        rstStream(streamId,0x1,0);break;
                    }
                    if(st.headersDone)st.trailersSeen=true;
                    byte[] block=stripPadding(payload,flags,true);
                    long aggHead=0;for(StreamState o:streams.values())aggHead+=o.headerBlock.size();
                    if(st.headerBlock.size()+block.length>65536||aggHead+block.length>(1<<20)){
                        rstStream(streamId,0xb,0);break;
                    }
                    st.headerBlock.write(block);
                    expectContinuation=(flags&0x4)!=0?-1:streamId;
                    if((flags&0x4)!=0){ // END_HEADERS
                        List<String[]> decoded=decoder.decode(st.headerBlock.toByteArray());
                        st.headerBlock.reset();
                        long hb=0;for(String[] h:decoded)hb+=h[0].length()+h[1].length()+32;
                        st.headerBytes+=hb;
                        if(st.headerBytes>131072||decoded.size()>256||(st.headers!=null&&st.headers.size()+decoded.size()>256)){rstStream(streamId,0xb,0);break;}
                        if(st.headers==null){st.headers=decoded;st.headersDone=true;}
                        else collectTrailers(st,decoded);
                    }
                    if((flags&0x1)!=0){
                        st.endStream=true;
                        // trailers block may still be split: only dispatch
                        // once END_HEADERS completed this block
                        if(st.headersDone&&(flags&0x4)!=0)dispatch(streamId,st);
                    }
                    break;
                }
                case 0x9: { // CONTINUATION
                    StreamState st=streams.get(streamId);
                    if(st!=null){
                        long aggHead2=0;for(StreamState o:streams.values())aggHead2+=o.headerBlock.size();
                        if(st.headerBlock.size()+payload.length>65536||aggHead2+payload.length>(1<<20)){
                            rstStream(streamId,0xb,0);break;
                        }
                        st.headerBlock.write(payload);
                        expectContinuation=(flags&0x4)!=0?-1:streamId;
                        if((flags&0x4)!=0){
                            List<String[]> decoded=decoder.decode(st.headerBlock.toByteArray());
                            st.headerBlock.reset();
                            long hb=0;for(String[] h:decoded)hb+=h[0].length()+h[1].length()+32;
                            st.headerBytes+=hb;
                            if(st.headerBytes>131072||decoded.size()>256||(st.headers!=null&&st.headers.size()+decoded.size()>256)){rstStream(streamId,0xb,0);break;}
                            if(st.headers==null){st.headers=decoded;st.headersDone=true;}
                            else collectTrailers(st,decoded);
                            if(st.endStream)dispatch(streamId,st);
                        }
                    }
                    break;
                }
                case 0x0: { // DATA
                    if(streamId==0)throw new IOException("h2 DATA on stream 0");
                    StreamState st=streams.get(streamId);
                    if(st==null){
                        // DATA on an idle (never-opened) stream is a
                        // connection PROTOCOL_ERROR; on a closed stream
                        // it is STREAM_CLOSED with credit returned.
                        if(streamId>highestClientStream)
                            throw new IOException("h2 DATA on idle stream "+streamId);
                        rstStream(streamId,0x5,len);
                        break;
                    }
                    if(!st.headersDone||st.trailersSeen){
                        rstStream(streamId,0x1,len); // return conn credit
                        break;
                    }
                    byte[] data=stripPadding(payload,flags,false);
                    long connBody=0;
                    for(StreamState o:sendStreams.values())connBody+=o.body.size();
                    if(st.body.size()+data.length>Http.MAX_BODY_BYTES
                            ||connBody+data.length>(64L<<20)){
                        rstStream(streamId,0xb,len);
                        break;
                    }
                    st.body.write(data);
                    // flow control: give window back
                    if(len>0){
                        writeFrame(0x8,0,0,int32(len));
                        writeFrame(0x8,0,streamId,int32(len));
                    }
                    if((flags&0x1)!=0){st.endStream=true;dispatch(streamId,st);}
                    break;
                }
                case 0x3: { // RST_STREAM
                    if(streamId==0||len!=4)throw new IOException("h2 bad RST_STREAM");
                    streams.remove(streamId);
                    StreamState s=sendStreams.remove(streamId);
                    synchronized(flowLock){
                        if(s!=null)s.rst=true;
                        flowLock.notifyAll();
                    }
                    break;
                }
                case 0x7: // GOAWAY
                    if(streamId!=0||len<8)throw new IOException("h2 bad GOAWAY");
                    return;
                case 0x2: // PRIORITY
                    if(streamId==0||len!=5)throw new IOException("h2 bad PRIORITY");
                    break;
                default: break; // unknown frame types ignored (RFC 7540 4.1)
            }
        }
        }finally{
            synchronized(flowLock){closed=true;flowLock.notifyAll();}
            pool.shutdownNow(); // connection over: no new streams will dispatch
        }
    }
    byte[] stripPadding(byte[] payload,int flags,boolean headers) throws IOException {
        int off=0;int pad=0;
        if((flags&0x8)!=0){
            if(payload.length<1)throw new IOException("h2 padded frame empty");
            pad=payload[0]&0xff;off=1;
        }
        if(headers&&(flags&0x20)!=0)off+=5; // priority fields
        // Padding that eats the whole frame is a PROTOCOL_ERROR; the
        // old clamp silently turned it into an empty header/body.
        if(off>payload.length||pad>payload.length-off)
            throw new IOException("h2 padding exceeds frame length");
        int end=payload.length-pad;
        return Arrays.copyOfRange(payload,off,end);
    }
    /** RST a stream: return connection flow credit for consumed DATA,
     *  drop both stream tables, wake window waiters. */
    void rstStream(int streamId,int code,int consumedLen){
        try{
            if(consumedLen>0)writeFrame(0x8,0,0,int32(consumedLen));
            writeFrame(0x3,0,streamId,int32(code));
        }catch(Exception ignored){}
        streams.remove(streamId);
        StreamState s=sendStreams.remove(streamId);
        synchronized(flowLock){if(s!=null)s.rst=true;flowLock.notifyAll();}
    }
    void dispatch(int streamId,StreamState st){
        synchronized(st){if(st.dispatched)return;st.dispatched=true;}
        streams.remove(streamId);
        // Copy the body out and release the accumulation buffers now:
        // sendStreams keeps st alive until the response finishes, so a
        // long streaming response otherwise pinned the whole request
        // body (up to 32MB) for its entire duration.
        final byte[] reqBody=st.body.toByteArray();
        st.body.reset(); st.headerBlock.reset();
        try{
        pool.execute(()->{
            try{
                String method=null,path=null,authority=null,scheme=null,hostHdr=null;
                List<String[]> headers=new ArrayList<>();
                for(String[] h:st.headers==null?Collections.<String[]>emptyList():st.headers){
                    if(h==null||h.length<2||h[0]==null||h[1]==null)continue;
                    if(h[0].equals(":method")){
                        if(method!=null)throw new IOException("duplicate :method");
                        method=h[1];
                    }else if(h[0].equals(":path")){
                        if(path!=null)throw new IOException("duplicate :path");
                        path=h[1];
                    }else if(h[0].equals(":authority")){
                        if(authority!=null)throw new IOException("duplicate :authority");
                        authority=h[1];
                        headers.add(new String[]{"Host",h[1]});
                    }else if(h[0].startsWith(":")){
                        if(!h[0].equals(":scheme"))
                            throw new IOException("unknown pseudo-header "+h[0]);
                        if(scheme!=null)throw new IOException("duplicate :scheme");
                        scheme=h[1];
                    }else{
                        String n=h[0].toLowerCase(Locale.ROOT);
                        if(!h[0].equals(n))throw new IOException("uppercase h2 header "+h[0]);
                        if(n.equals("host"))hostHdr=h[1];
                        if(n.equals("connection")||n.equals("keep-alive")
                                ||n.equals("proxy-connection")||n.equals("transfer-encoding")
                                ||n.equals("upgrade")
                                ||(n.equals("te")&&!h[1].trim().equalsIgnoreCase("trailers")))
                            throw new IOException("connection-specific h2 header "+n);
                        headers.add(h);
                    }
                }
                if(method==null||method.isEmpty())
                    throw new IOException("h2 request missing :method");
                if(!method.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+"))
                    throw new IOException("h2 bad :method "+method);
                if(path==null||path.isEmpty()){
                    if(method.equals("CONNECT")&&authority!=null)path=authority;
                    else throw new IOException("h2 request missing/empty :path");
                }
                // :path with a space/CTL used to be spliced into the
                // HTTP/1.1 request line and truncated at the space
                // downstream (batchF H7). Only path-absolute, OPTIONS *
                // and CONNECT authority-form are legal.
                for(int i=0;i<path.length();i++){
                    char c=path.charAt(i);
                    if(c<=' '||c==0x7f)
                        throw new IOException("h2 :path contains space/CTL");
                }
                if(!path.startsWith("/")
                        &&!(method.equals("OPTIONS")&&path.equals("*"))
                        &&!method.equals("CONNECT"))
                    throw new IOException("h2 :path not path-absolute: "+path);
                if(scheme!=null&&!scheme.equals("http")&&!scheme.equals("https"))
                    throw new IOException("h2 bad :scheme "+scheme);
                if(expectedScheme!=null){
                    if(scheme==null&&!method.equals("CONNECT"))
                        throw new IOException("h2 request missing :scheme");
                    if(scheme!=null&&!scheme.equals(expectedScheme))
                        throw new IOException("h2 :scheme "+scheme
                                +" does not match connection "+expectedScheme);
                }
                if(authority!=null){
                    for(int i=0;i<authority.length();i++){
                        char c=authority.charAt(i);
                        if(c<=' '||c==0x7f||c=='/'||c=='@')
                            throw new IOException("h2 bad :authority");
                    }
                }
                // content-length must equal the DATA total actually
                // received; a mismatch is request-smuggling shape when
                // translated to HTTP/1.1 (batchF H7).
                long declaredCl=-2;
                for(String[] h:headers){
                    if(!h[0].equalsIgnoreCase("content-length"))continue;
                    long v=Http.parseContentLength(h[1]);
                    if(v<0)throw new IOException("h2 bad content-length "+h[1]);
                    if(declaredCl!=-2&&declaredCl!=v)
                        throw new IOException("h2 conflicting content-length");
                    declaredCl=v;
                }
                if(declaredCl>=0&&declaredCl!=reqBody.length)
                    throw new IOException("h2 content-length "+declaredCl
                            +" != body "+reqBody.length);
                // :authority and a differing Host name two vhosts.
                if(authority!=null&&hostHdr!=null&&!authority.equalsIgnoreCase(hostHdr))
                    throw new IOException("h2 :authority/Host mismatch");
                // vc831: streaming sink so gRPC/SSE server-streaming
                // reaches the h2 client live, not at END_STREAM.
                final boolean[] sinkHead={false}, sinkEnded={false};
                ResponseSink sink=new ResponseSink(){
                    public boolean headSent(){return sinkHead[0];}
                    public boolean ended(){return sinkEnded[0];}
                    public void head(int status,List<String[]> hdrs,boolean endStream) throws Exception{
                        if(sinkHead[0])throw new IOException("h2 sink head twice");
                        if(status<200||status>599)status=502;
                        List<String[]> rh=new ArrayList<>();
                        rh.add(new String[]{":status",String.valueOf(status)});
                        if(hdrs!=null)for(String[] h:hdrs){
                            if(h==null||h.length<2||h[0]==null)continue;
                            String n=h[0].toLowerCase(Locale.ROOT);
                            if(n.equals("connection")||n.equals("keep-alive")||n.equals("transfer-encoding")
                                    ||n.equals("proxy-connection")||n.equals("upgrade")
                                    ||n.equals("content-length"))continue;
                            String sn=Http.sanitizeName(n);
                            if(sn!=null)rh.add(new String[]{sn,Http.sanitizeLine(h[1])});
                        }
                        writeHeaderBlock(streamId,Hpack.encode(rh),endStream);
                        sinkHead[0]=true; if(endStream)sinkEnded[0]=true;
                    }
                    public void data(byte[] b,int off,int len) throws Exception{
                        if(!sinkHead[0])throw new IOException("h2 sink data before head");
                        if(sinkEnded[0])throw new IOException("h2 sink data after end");
                        int pos=off,end=off+len;
                        while(pos<end){
                            int chunk;
                            synchronized(flowLock){
                                long deadline=System.currentTimeMillis()+60000;
                                while(!closed&&!st.rst&&(connSendWindow<=0||st.sendWindow<=0)){
                                    long left=deadline-System.currentTimeMillis();
                                    if(left<=0)throw new IOException("h2 send window timeout");
                                    flowLock.wait(left);
                                }
                                if(closed||st.rst)throw new IOException("h2 stream closed");
                                chunk=(int)Math.min(end-pos,Math.min(peerMaxFrame,
                                        Math.min(connSendWindow,st.sendWindow)));
                                connSendWindow-=chunk; st.sendWindow-=chunk;
                            }
                            writeFrame(0x0,0,streamId,Arrays.copyOfRange(b,pos,pos+chunk));
                            pos+=chunk;
                        }
                    }
                    public void trailers(List<String[]> tr) throws Exception{
                        if(sinkEnded[0])return;
                        if(!sinkHead[0])throw new IOException("h2 sink trailers before head");
                        List<String[]> tl=new ArrayList<>();
                        if(tr!=null)for(String[] t:tr){
                            if(t==null||t.length<2||t[0]==null)continue;
                            String n=t[0].toLowerCase(Locale.ROOT);
                            String sn=n.startsWith(":")?null:Http.sanitizeName(n);
                            if(sn!=null)tl.add(new String[]{sn,Http.sanitizeLine(t[1])});
                        }
                        if(tl.isEmpty())writeFrame(0x0,0x1,streamId,new byte[0]);
                        else writeHeaderBlock(streamId,Hpack.encode(tl),true);
                        sinkEnded[0]=true;
                    }
                };
                if(handler.handleStreaming(streamId,method,path,headers,reqBody,st.trailers,sink)){
                    if(!sink.headSent())sink.head(502,null,true);
                    else if(!sink.ended())sink.trailers(null);
                    return;
                }
                Http.Message resp=handler.handle(streamId,method,path,headers,reqBody,st.trailers);
                int status=resp==null?502:Http.statusCode(resp.startLine);
                if(status<200||status>599)status=502;
                List<String[]> rh=new ArrayList<>();
                rh.add(new String[]{":status",String.valueOf(status)});
                if(resp!=null&&resp.headers!=null)for(String[] h:resp.headers){
                    if(h==null||h.length<2||h[0]==null)continue;
                    String n=h[0].toLowerCase(Locale.ROOT);
                    if(n.equals("connection")||n.equals("keep-alive")||n.equals("transfer-encoding")
                            ||n.equals("proxy-connection")||n.equals("upgrade")
                            ||n.equals("content-length"))continue;
                    String sn=Http.sanitizeName(n);
                    if(sn!=null)rh.add(new String[]{sn,Http.sanitizeLine(h[1])});
                }
                byte[] body=resp==null||resp.body==null?new byte[0]:resp.body;
                List<String[]> trailers=new ArrayList<>();
                if(resp!=null&&resp.trailers!=null)for(String[] t:resp.trailers){
                    if(t==null||t.length<2||t[0]==null)continue;
                    String n=t[0].toLowerCase(Locale.ROOT);
                    String sn=n.startsWith(":")?null:Http.sanitizeName(n);
                    if(sn!=null)trailers.add(new String[]{sn,Http.sanitizeLine(t[1])});
                }
                boolean noBody=(body.length==0&&trailers.isEmpty())
                        ||method.equals("HEAD")||status==204||status==304;
                byte[] headBlock=Hpack.encode(rh);
                int mf=Math.max(16384,peerMaxFrame);
                synchronized(writeLock){
                if(headBlock.length<=mf){
                    writeFrame(0x1,noBody?0x5:0x4,streamId,headBlock);
                }else{
                    // HEADERS + CONTINUATION split at peer MAX_FRAME_SIZE
                    writeFrame(0x1,noBody?0x1:0x0,streamId,Arrays.copyOfRange(headBlock,0,mf));
                    int off=mf;
                    while(off<headBlock.length){
                        int chunk=Math.min(mf,headBlock.length-off);
                        boolean last=off+chunk>=headBlock.length;
                        writeFrame(0x9,last?0x4:0x0,streamId,
                                Arrays.copyOfRange(headBlock,off,off+chunk));
                        off+=chunk;
                    }
                }
                } // atomic HEADERS+CONTINUATION
                if(!noBody){
                    int off=0;
                    while(off<body.length){
                        int chunk;
                        synchronized(flowLock){
                            long deadline=System.currentTimeMillis()+60000;
                            while(!closed&&!st.rst
                                    &&(connSendWindow<=0||st.sendWindow<=0)){
                                long left=deadline-System.currentTimeMillis();
                                if(left<=0)throw new IOException("h2 send window timeout");
                                flowLock.wait(left);
                            }
                            if(closed||st.rst)throw new IOException("h2 stream closed");
                            chunk=(int)Math.min(body.length-off,
                                    Math.min(peerMaxFrame,
                                    Math.min(connSendWindow,st.sendWindow)));
                            connSendWindow-=chunk;
                            st.sendWindow-=chunk;
                        }
                        boolean last=off+chunk>=body.length;
                        writeFrame(0x0,last&&trailers.isEmpty()?0x1:0,streamId,
                                Arrays.copyOfRange(body,off,off+chunk));
                        off+=chunk;
                    }
                }
                if(!trailers.isEmpty()&&!method.equals("HEAD")
                        &&status!=204&&status!=304){
                    // trailer HEADERS carries END_STREAM (gRPC status etc.)
                    if(body.length==0){
                        // headers already sent without END_STREAM when
                        // trailers exist (noBody false above); just trailers
                    }
                    byte[] tb=Hpack.encode(trailers);
                    int mf2=Math.max(16384,peerMaxFrame);
                    synchronized(writeLock){
                    if(tb.length<=mf2){
                        writeFrame(0x1,0x5,streamId,tb);
                    }else{
                        writeFrame(0x1,0x1,streamId,Arrays.copyOfRange(tb,0,mf2));
                        int off2=mf2;
                        while(off2<tb.length){
                            int chunk=Math.min(mf2,tb.length-off2);
                            boolean last=off2+chunk>=tb.length;
                            writeFrame(0x9,last?0x4:0,streamId,
                                    Arrays.copyOfRange(tb,off2,off2+chunk));
                            off2+=chunk;
                        }
                    }
                    } // atomic trailer HEADERS+CONTINUATION
                }
            }catch(Exception e){
                try{writeFrame(0x3,0,streamId,int32(2));}catch(Exception ignored){}
            }finally{
                sendStreams.remove(streamId);
            }
        });
        }catch(RejectedExecutionException e){
            sendStreams.remove(streamId);
            try{writeFrame(0x3,0,streamId,int32(7));}catch(Exception ignored){} // REFUSED_STREAM
        }
    }
    void writeHeaderBlock(int streamId,byte[] block,boolean endStream) throws IOException{
        int mf=Math.max(16384,peerMaxFrame);
        synchronized(writeLock){
            if(block.length<=mf){
                writeFrame(0x1,(endStream?0x1:0)|0x4,streamId,block);
            }else{
                writeFrame(0x1,endStream?0x1:0,streamId,Arrays.copyOfRange(block,0,mf));
                int off=mf;
                while(off<block.length){
                    int chunk=Math.min(mf,block.length-off);
                    boolean last=off+chunk>=block.length;
                    writeFrame(0x9,last?0x4:0,streamId,Arrays.copyOfRange(block,off,off+chunk));
                    off+=chunk;
                }
            }
        }
    }
    byte[] settingsPayload(){
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        // SETTINGS_INITIAL_WINDOW_SIZE(0x4)=1MB, MAX_FRAME_SIZE(0x5)=16384,
        // ENABLE_PUSH(0x2)=0. (0x3 is MAX_CONCURRENT_STREAMS, not window.)
        writeSetting(o,0x4,1<<20);
        writeSetting(o,0x5,16384);
        writeSetting(o,0x2,0);
        writeSetting(o,0x3,128);   // MAX_CONCURRENT_STREAMS
        writeSetting(o,0x6,65536); // MAX_HEADER_LIST_SIZE
        return o.toByteArray();
    }
    void writeSetting(ByteArrayOutputStream o,int id,int val){
        o.write((id>>8)&0xff);o.write(id&0xff);
        o.write((val>>24)&0xff);o.write((val>>16)&0xff);o.write((val>>8)&0xff);o.write(val&0xff);
    }
    static byte[] int32(int v){
        return new byte[]{(byte)(v>>24),(byte)(v>>16),(byte)(v>>8),(byte)v};
    }
    void writeFrame(int type,int flags,int streamId,byte[] payload) throws IOException {
        synchronized(writeLock){
            byte[] head=new byte[9];
            head[0]=(byte)(payload.length>>16);head[1]=(byte)(payload.length>>8);head[2]=(byte)payload.length;
            head[3]=(byte)type;head[4]=(byte)flags;
            head[5]=(byte)(streamId>>24);head[6]=(byte)(streamId>>16);
            head[7]=(byte)(streamId>>8);head[8]=(byte)streamId;
            out.write(head);out.write(payload);out.flush();
        }
    }
    byte[] readN(int n) throws IOException {
        byte[] b=new byte[n];int off=0;
        while(off<n){
            int r=in.read(b,off,n-off);
            if(r==-1){if(off==0)return null;throw new java.io.EOFException("h2 truncated frame");}
            off+=r;
        }
        return b;
    }
}
