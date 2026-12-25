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
    }
    private final InputStream in;
    private final OutputStream out;
    private final StreamHandler handler;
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
        List<String[]> headers; ByteArrayOutputStream body=new ByteArrayOutputStream();
        ByteArrayOutputStream headerBlock=new ByteArrayOutputStream();
        boolean endStream=false; boolean dispatched=false; boolean headersDone=false;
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
        this.in=in;this.out=out;this.handler=handler;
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
        try{
        while(true){
            byte[] head=readN(9);
            if(head==null)break;
            int len=((head[0]&0xff)<<16)|((head[1]&0xff)<<8)|(head[2]&0xff);
            int type=head[3]&0xff, flags=head[4]&0xff;
            int streamId=((head[5]&0x7f)<<24)|((head[6]&0xff)<<16)|((head[7]&0xff)<<8)|(head[8]&0xff);
            if(len>16384)throw new IOException("h2 frame exceeds MAX_FRAME_SIZE");
            byte[] payload=readN(len);
            if(payload==null)break;
            if(expectContinuation>=0&&!(type==0x9&&streamId==expectContinuation))
                throw new IOException("h2 frame interleaved in header block");
            switch(type){
                case 0x4: // SETTINGS
                    if((flags&0x1)==0){
                        // peer send-window / max-frame for our DATA
                        synchronized(flowLock){
                            for(int i=0;i+6<=payload.length;i+=6){
                                int id=((payload[i]&0xff)<<8)|(payload[i+1]&0xff);
                                int val=((payload[i+2]&0xff)<<24)|((payload[i+3]&0xff)<<16)
                                        |((payload[i+4]&0xff)<<8)|(payload[i+5]&0xff);
                                if(id==0x4&&val>=0){ // INITIAL_WINDOW_SIZE
                                    int delta=val-peerInitialWindow;
                                    peerInitialWindow=val;
                                    for(StreamState s:sendStreams.values())s.sendWindow+=delta;
                                }else if(id==0x5&&val>=16384&&val<=16777215){
                                    peerMaxFrame=val;
                                }
                            }
                            flowLock.notifyAll();
                        }
                        writeFrame(0x4,0x1,0,new byte[0]);
                    }
                    break;
                case 0x8: { // WINDOW_UPDATE: top up send windows
                    if(payload.length>=4){
                        int inc=((payload[0]&0x7f)<<24)|((payload[1]&0xff)<<16)
                                |((payload[2]&0xff)<<8)|(payload[3]&0xff);
                        if(inc>0)synchronized(flowLock){
                            if(streamId==0)connSendWindow+=inc;
                            else{
                                StreamState s=sendStreams.get(streamId);
                                if(s!=null)s.sendWindow+=inc;
                            }
                            flowLock.notifyAll();
                        }
                    }
                    break;
                }
                case 0x6: // PING
                    if((flags&0x1)==0)writeFrame(0x6,0x1,0,payload);
                    break;
                case 0x1: { // HEADERS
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
                        else for(String[] th:decoded){
                            // trailers: no pseudo-headers, no Host override
                            if(th[0].startsWith(":")||th[0].equalsIgnoreCase("host"))continue;
                            st.headers.add(th);
                        }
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
                            else for(String[] th:decoded){
                                if(th[0].startsWith(":")||th[0].equalsIgnoreCase("host"))continue;
                                st.headers.add(th);
                            }
                            if(st.endStream)dispatch(streamId,st);
                        }
                    }
                    break;
                }
                case 0x0: { // DATA
                    StreamState st=streams.get(streamId);
                    if(st==null||!st.headersDone){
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
                    streams.remove(streamId);
                    StreamState s=sendStreams.remove(streamId);
                    synchronized(flowLock){
                        if(s!=null)s.rst=true;
                        flowLock.notifyAll();
                    }
                    break;
                }
                case 0x7: // GOAWAY
                    return;
                default: break; // PRIORITY/etc ignored
            }
        }
        }finally{
            synchronized(flowLock){closed=true;flowLock.notifyAll();}
            pool.shutdownNow(); // connection over: no new streams will dispatch
        }
    }
    byte[] stripPadding(byte[] payload,int flags,boolean headers){
        int off=0;int pad=0;
        if((flags&0x8)!=0){
            if(payload.length<1)return new byte[0];
            pad=payload[0]&0xff;off=1;
        }
        if(headers&&(flags&0x20)!=0)off+=5; // priority fields
        if(off>payload.length)return new byte[0];
        int end=payload.length-pad;
        if(end<off)end=off;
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
        try{
        pool.execute(()->{
            try{
                String method="GET",path="/";
                List<String[]> headers=new ArrayList<>();
                for(String[] h:st.headers==null?Collections.<String[]>emptyList():st.headers){
                    if(h[0].equals(":method"))method=h[1];
                    else if(h[0].equals(":path"))path=h[1];
                    else if(h[0].equals(":authority"))headers.add(new String[]{"Host",h[1]});
                    else if(!h[0].startsWith(":"))headers.add(h);
                }
                Http.Message resp=handler.handle(streamId,method,path,headers,st.body.toByteArray());
                int status=resp==null?502:Http.statusCode(resp.startLine);
                List<String[]> rh=new ArrayList<>();
                rh.add(new String[]{":status",String.valueOf(status)});
                if(resp!=null)for(String[] h:resp.headers){
                    String n=h[0].toLowerCase(Locale.ROOT);
                    if(n.equals("connection")||n.equals("keep-alive")||n.equals("transfer-encoding")
                            ||n.equals("content-length"))continue;
                    rh.add(new String[]{n,h[1]});
                }
                byte[] body=resp==null?new byte[0]:resp.body;
                List<String[]> trailers=new ArrayList<>();
                if(resp!=null&&resp.trailers!=null)for(String[] t:resp.trailers){
                    String n=t[0].toLowerCase(Locale.ROOT);
                    if(!n.startsWith(":"))trailers.add(new String[]{n,t[1]});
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
