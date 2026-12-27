package com.yuez.yucapture;
import com.yuez.yucapture.core.*;
import com.yuez.yucapture.core.Record;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** Local JSON API for AI/MCP tools. Sensitive headers and URL
 *  query parameters masked when settings.maskData is on (shared Export logic). */
public final class McpServer {
    private final AppState state;
    private volatile ServerSocket server;
    public volatile boolean running=false;
    public volatile int port=0;
    private volatile String snapToken=""; private volatile boolean snapLan=false;
    private final java.util.concurrent.ExecutorService pool=
        new java.util.concurrent.ThreadPoolExecutor(4,16,60,java.util.concurrent.TimeUnit.SECONDS,
            new java.util.concurrent.ArrayBlockingQueue<>(32),
            r->{Thread t=new Thread(r,"yc-mcp-h");t.setDaemon(true);return t;},
            new java.util.concurrent.ThreadPoolExecutor.AbortPolicy());
    private final java.util.Set<Socket> active=java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final java.util.Map<String,OutputStream> sseSessions=new java.util.concurrent.ConcurrentHashMap<>();
    public final java.util.Deque<String> callLog=new java.util.concurrent.ConcurrentLinkedDeque<>();
    synchronized void logCall(String tool,boolean ok){
        String t=new java.text.SimpleDateFormat("HH:mm:ss",Locale.ROOT).format(new java.util.Date());
        callLog.addFirst(t+" "+tool+(ok?" ok":" error"));
        while(callLog.size()>50)callLog.pollLast();
        try{state.store.log("MCP call "+tool+(ok?" ok":" error"));}catch(Exception ignored){}
    }
    public McpServer(AppState state){this.state=state;}
    public synchronized void start(int p) throws IOException {
        if(running)return;
        // Snapshot auth config: later UI edits cannot turn a LAN listener
        // into an unauthenticated one; restart MCP to apply changes.
        snapLan=state.store.settings.mcpLan;
        snapToken=state.store.settings.mcpToken==null?"":state.store.settings.mcpToken;
        // Token is OPTIONAL and off by default (user order 2026-12-27):
        // empty token = direct connect, no Authorization header needed.
        // Only a token the user explicitly sets is enforced.
        InetAddress bind=snapLan
            ? InetAddress.getByName("0.0.0.0") : InetAddress.getByName("127.0.0.1");
        if(state.store.settings.mcpHttps){
            if(state.serverCertP12==null)throw new IOException("MCP HTTPS 需要先在 SSL证书-服务端 导入服务端证书");
            try{
                com.yuez.yucapture.core.Ca.ensureProvider();
                java.security.KeyStore ks=java.security.KeyStore.getInstance("PKCS12","BC");
                ks.load(new java.io.ByteArrayInputStream(state.serverCertP12),state.serverCertPassword);
                javax.net.ssl.KeyManagerFactory kmf=javax.net.ssl.KeyManagerFactory
                    .getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(ks,state.serverCertPassword);
                javax.net.ssl.SSLContext ctx=javax.net.ssl.SSLContext.getInstance("TLS");
                ctx.init(kmf.getKeyManagers(),null,null);
                server=ctx.getServerSocketFactory().createServerSocket();
            }catch(IOException e){throw e;}
            catch(Exception e){throw new IOException("服务端证书加载失败: "+e.getMessage());}
        }else server=new ServerSocket();
        server.setReuseAddress(true);
        try{server.bind(new InetSocketAddress(bind,p));}
        catch(IOException e){try{server.close();}catch(Exception ignored){}server=null;throw e;}
        port=server.getLocalPort();running=true;
        final ServerSocket srv=server;
        Thread t=new Thread(()->{
            while(running&&server==srv){
                try{
                    Socket s=srv.accept();active.add(s);
                    try{pool.execute(()->handle(s));}catch(Exception e){active.remove(s);try{s.close();}catch(Exception ignored){}}
                }catch(IOException e){if(running)sleep();}
            }
        },"yc-mcp");
        t.setDaemon(true);t.start();
        McpService.start(state.ctx);
    }
    private void stopSocket(){
        running=false;
        try{if(server!=null)server.close();}catch(IOException ignored){}
        server=null;port=0;
        for(Socket s:new java.util.ArrayList<>(active)){
            try{s.close();}catch(Exception ignored){}
        }
        active.clear();sseSessions.clear();
    }
    public synchronized void stop(){
        stopSocket();
        // Full stop (toggle off/reset/notification): also drop the
        // watchdog so a stale alarm cannot revive a stopped MCP.
        try{McpBootReceiver.cancelWatchdog(state.ctx);}catch(Exception ignored){}
        McpService.stop(state.ctx);
    }
    /** Restart listener only (token/LAN/HTTPS change). Must NOT stop
     *  McpService: stopService is async and could be processed after
     *  the re-start, killing the foreground service while the socket
     *  stays up -> process then dies in background (vc809 race). */
    public synchronized void restart(int p) throws IOException {
        stopSocket();
        start(p);
    }
    /** Real liveness probe used by the watchdog: a listening socket
     *  whose accept/pool threads are wedged (OEM freezer, pool
     *  exhaustion) still completes TCP handshakes in-kernel, so
     *  clients hang at "connecting" while the notification says
     *  running. Only an answered HTTP request proves MCP is up. */
    public boolean probeHealthy(){
        if(!running||port<=0)return false;
        try(Socket s=new Socket()){
            s.connect(new InetSocketAddress("127.0.0.1",port),800);
            s.setSoTimeout(1500);
            String auth=(snapToken==null||snapToken.isEmpty())?"":"Authorization: Bearer "+snapToken+"\r\n";
            s.getOutputStream().write(("GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n"+auth+"Connection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            byte[] buf=new byte[64];int n=s.getInputStream().read(buf);
            return n>0&&new String(buf,0,n,StandardCharsets.ISO_8859_1).contains(" 200 ");
        }catch(Exception e){return false;}
    }
    void sleep(){try{Thread.sleep(50);}catch(Exception ignored){}}
    void handle(Socket s){
        try{
            s.setSoTimeout(10000);
            BufferedInputStream in=new BufferedInputStream(s.getInputStream());
            Http.Message req=Http.readHead(in); // auth before body read
            if(req==null){s.close();return;}
            String[] parts=req.startLine.split(" ");
            String path=parts.length>1?parts[1]:"/";
            String token=snapToken;
            boolean loopback=s.getInetAddress().isLoopbackAddress();
            String auth="",hostHdr="",origin="";
            for(String[] h:req.headers){
                if(h[0].equalsIgnoreCase("Authorization"))auth=h[1].trim();
                else if(h[0].equalsIgnoreCase("Host"))hostHdr=h[1].trim();
                else if(h[0].equalsIgnoreCase("Origin"))origin=h[1].trim();
            }
            // DNS-rebinding / browser CSRF guard: MCP clients send no Origin
            // and address us by IP/localhost, never by a public hostname.
            String hostName=hostHdr;
            int hcolon=hostName.lastIndexOf(':');
            if(hcolon>0&&hostName.indexOf(':')==hcolon)hostName=hostName.substring(0,hcolon);
            boolean hostOk=hostName.isEmpty()||hostName.equals("127.0.0.1")
                    ||hostName.equalsIgnoreCase("localhost")||hostName.equals("[::1]")
                    ||hostName.matches("[0-9.]+");
            boolean tokenEarly=token!=null&&!token.isEmpty()
                    &&(auth.equals("Bearer "+token)||path.contains("token="+token));
            if(parts[0].equalsIgnoreCase("OPTIONS")){
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\n"
                    +"Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                    +"Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID\r\n"
                    +"Access-Control-Expose-Headers: Mcp-Session-Id\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
                out.flush();s.close();return;
            }
            if((!origin.isEmpty()||!hostOk)&&!tokenEarly){
                byte[] b="{\"error\":\"forbidden: browser origin/host not allowed\"}".getBytes(StandardCharsets.UTF_8);
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: "
                    +b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                out.write(b);out.flush();s.close();return;
            }
            // A configured token is enforced on every connection, loopback
            // included (other local apps must not read captures for free).
            // ?token= fallback for clients that cannot set headers
            // (documented on the MCP page; header still preferred).
            boolean queryTokenOk=false;boolean queryMcpOk=false;
            int tqi2=path.indexOf('?');
            if(tqi2>=0){
                String query=path.substring(tqi2+1);
                for(String pair:query.split("&")){
                    int eq=pair.indexOf('=');
                    if(eq>0&&pair.substring(0,eq).equals("token")){
                        String qt=pair.substring(eq+1);
                        try{qt=java.net.URLDecoder.decode(qt,"UTF-8");}catch(Exception ignored){}
                        queryMcpOk=(token!=null&&!token.isEmpty()&&qt.equals(token));
                        queryTokenOk=queryMcpOk;
                    }
                }
                // strip token param, keep other query params for handlers
                StringBuilder kept=new StringBuilder();
                for(String pair:query.split("&")){
                    int eq=pair.indexOf('=');
                    if(eq>0&&pair.substring(0,eq).equals("token"))continue;
                    if(kept.length()>0)kept.append('&');
                    kept.append(pair);
                }
                path=path.substring(0,tqi2)+(kept.length()>0?"?"+kept:"");
            }
            boolean authOk=auth.equals("Bearer "+token)
                ;
            boolean anyToken=(token!=null&&!token.isEmpty())
                    ;
            if(anyToken&&!authOk&&!queryTokenOk){
                byte[] b="{\"error\":\"unauthorized: Bearer token required\"}".getBytes(StandardCharsets.UTF_8);
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: "
                    +b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                out.write(b);out.flush();s.close();return;
            }
            String cl=req.header("Content-Length");
            long clv=0;try{clv=cl==null?0:Long.parseLong(cl.trim());}catch(Exception ignored){}
            if(clv>1024*1024){
                byte[] b="{\"error\":\"request too large\"}".getBytes(StandardCharsets.UTF_8);
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: "
                    +b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                out.write(b);out.flush();s.close();return;
            }
            try{req=Http.readBody(req,in,false,null,s.getOutputStream(),0,1024*1024);}
            catch(IOException tooBig){
                byte[] b="{\"error\":\"request too large\"}".getBytes(StandardCharsets.UTF_8);
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: "
                    +b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                out.write(b);out.flush();s.close();return;
            }
            if(req.body!=null&&req.body.length>1024*1024){
                byte[] b="{\"error\":\"request too large\"}".getBytes(StandardCharsets.UTF_8);
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: "
                    +b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                out.write(b);out.flush();s.close();return;
            }
            String body="";int code=200;String extraHdr="";
            boolean mcpPrincipal=(token==null||token.isEmpty()||auth.equals("Bearer "+token)||queryMcpOk);
            String accept=req.header("Accept")==null?"":req.header("Accept");
            int shape=httpShapeReject(parts[0],path,req.header("Content-Type"));
            if(shape!=0){
                code=shape;
                String barePath=path.split("\\?",2)[0];
                if(barePath.equals("/mcp")){
                    extraHdr="Allow: POST, OPTIONS\r\n";
                    body=shape==415
                        ?"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"Content-Type must be application/json\"}}"
                        :"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"method not allowed; use POST /mcp or GET /sse\"}}";
                }else if(barePath.equals("/health")){
                    extraHdr="Allow: GET, OPTIONS\r\n";
                    body="{\"error\":\"method not allowed: use GET /health\"}";
                }else body="{\"error\":\"unknown path\"}";
            }else if((path.equals("/sse")||path.startsWith("/sse?"))&&parts[0].equalsIgnoreCase("GET")){
                // Legacy SSE transport: endpoint event, then POST /messages?sessionId=
                // Each SSE stream pins a pool thread for its lifetime;
                // uncapped reconnects exhaust the 16-thread pool and
                // MCP stops answering entirely.
                // Reserve the slot atomically BEFORE writing the
                // endpoint event: check-then-put after a blocking write
                // let concurrent connects all pass the cap and pin the
                // whole 16-thread pool with SSE streams.
                String sid=java.util.UUID.randomUUID().toString();
                OutputStream out=s.getOutputStream();
                boolean reserved;
                synchronized(sseSessions){
                    reserved=sseSessions.size()<4;
                    if(reserved)sseSessions.put(sid,out);
                }
                if(!reserved){code=429;body="{\"error\":\"too many SSE sessions\"}";}
                else {
                try{
                out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n"
                    +"Access-Control-Allow-Origin: *\r\nConnection: keep-alive\r\n\r\n"
                    +"event: endpoint\r\ndata: /messages?sessionId="+sid
                    +((token!=null&&!token.isEmpty())?"&token="+token:"")+"\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
                }catch(Exception e){sseSessions.remove(sid);throw e;}
                s.setSoTimeout(0);
                try{while(running){Thread.sleep(15000);
                    synchronized(out){out.write(": ping\r\n\r\n".getBytes(StandardCharsets.UTF_8));out.flush();}
                }}catch(Exception e){}finally{sseSessions.remove(sid);try{s.close();}catch(Exception ignored){}}
                return;
                }
            }else if((path.equals("/messages")||path.startsWith("/messages?"))&&parts[0].equalsIgnoreCase("POST")){
                String sid="";int qi3=path.indexOf('?');
                if(qi3>=0)for(String kv:path.substring(qi3+1).split("&")){
                    String[] pp=kv.split("=",2);
                    if(pp[0].equals("sessionId")&&pp.length>1){
                        sid=pp[1];
                        try{sid=java.net.URLDecoder.decode(sid,"UTF-8");}
                        catch(Exception ignored){}
                    }}
                // Unknown session: reject WITHOUT executing. Previously
                // any sessionId ran the JSON-RPC (write tools included)
                // and silently dropped the response.
                OutputStream sout=sseSessions.get(sid);
                if(sout==null){
                    code=404;body="{\"error\":\"unknown session\"}";
                }else{
                    String resp=mcpJsonRpc(new String(req.body,StandardCharsets.UTF_8),mcpPrincipal);
                    if(resp!=null&&!resp.isEmpty()){
                        synchronized(sout){sout.write(("event: message\r\ndata: "+resp+"\r\n\r\n").getBytes(StandardCharsets.UTF_8));sout.flush();}
                    }
                    code=202;body="";
                }
            }else if((path.equals("/mcp")||path.startsWith("/mcp?"))&&parts[0].equalsIgnoreCase("POST")){
                String reqText=new String(req.body,StandardCharsets.UTF_8).trim();
                if(reqText.startsWith("[")){
                    // JSON-RPC batch
                    StringBuilder bb=new StringBuilder("[");boolean bf=true;
                    try{
                        java.util.List<Object> batch=Json.arr(Json.parse(reqText));
                        // Unbounded batch: ~100k tiny calls in 1MB pin a
                        // pool thread and build an unbounded response.
                        if(batch.size()>64)throw new IllegalArgumentException("batch too large");
                        if(batch.isEmpty()){
                            // Empty batch is one Invalid Request, not 202.
                            body="{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"invalid request: empty batch\"}}";
                            bb=null;
                        }else for(Object o:batch){
                        String one=mcpJsonRpc(Json.stringify(o),mcpPrincipal);
                        if(one==null||one.isEmpty())continue;
                        if(!bf)bb.append(',');bf=false;bb.append(one);
                    }}catch(Exception e){bb=new StringBuilder("[{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}");bf=false;}
                    if(bb!=null){
                        body=bf?"":bb.append(']').toString();
                        if(body.isEmpty())code=202;
                    }
                }else{
                    body=mcpJsonRpc(reqText,mcpPrincipal);
                    if(body==null||body.isEmpty()){code=202;body="";}
                    else if(isInitializeRequest(reqText))
                        extraHdr="Mcp-Session-Id: "+java.util.UUID.randomUUID()+"\r\n";
                }
                if(code==200&&accept.contains("text/event-stream")&&!accept.contains("application/json")){
                    byte[] b=("event: message\r\ndata: "+body+"\r\n\r\n").getBytes(StandardCharsets.UTF_8);
                    OutputStream out=s.getOutputStream();
                    out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n"
                        +"Access-Control-Allow-Origin: *\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\n"+extraHdr
                        +"Content-Length: "+b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    out.write(b);out.flush();s.close();return;
                }
            }else if(path.equals("/health")||path.startsWith("/health?")){
                body="{\"ok\":true,\"capturing\":"+state.capturing
                    +",\"records\":"+state.store.records.size()+"}";
            }else if(path.equals("/sessions")||path.startsWith("/sessions?")){
                StringBuilder sb=new StringBuilder("{\"sessions\":[");
                boolean first=true;
                for(Store.SessionInfo si:state.store.listSessions(state.historyDir)){
                    if(!first)sb.append(',');first=false;
                    sb.append("{\"id\":").append(si.id).append(",\"count\":").append(si.count)
                      .append(",\"durationMs\":").append(si.durationMs)
                      .append(",\"starred\":").append(si.starred).append('}');
                }
                body=sb.append("]}").toString();
            }else if(path.startsWith("/records/")){
                long id;try{id=Long.parseLong(path.substring(9).split("[/?]")[0]);}
                catch(Exception e){code=400;body="{\"error\":\"bad id\"}";id=-1;}
                if(code==200){
                Record found=null;
                for(Record r:state.store.records)if(r.id==id)found=r;
                if(found==null){code=404;body="{\"error\":\"not found\"}";}
                else body=recordJson(found,true);
                }
            }else if(path.equals("/records")||path.startsWith("/records?")){
                int limit=50;String q="";
                int qi=path.indexOf('?');
                if(qi>=0)for(String kv:path.substring(qi+1).split("&")){
                    String[] p=kv.split("=",2);
                    if(p[0].equals("limit"))try{limit=Math.max(1,Math.min(500,Integer.parseInt(p[1])));}catch(Exception ignored){}
                    if(p[0].equals("q"))q=Export.urlDecode(p.length>1?p[1]:"");
                }
                // Masking on: free-text search over raw headers/body is
                // a guessing oracle for tokens; ignore q.
                Query.Filter f=new Query.Filter();
                f.text=state.store.settings.maskData?"":q;
                List<Record> rs=Query.apply(new ArrayList<>(state.store.records),f,"ID",true);
                StringBuilder sb=new StringBuilder("{\"records\":[");
                boolean first=true;int n=0;
                for(Record r:rs){
                    if(n++>=limit)break;
                    if(!first)sb.append(',');first=false;
                    sb.append(recordJson(r,false));
                }
                body=sb.append("]}").toString();
            }else{code=404;body="{\"error\":\"unknown path\"}";}
            byte[] b=body.getBytes(StandardCharsets.UTF_8);
            OutputStream out=s.getOutputStream();
            out.write(("HTTP/1.1 "+code+" "+(code==200?"OK":code==202?"Accepted":code==405?"Method Not Allowed":code==415?"Unsupported Media Type":code==404?"Not Found":code==400?"Bad Request":code==429?"Too Many Requests":"Error")
                +"\r\nContent-Type: application/json; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\n"
                +"Access-Control-Expose-Headers: Mcp-Session-Id\r\n"+extraHdr+"Content-Length: "
                +b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.write(b);out.flush();s.close();
        }catch(Exception e){
            try{s.close();}catch(Exception ignored){}
        }finally{active.remove(s);}
    }
    /** HTTP shape gate, run after auth + body read (closing with an
     *  unread body can RST the error response away). Returns 0 to
     *  proceed, else the status to send: non-POST /mcp (PUT/PATCH/
     *  DELETE/GET; stateless, no session to delete) and non-GET
     *  /health are 405, POST /mcp without an application/json
     *  Content-Type is 415, and /records/<id>/<extra> is 404 instead
     *  of silently ignoring the tail segment. OPTIONS preflight is
     *  answered earlier and passes here. */
    static int httpShapeReject(String method,String path,String contentType){
        String m=method==null?"":method.toUpperCase(Locale.ROOT);
        if(m.equals("OPTIONS"))return 0;
        String p=path==null?"/":path;
        int q=p.indexOf('?');
        String bare=q>=0?p.substring(0,q):p;
        if(bare.equals("/mcp")){
            if(!m.equals("POST"))return 405;
            String ct=contentType==null?"":contentType.trim().toLowerCase(Locale.ROOT);
            int semi=ct.indexOf(';');
            if(semi>=0)ct=ct.substring(0,semi).trim();
            return ct.equals("application/json")?0:415;
        }
        if(bare.equals("/health")&&!m.equals("GET"))return 405;
        if(bare.startsWith("/records/")&&bare.substring(9).contains("/"))return 404;
        return 0;
    }
    /** True only for a real initialize request (the old body-substring
     *  check handed out Mcp-Session-Id to any tools/call whose arguments
     *  contained the word). */
    static boolean isInitializeRequest(String reqText){
        try{
            Object v=Json.parse(reqText);
            return v instanceof Map
                &&"initialize".equals(Json.obj(v).get("method"));
        }catch(Exception e){return false;}
    }
    // ---- strict MCP argument typing ----
    // JSON numbers arrive as Double: 1.9 used to truncate via longValue()
    // onto a real record/rule/port, and wrong-typed values ("1", "true")
    // were silently ignored. Every tool arg is now type-checked.
    static boolean isIntegralNumber(Object o){
        if(!(o instanceof Number))return false;
        double d=((Number)o).doubleValue();
        return !Double.isNaN(d)&&!Double.isInfinite(d)
            &&d==Math.floor(d)&&Math.abs(d)<=9007199254740991.0;
    }
    /** Present but not an integral number. */
    static boolean badIntArg(Map<String,Object> args,String name){
        return args.containsKey(name)&&!isIntegralNumber(args.get(name));
    }
    static boolean badStrArg(Map<String,Object> args,String name){
        return args.containsKey(name)&&!(args.get(name) instanceof String);
    }
    static boolean badBoolArg(Map<String,Object> args,String name){
        return args.containsKey(name)&&!(args.get(name) instanceof Boolean);
    }
    static long intArg(Map<String,Object> args,String name,long dflt){
        return isIntegralNumber(args.get(name))
            ?((Number)args.get(name)).longValue():dflt;
    }
    /** Minimal MCP JSON-RPC 2.0 over HTTP POST /mcp (initialize, tools/list, tools/call, ping). */
    String mcpJsonRpc(String reqBody,boolean mcpPrincipal){
        Object parsed;
        try{parsed=Json.parse(reqBody);}catch(Exception e){return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}";}
        // Envelope validation: non-object request, wrong jsonrpc version,
        // non-string method, or an id that is not string/integral/null
        // is Invalid Request (-32600) and must not execute anything.
        if(!(parsed instanceof Map))
            return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"invalid request: not an object\"}}";
        Map<String,Object> root=Json.obj(parsed);
        Object idObj=root.get("id");
        boolean idValid=!root.containsKey("id")||idObj==null
            ||idObj instanceof String||isIntegralNumber(idObj);
        String id=!root.containsKey("id")||idObj==null?"null"
            :idObj instanceof Number
                ?String.valueOf(((Number)idObj).longValue())
                :q(String.valueOf(idObj));
        if(!idValid)
            return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"invalid request: id must be string, integer or null\"}}";
        if(!"2.0".equals(root.get("jsonrpc")))
            return "{\"jsonrpc\":\"2.0\",\"id\":"+id+",\"error\":{\"code\":-32600,\"message\":\"invalid request: jsonrpc must be 2.0\"}}";
        if(!(root.get("method") instanceof String)
                ||((String)root.get("method")).isEmpty())
            return "{\"jsonrpc\":\"2.0\",\"id\":"+id+",\"error\":{\"code\":-32600,\"message\":\"invalid request: method must be a string\"}}";
        String method=(String)root.get("method");
        if(root.containsKey("params")&&root.get("params")!=null
                &&!(root.get("params") instanceof Map))
            return "{\"jsonrpc\":\"2.0\",\"id\":"+id+",\"error\":{\"code\":-32602,\"message\":\"invalid params: params must be an object\"}}";
        Map<String,Object> params=Json.obj(root.get("params"));
        if(params.containsKey("arguments")&&params.get("arguments")!=null
                &&!(params.get("arguments") instanceof Map))
            return "{\"jsonrpc\":\"2.0\",\"id\":"+id+",\"error\":{\"code\":-32602,\"message\":\"invalid params: arguments must be an object\"}}";
        Map<String,Object> args=Json.obj(params.get("arguments"));
        // No id = notification: never reply, and never execute a
        // request method (write tools included) in notification form.
        if(!root.containsKey("id"))return "";
        String result;
        if(method.equals("initialize")){
            // Version negotiation: echo only versions we actually
            // support; anything else gets our latest supported version
            // instead of a verbatim echo of e.g. 2099-99-99.
            Object want=params.get("protocolVersion");
            String ver="2025-06-18";
            if(want instanceof String
                    &&java.util.Arrays.asList("2025-06-18","2025-03-26","2024-11-05")
                        .contains(want))
                ver=(String)want;
            result="{\"protocolVersion\":\""+ver+"\",\"capabilities\":{\"tools\":{\"listChanged\":false}},\"serverInfo\":{\"name\":\"YuCapture\",\"version\":\"0.1.0\"}}";
        }else if(method.equals("ping")){
            result="{}";
        }else if(method.equals("tools/list")){
            // Disabled tools are omitted, not just rejected on call:
            // MCP clients cache this list, so listing a disabled tool
            // made the settings toggle look fake.
            java.util.Set<String> disList=new java.util.HashSet<>();
            for(String d:(state.store.settings.mcpDisabledTools==null?"":state.store.settings.mcpDisabledTools).split(","))
                if(!d.trim().isEmpty())disList.add(d.trim());
            String[][] toolDefs={
                {"status","{\"name\":\"status\",\"description\":\"Capture status, proxy port, apps, cert\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"list_records","{\"name\":\"list_records\",\"description\":\"List records; filters q/method/host/status/type/onlyFailed/limit\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"q\":{\"type\":\"string\"},\"method\":{\"type\":\"string\"},\"host\":{\"type\":\"string\"},\"status\":{\"type\":\"integer\"},\"type\":{\"type\":\"string\"},\"onlyFailed\":{\"type\":\"boolean\"},\"limit\":{\"type\":\"integer\"}}}}"},
                {"get_record","{\"name\":\"get_record\",\"description\":\"Get one record by id\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}},\"required\":[\"id\"]}}"},
                {"health","{\"name\":\"health\",\"description\":\"Capture status\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"export_har","{\"name\":\"export_har\",\"description\":\"Export records as HAR 1.2 text\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\"}}}}"},
                {"list_rules","{\"name\":\"list_rules\",\"description\":\"List rewrite rules\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"get_apps","{\"name\":\"get_apps\",\"description\":\"Selected capture apps\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"cert_status","{\"name\":\"cert_status\",\"description\":\"CA certificate status\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"stats","{\"name\":\"stats\",\"description\":\"Record statistics by status/type/host/app\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"list_favorites","{\"name\":\"list_favorites\",\"description\":\"Favorite records\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\",\"description\":\"Max favorites, newest kept (default 500, max 500)\"}}}}"},
                {"list_collections","{\"name\":\"list_collections\",\"description\":\"API collection items (name/method/url/folder)\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"list_history","{\"name\":\"list_history\",\"description\":\"History sessions\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"proxy_status","{\"name\":\"proxy_status\",\"description\":\"Proxy/capture/cert status\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"generate_code","{\"name\":\"generate_code\",\"description\":\"Generate code for a record: id, lang\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"lang\":{\"type\":\"string\",\"enum\":[\"Shell - cURL\",\"Python - Requests\",\"Python - http.client\",\"JavaScript - Fetch\",\"JavaScript - XHR\",\"JavaScript - jQuery\",\"Node - Fetch\",\"Node - Axios\",\"Node - Native\",\"Node - Request\",\"Node - Unirest\",\"Kotlin - OkHttp\",\"Java - OkHttp\",\"PHP - cURL\",\"PHP - Guzzle\",\"Go - net/http\",\"Rust - reqwest\",\"C# - HttpClient\",\"Swift - URLSession\",\"Ruby - Net::HTTP\",\"Dart - http\"]}},\"required\":[\"id\"]}}"},
                {"start_capture","{\"name\":\"start_capture\",\"description\":\"Start capture (VPN needs prior user authorization)\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"stop_capture","{\"name\":\"stop_capture\",\"description\":\"Stop capture\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"set_apps","{\"name\":\"set_apps\",\"description\":\"Set capture apps: packages[], all, exclude\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"packages\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"all\":{\"type\":\"boolean\"},\"exclude\":{\"type\":\"boolean\"}}}}"},
                {"pause_record","{\"name\":\"pause_record\",\"description\":\"Pause/resume recording\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"paused\":{\"type\":\"boolean\"}}}}"},
                {"clear_records","{\"name\":\"clear_records\",\"description\":\"Clear current records\",\"inputSchema\":{\"type\":\"object\"}}"},
                {"set_rule_enabled","{\"name\":\"set_rule_enabled\",\"description\":\"Enable/disable a rewrite rule\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"enabled\":{\"type\":\"boolean\"}},\"required\":[\"id\",\"enabled\"]}}"},
                {"set_proxy_port","{\"name\":\"set_proxy_port\",\"description\":\"Set proxy port (applies next capture start)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"port\":{\"type\":\"integer\"}},\"required\":[\"port\"]}}"},
                {"resend_record","{\"name\":\"resend_record\",\"description\":\"Resend a record by id, keeps original app, badge resent\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}},\"required\":[\"id\"]}}"},
            };
            StringBuilder tb=new StringBuilder("{\"tools\":[");boolean tf=true;
            for(String[] td:toolDefs){
                if(disList.contains(td[0]))continue;
                if(!tf)tb.append(',');tf=false;tb.append(td[1]);
            }
            result=tb.append("]}").toString();
        }else if(method.equals("tools/call")){
            if(!(params.get("name") instanceof String)
                    ||((String)params.get("name")).isEmpty())
                return "{\"jsonrpc\":\"2.0\",\"id\":"+id+",\"error\":{\"code\":-32602,\"message\":\"invalid params: name must be a string\"}}";
            String tool=(String)params.get("name");
            String text; boolean isError=false;
            java.util.Set<String> writeTools=new java.util.HashSet<>(java.util.Arrays.asList(
                "start_capture","stop_capture","set_apps","pause_record","clear_records",
                "set_rule_enabled","set_proxy_port","resend_record"));
            String dis=state.store.settings.mcpDisabledTools==null?"":state.store.settings.mcpDisabledTools;
            boolean toolDisabled=false;
            for(String d:dis.split(","))if(d.trim().equals(tool))toolDisabled=true;
            if(toolDisabled){
                text="{\"error\":\"tool disabled in YuCapture MCP settings: "+tool+"\"}";isError=true;
            }else if(writeTools.contains(tool)&&!mcpPrincipal){
                text="{\"error\":\"write tools require MCP token\"}";isError=true;
            }else switch(tool){
                case "status": case "health": case "proxy_status": text=statusJson(); break;
                case "stats": text=statsJson(); break;
                case "list_favorites": {
                    // Capped like list_records (was unbounded: up to 5000
                    // favorites in one MCP response). Newest kept, order
                    // stays chronological; total/truncated say what was cut.
                    if(badIntArg(args,"limit")){
                        text="{\"error\":\"limit must be an integer\"}";isError=true;break;}
                    long flim=intArg(args,"limit",500);
                    flim=Math.max(1,Math.min(500,flim));
                    List<Record> favs=state.store.mergedFavorites(state.historyDir);
                    int ftotal=favs.size();
                    if(favs.size()>flim)favs=favs.subList(favs.size()-(int)flim,favs.size());
                    StringBuilder sb=new StringBuilder("{\"records\":[");boolean f=true;
                    for(Record r:favs){if(!f)sb.append(',');f=false;sb.append(recordJson(r,false));}
                    text=sb.append("],\"total\":").append(ftotal)
                        .append(",\"truncated\":").append(ftotal>favs.size()).append('}').toString(); break;
                }
                case "list_collections": {
                    StringBuilder sb=new StringBuilder("{\"items\":[");boolean f=true;
                    for(Store.ApiItem a:state.store.loadApiItems(state.historyDir)){
                        if(!f)sb.append(',');f=false;
                        sb.append("{\"name\":").append(q(a.name)).append(",\"method\":").append(q(a.method))
                          .append(",\"url\":").append(q(Export.maskUrl(a.url,state.store.settings.maskData)))
                          .append(",\"folder\":").append(q(a.folder)).append('}');
                    }
                    text=sb.append("]}").toString(); break;
                }
                case "list_history": {
                    StringBuilder sb=new StringBuilder("{\"sessions\":[");boolean f=true;
                    for(Store.SessionInfo si:state.store.listSessions(state.historyDir)){
                        if(!f)sb.append(',');f=false;
                        sb.append("{\"id\":").append(si.id).append(",\"count\":").append(si.count)
                          .append(",\"durationMs\":").append(si.durationMs).append(",\"starred\":").append(si.starred).append('}');
                    }
                    text=sb.append("]}").toString(); break;
                }
                case "generate_code": {
                    if(!isIntegralNumber(args.get("id"))){
                        text="{\"error\":\"id (integer) required\"}";isError=true;break;}
                    if(badStrArg(args,"lang")){
                        text="{\"error\":\"lang must be a string\"}";isError=true;break;}
                    long rid=intArg(args,"id",0);
                    String lang=Json.str(args.get("lang")); if(lang.isEmpty())lang="Python - Requests";
                    if(!java.util.Arrays.asList(Export.CODE_LANGS).contains(lang)){
                        text="{\"error\":\"unsupported lang: "
                            +lang.replace("\\","").replace("\"","")
                            +" (supported: "+String.join(", ",Export.CODE_LANGS)+")\"}";
                        isError=true;break;}
                    Record found=null; for(Record r:state.store.records)if(r.id==rid)found=r;
                    if(found==null){text="{\"error\":\"not found\"}";isError=true;}
                    // Masking switch applies here too: the two-arg code()
                    // is the user's explicit in-app copy and stays verbatim.
                    else text=Export.code(found,lang,state.store.settings.maskData);
                    break;
                }
                case "resend_record": {
                    if(!isIntegralNumber(args.get("id"))){
                        text="{\"error\":\"id (integer) required\"}";isError=true;break;}
                    long rid=intArg(args,"id",0);
                    Record found=null; for(Record r:state.store.records)if(r.id==rid)found=r;
                    if(found==null){text="{\"error\":\"not found\"}";isError=true;break;}
                    Record send=Sender.send(state.store,found.method,found.url,found.reqHeaders,found.reqBody,
                        (state.capturing&&"VPN".equals(state.mode))?state.vpnProtector:null,state.proxy.senderFactory());
                    send.appName=found.appName;send.appId=found.appId;send.resent=true;
                    text=recordJson(send,false); break;
                }
                case "cert_status": text=certJson(); break;
                case "get_apps": text=appsJson(); break;
                case "list_rules": {
                    StringBuilder sb=new StringBuilder("{\"rules\":[");boolean f=true;
                    for(Rules.Rule r:state.store.rules.rules){
                        if(!f)sb.append(',');f=false;
                        r.normalize();
                        sb.append("{\"id\":").append(r.id).append(",\"name\":").append(q(r.name))
                          .append(",\"type\":").append(q(r.type))
                          .append(",\"enabled\":").append(r.enabled)
                          .append(",\"group\":").append(q(r.group))
                          .append(",\"stage\":").append(q(r.stage))
                          .append(",\"hitCount\":").append(r.hitCount)
                          // match can carry a URL with token=...; mask
                          // like note/body when the switch is on.
                          .append(",\"match\":").append(q(state.store.settings.maskData
                              ?Export.maskBodyText(r.match):r.match)).append('}');
                    }
                    text=sb.append("]}").toString(); break;
                }
                case "export_har": {
                    if(badIntArg(args,"limit")){
                        text="{\"error\":\"limit must be an integer\"}";isError=true;break;}
                    long lim=intArg(args,"limit",200);
                    lim=Math.max(1,Math.min(1000,lim));
                    List<Record> rs=new ArrayList<>(state.store.records);
                    if(rs.size()>lim)rs=rs.subList(rs.size()-(int)lim,rs.size());
                    text=Export.har(rs,state.store.settings.maskData); break;
                }
                case "get_record": {
                    if(!isIntegralNumber(args.get("id"))){
                        text="{\"error\":\"id (integer) required\"}";isError=true;break;}
                    long rid=intArg(args,"id",0);
                    Record found=null;
                    for(Record r:state.store.records)if(r.id==rid)found=r;
                    if(found==null){text="{\"error\":\"not found\"}";isError=true;}
                    else text=recordJson(found,true);
                    break;
                }
                case "list_records": {
                    // Wrong-typed filters used to be silently ignored,
                    // returning the unfiltered list as if filtered.
                    if(badStrArg(args,"q")||badStrArg(args,"method")
                            ||badStrArg(args,"host")||badStrArg(args,"type")
                            ||badIntArg(args,"status")||badIntArg(args,"limit")
                            ||badBoolArg(args,"onlyFailed")){
                        text="{\"error\":\"q/method/host/type must be string, status/limit integer, onlyFailed boolean\"}";
                        isError=true;break;}
                    String qv=Json.str(args.get("q"));
                    long lim=intArg(args,"limit",50);
                    lim=Math.max(1,Math.min(500,lim));
                    Query.Filter f=new Query.Filter();
                    f.text=state.store.settings.maskData?"":qv;
                    if(!Json.str(args.get("method")).isEmpty())f.methods.add(Json.str(args.get("method")).toUpperCase(Locale.ROOT));
                    if(Boolean.TRUE.equals(args.get("onlyFailed")))f.onlyFailed=true;
                    List<Record> rs=Query.apply(new ArrayList<>(state.store.records),f,"ID",true);
                    String hostF=Json.str(args.get("host")).toLowerCase(Locale.ROOT);
                    String typeF=Json.str(args.get("type"));
                    long statusF=intArg(args,"status",-1);
                    StringBuilder sb=new StringBuilder("{\"records\":[");boolean first=true;int n=0;
                    for(Record r:rs){
                        if(!hostF.isEmpty()&&(r.host==null||!r.host.toLowerCase(Locale.ROOT).contains(hostF)))continue;
                        if(statusF>=0&&r.statusCode!=statusF)continue;
                        if(!typeF.isEmpty()&&!typeF.equalsIgnoreCase(r.typeKind()))continue;
                        if(n++>=lim)break;
                        if(!first)sb.append(',');first=false;
                        sb.append(recordJson(r,false));
                    }
                    text=sb.append("]}").toString(); break;
                }
                case "start_capture": {
                    if(state.capturing){text="{\"ok\":true,\"capturing\":true,\"note\":\"already capturing\"}";break;}
                    if("VPN".equals(state.mode)
                            &&android.net.VpnService.prepare(state.ctx)!=null){
                        text="{\"error\":\"VPN not authorized yet: user must start capture once in YuCapture and approve\"}";
                        isError=true;break;
                    }
                    android.content.Intent i=new android.content.Intent(state.ctx,CaptureService.class)
                        .setAction(CaptureService.ACTION_START);
                    if(android.os.Build.VERSION.SDK_INT>=26)state.ctx.startForegroundService(i);
                    else state.ctx.startService(i);
                    text="{\"ok\":true,\"starting\":true,\"mode\":"+q(state.mode)+"}"; break;
                }
                case "stop_capture": {
                    android.content.Intent i=new android.content.Intent(state.ctx,CaptureService.class)
                        .setAction(CaptureService.ACTION_STOP);
                    state.ctx.startService(i);
                    text="{\"ok\":true,\"stopping\":true}"; break;
                }
                case "set_apps": {
                    // Wrong-typed args must not silently clear the app
                    // selection (packages as a string used to wipe it).
                    if((args.containsKey("packages")&&!(args.get("packages") instanceof List))
                            ||(args.containsKey("all")&&!(args.get("all") instanceof Boolean))
                            ||(args.containsKey("exclude")&&!(args.get("exclude") instanceof Boolean))){
                        text="{\"error\":\"packages must be array, all/exclude boolean\"}";isError=true;break;}
                    // Validate every package BEFORE mutating: an all-invalid
                    // list used to clear the selection and still report ok.
                    java.util.List<String> validPkgs=null;
                    if(args.containsKey("packages")){
                        validPkgs=new ArrayList<>();
                        int invalid=0;
                        for(Object o:Json.arr(args.get("packages"))){
                            String pkg=o instanceof String?((String)o).trim():"";
                            if(pkg.matches("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+"))
                                validPkgs.add(pkg);
                            else invalid++;
                        }
                        if(invalid>0){
                            text="{\"error\":\""+invalid
                                +" invalid package name(s); selection unchanged\"}";
                            isError=true;break;}
                    }
                    Store.Settings st=state.store.settings;
                    if(args.containsKey("all")){st.captureAllApps=Boolean.TRUE.equals(args.get("all"));if(st.captureAllApps&&!args.containsKey("packages"))st.selectedApps.clear();}
                    if(args.containsKey("exclude"))st.appsExcludeMode=Boolean.TRUE.equals(args.get("exclude"));
                    if(validPkgs!=null){
                        st.selectedApps.clear();
                        st.selectedApps.addAll(validPkgs);
                        if(!st.selectedApps.isEmpty()&&!args.containsKey("all"))st.captureAllApps=false;
                    }
                    state.saveSettings();
                    text="{\"ok\":true,\"note\":\"applies to next capture start (restart capture to take effect)\",\"apps\":"+appsJson()+"}";
                    break;
                }
                case "pause_record": {
                    Object pv=args.get("paused");
                    if(!(pv instanceof Boolean)){text="{\"error\":\"paused (boolean) required\"}";isError=true;break;}
                    state.store.recordPaused=(Boolean)pv;
                    text="{\"ok\":true,\"paused\":"+state.store.recordPaused+"}"; break;
                }
                case "clear_records":
                    state.store.clear(); text="{\"ok\":true,\"records\":0}"; break;
                case "set_rule_enabled": {
                    if(!isIntegralNumber(args.get("id"))){
                        text="{\"error\":\"id (integer) required\"}";isError=true;break;}
                    long rid=intArg(args,"id",-1);
                    if(!(args.get("enabled") instanceof Boolean)){
                        text="{\"error\":\"enabled (boolean) required\"}";isError=true;break;}
                    boolean en=(Boolean)args.get("enabled");
                    Rules.Rule found=null;
                    for(Rules.Rule r:state.store.rules.rules)if(r.id==rid)found=r;
                    if(found==null){text="{\"error\":\"rule not found\"}";isError=true;}
                    else{found.enabled=en;state.store.rules.save(state.historyDir);
                        text="{\"ok\":true,\"id\":"+rid+",\"enabled\":"+en+"}";}
                    break;
                }
                case "set_proxy_port": {
                    if(!isIntegralNumber(args.get("port"))){
                        text="{\"error\":\"port (integer) required\"}";isError=true;break;}
                    long port=intArg(args,"port",0);
                    if(port<1024||port>65535){text="{\"error\":\"port must be 1024-65535\"}";isError=true;}
                    else{state.store.settings.proxyPort=(int)port;state.saveSettings();
                        text="{\"ok\":true,\"proxyPort\":"+port+",\"note\":\"applies next capture start\"}";}
                    break;
                }
                default:
                    logCall(tool,false);
                    return "{\"jsonrpc\":\"2.0\",\"id\":"+id+",\"error\":{\"code\":-32602,\"message\":\"unknown tool\"}}";
            }
            logCall(tool,!isError);
            result="{\"content\":[{\"type\":\"text\",\"text\":"+q(text)+"}]"
                +(isError?",\"isError\":true":"")+"}";
        }else if(method.startsWith("notifications/")){
            return ""; // notification: HTTP 202, no body
        }else{
            return "{\"jsonrpc\":\"2.0\",\"id\":"+id+",\"error\":{\"code\":-32601,\"message\":\"method not found\"}}";
        }
        return "{\"jsonrpc\":\"2.0\",\"id\":"+id+",\"result\":"+result+"}";
    }
    String statsJson(){
        java.util.Map<String,Integer> byStatus=new java.util.TreeMap<>(),byType=new java.util.TreeMap<>(),byHost=new java.util.HashMap<>(),byApp=new java.util.HashMap<>();
        long req=0,resp=0;int fav=0,failed=0;
        for(Record r:state.store.records){
            byStatus.merge(String.valueOf(r.statusCode),1,Integer::sum);
            byType.merge(r.typeKind(),1,Integer::sum);
            if(r.host!=null&&!r.host.isEmpty())byHost.merge(r.host,1,Integer::sum);
            if(r.appName!=null&&!r.appName.isEmpty())byApp.merge(r.appName,1,Integer::sum);
            req+=r.reqRawSize;resp+=r.respRawSize;if(r.favorite)fav++;
            if(r.statusCode>=400||"失败".equals(r.state))failed++;
        }
        java.util.function.Function<java.util.Map<String,Integer>,String> mj=m->{
            StringBuilder sb=new StringBuilder("{");boolean f=true;
            java.util.List<java.util.Map.Entry<String,Integer>> es=new java.util.ArrayList<>(m.entrySet());
            es.sort((a,b)->b.getValue()-a.getValue());
            for(java.util.Map.Entry<String,Integer> e:es){if(!f)sb.append(',');f=false;sb.append(q(e.getKey())).append(':').append(e.getValue());}
            return sb.append('}').toString();
        };
        return "{\"total\":"+state.store.records.size()+",\"favorites\":"+fav+",\"failed\":"+failed
            +",\"reqBytes\":"+req+",\"respBytes\":"+resp
            +",\"byStatus\":"+mj.apply(byStatus)+",\"byType\":"+mj.apply(byType)
            +",\"byHost\":"+mj.apply(byHost)+",\"byApp\":"+mj.apply(byApp)+"}";
    }
    String statusJson(){
        Store.Settings st=state.store.settings;
        return "{\"ok\":true,\"capturing\":"+state.capturing
            +",\"paused\":"+state.store.recordPaused
            +",\"mode\":"+q(state.mode)
            +",\"records\":"+state.store.records.size()
            +",\"proxyPort\":"+st.proxyPort
            +",\"boundPort\":"+state.proxy.boundPort
            +",\"mcpPort\":"+port
            +",\"decrypt\":"+st.decrypt
            +",\"apps\":"+appsJson()
            +",\"cert\":"+certJson()+"}";
    }
    String appsJson(){
        Store.Settings st=state.store.settings;
        StringBuilder sb=new StringBuilder("{\"all\":").append(st.captureAllApps)
            .append(",\"exclude\":").append(st.appsExcludeMode).append(",\"packages\":[");
        boolean f=true;
        for(String pkg:new java.util.TreeSet<>(st.selectedApps)){
            if(!f)sb.append(',');f=false;sb.append(q(pkg));
        }
        return sb.append("]}").toString();
    }
    String certJson(){
        boolean sys=false;String fp="";
        try{sys=RootMode.systemCertInstalled(state);}catch(Exception ignored){}
        try{state.ensureCa();
            byte[] der=state.ca.certDer();
            byte[] d=java.security.MessageDigest.getInstance("SHA-256").digest(der);
            StringBuilder sb=new StringBuilder();
            for(byte b:d)sb.append(String.format(Locale.ROOT,"%02x",b));
            fp=sb.toString();
        }catch(Exception ignored){}
        return "{\"systemInstalled\":"+sys+",\"sha256\":"+q(fp)+"}";
    }
    static String strField(String json,String name){
        java.util.regex.Matcher m=java.util.regex.Pattern.compile("\""+name+"\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").matcher(json);
        if(!m.find())return "";
        return m.group(1).replace("\\\"","\"").replace("\\\\","\\");
    }
    static String rawField(String json,String name){
        java.util.regex.Matcher m=java.util.regex.Pattern.compile("\""+name+"\"\\s*:\\s*([0-9]+|\"[^\"]*\")").matcher(json);
        return m.find()?m.group(1):"";
    }
    static long longField(String json,String name){
        java.util.regex.Matcher m=java.util.regex.Pattern.compile("\""+name+"\"\\s*:\\s*([0-9]+)").matcher(json);
        try{return m.find()?Long.parseLong(m.group(1)):0;}catch(Exception e){return 0;}
    }
    String recordJson(Record r,boolean detail){
        StringBuilder sb=new StringBuilder("{");
        sb.append("\"id\":").append(r.id)
          .append(",\"method\":").append(q(r.method))
          .append(",\"url\":").append(q(Export.maskUrl(r.url,state.store.settings.maskData)))
          .append(",\"host\":").append(q(r.host))
          .append(",\"status\":").append(r.statusCode)
          .append(",\"state\":").append(q(r.state))
          // note embeds redirect/MapRemote target URLs (query tokens)
          // and script logs; mask free text like bodies when on.
          .append(",\"note\":").append(q(state.store.settings.maskData
              ?Export.maskBodyText(r.note==null?"":r.note):r.note))
          .append(",\"app\":").append(q(r.appName))
          .append(",\"appId\":").append(q(r.appId))
          .append(",\"protocol\":").append(q(r.protocol))
          .append(",\"type\":").append(q(r.typeKind()))
          .append(",\"contentType\":").append(q(r.contentType()))
          .append(",\"favorite\":").append(r.favorite)
          .append(",\"resent\":").append(r.resent)
          .append(",\"read\":").append(r.read)
          .append(",\"reqStart\":").append(r.reqStart)
          .append(",\"respEnd\":").append(r.respEnd)
          .append(",\"reqBodyBytes\":").append(r.reqBody==null?0:r.reqBody.length)
          .append(",\"respBodyBytes\":").append(r.respBody==null?0:r.respBody.length)
          .append(",\"reqBodyTruncated\":").append(r.reqBodyTruncated)
          .append(",\"respBodyTruncated\":").append(r.respBodyTruncated)
          .append(",\"rewriteHits\":").append(q(r.rewriteHits))
          .append(",\"durationMs\":").append(r.durationMs())
          .append(",\"reqSize\":").append(r.reqRawSize)
          .append(",\"respSize\":").append(r.respRawSize);
        if(detail){
            sb.append(",\"reqHeaders\":").append(headersJson(r.reqHeaders))
              .append(",\"respHeaders\":").append(headersJson(r.respHeaders))
              .append(",\"reqBody\":").append(q(bodyText(r.reqBody)))
              .append(",\"respBody\":").append(q(bodyText(r.respBody)));
        }
        return sb.append('}').toString();
    }
    String headersJson(List<String[]> hs){
        StringBuilder sb=new StringBuilder("[");
        boolean first=true;
        if(hs!=null)for(String[] h:hs){
            if(h==null||h.length==0||h[0]==null||h[0].isEmpty())continue;
            if(!first)sb.append(',');first=false;
            String v=Export.maskHeaderValue(h[0],h.length>1?h[1]:null,state.store.settings.maskData);
            sb.append("{\"name\":").append(q(h[0])).append(",\"value\":").append(q(v)).append('}');
        }
        return sb.append(']').toString();
    }
    String bodyText(byte[] b){
        // Truncate bytes before decoding/base64 (Export.bodyTextPreview):
        // an 8MB body was fully decoded/encoded to keep 20000 chars.
        return Export.bodyTextPreview(b,state.store.settings.maskData);
    }
    static String q(String s){
        if(s==null)s="";
        StringBuilder sb=new StringBuilder("\"");
        char[] cs=s.toCharArray();
        for(int i=0;i<cs.length;i++){
            char c=cs[i];
            // Lone surrogate written raw becomes U+FFFD on the wire/file.
            if((Character.isHighSurrogate(c)&&(i+1>=cs.length||!Character.isLowSurrogate(cs[i+1])))
                ||(Character.isLowSurrogate(c)&&(i==0||!Character.isHighSurrogate(cs[i-1])))){
                sb.append(String.format("\\u%04x",(int)c));continue;
            }
            switch(c){
                case '"':sb.append("\\\"");break;
                case '\\':sb.append("\\\\");break;
                case '\n':sb.append("\\n");break;
                case '\r':sb.append("\\r");break;
                case '\t':sb.append("\\t");break;
                default:if(c<0x20)sb.append(String.format("\\u%04x",(int)c));else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
