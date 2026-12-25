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
    void logCall(String tool,boolean ok){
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
        if(snapToken.isEmpty()){
            // Default-on auth: loopback is readable by any local app.
            byte[] rb=new byte[18];new java.security.SecureRandom().nextBytes(rb);
            StringBuilder tb=new StringBuilder();
            for(byte b:rb)tb.append(String.format(Locale.ROOT,"%02x",b));
            snapToken=tb.toString();
            state.store.settings.mcpToken=snapToken;
            try{state.saveSettings();}catch(Exception ignored){}
        }
        if(snapLan&&snapToken.isEmpty())throw new IOException("LAN MCP requires token");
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
        server.bind(new InetSocketAddress(bind,p));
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
    public synchronized void stop(){
        running=false;
        try{if(server!=null)server.close();}catch(IOException ignored){}
        server=null;port=0;
        for(Socket s:new java.util.ArrayList<>(active)){
            try{s.close();}catch(Exception ignored){}
        }
        active.clear();
        McpService.stop(state.ctx);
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
                    +"Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n"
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
            if(snapLan&&(token==null||token.isEmpty())&&!loopback){
                byte[] b="{\"error\":\"LAN access requires a token; set one in MCP page\"}".getBytes(StandardCharsets.UTF_8);
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: "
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
            req=Http.readBody(req,in,false,null,s.getOutputStream(),0);
            if(req.body!=null&&req.body.length>1024*1024){
                byte[] b="{\"error\":\"request too large\"}".getBytes(StandardCharsets.UTF_8);
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: "
                    +b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                out.write(b);out.flush();s.close();return;
            }
            String body="";int code=200;String extraHdr="";
            boolean mcpPrincipal=(token!=null&&!token.isEmpty()&&(auth.equals("Bearer "+token)||queryMcpOk));
            String accept=req.header("Accept")==null?"":req.header("Accept");
            if((path.equals("/sse")||path.startsWith("/sse?"))&&parts[0].equalsIgnoreCase("GET")){
                // Legacy SSE transport: endpoint event, then POST /messages?sessionId=
                String sid=java.util.UUID.randomUUID().toString();
                OutputStream out=s.getOutputStream();
                out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n"
                    +"Access-Control-Allow-Origin: *\r\nConnection: keep-alive\r\n\r\n"
                    +"event: endpoint\r\ndata: /messages?sessionId="+sid
                    +(mcpPrincipal?"&token="+token:"")+"\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
                sseSessions.put(sid,out);
                s.setSoTimeout(0);
                try{while(running){Thread.sleep(15000);
                    synchronized(out){out.write(": ping\r\n\r\n".getBytes(StandardCharsets.UTF_8));out.flush();}
                }}catch(Exception e){}finally{sseSessions.remove(sid);try{s.close();}catch(Exception ignored){}}
                return;
            }else if((path.equals("/messages")||path.startsWith("/messages?"))&&parts[0].equalsIgnoreCase("POST")){
                String sid="";int qi3=path.indexOf('?');
                if(qi3>=0)for(String kv:path.substring(qi3+1).split("&")){
                    String[] pp=kv.split("=",2);if(pp[0].equals("sessionId")&&pp.length>1)sid=pp[1];}
                String resp=mcpJsonRpc(new String(req.body,StandardCharsets.UTF_8),mcpPrincipal);
                OutputStream sout=sseSessions.get(sid);
                if(sout!=null&&resp!=null&&!resp.isEmpty()){
                    synchronized(sout){sout.write(("event: message\r\ndata: "+resp+"\r\n\r\n").getBytes(StandardCharsets.UTF_8));sout.flush();}
                }
                code=202;body="";
            }else if((path.equals("/mcp")||path.startsWith("/mcp?"))&&parts[0].equalsIgnoreCase("GET")){
                code=405;body="{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"SSE stream not offered; use POST /mcp or GET /sse\"}}";
                extraHdr="Allow: POST, DELETE, OPTIONS\r\n";
            }else if((path.equals("/mcp")||path.startsWith("/mcp?"))&&parts[0].equalsIgnoreCase("DELETE")){
                code=200;body="{}";
            }else if((path.equals("/mcp")||path.startsWith("/mcp?"))&&parts[0].equalsIgnoreCase("POST")){
                String reqText=new String(req.body,StandardCharsets.UTF_8).trim();
                if(reqText.startsWith("[")){
                    // JSON-RPC batch
                    StringBuilder bb=new StringBuilder("[");boolean bf=true;
                    try{for(Object o:Json.arr(Json.parse(reqText))){
                        String one=mcpJsonRpc(Json.stringify(o),mcpPrincipal);
                        if(one==null||one.isEmpty())continue;
                        if(!bf)bb.append(',');bf=false;bb.append(one);
                    }}catch(Exception e){bb=new StringBuilder("[{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}");bf=false;}
                    body=bf?"":bb.append(']').toString();
                    if(body.isEmpty())code=202;
                }else{
                    body=mcpJsonRpc(reqText,mcpPrincipal);
                    if(body==null||body.isEmpty()){code=202;body="";}
                    else if(reqText.contains("\"initialize\""))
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
            out.write(("HTTP/1.1 "+code+" "+(code==200?"OK":code==202?"Accepted":code==405?"Method Not Allowed":code==404?"Not Found":code==400?"Bad Request":"Error")
                +"\r\nContent-Type: application/json; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\n"
                +"Access-Control-Expose-Headers: Mcp-Session-Id\r\n"+extraHdr+"Content-Length: "
                +b.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.write(b);out.flush();s.close();
        }catch(Exception e){
            try{s.close();}catch(Exception ignored){}
        }finally{active.remove(s);}
    }
    /** Minimal MCP JSON-RPC 2.0 over HTTP POST /mcp (initialize, tools/list, tools/call, ping). */
    String mcpJsonRpc(String reqBody,boolean mcpPrincipal){
        Map<String,Object> root;
        try{root=Json.obj(Json.parse(reqBody));}catch(Exception e){return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}";}
        String method=Json.str(root.get("method"));
        Object idObj=root.get("id");
        String id=idObj==null?"null":idObj instanceof Number
            ?String.valueOf(((Number)idObj).longValue()):q(String.valueOf(idObj));
        Map<String,Object> params=Json.obj(root.get("params"));
        Map<String,Object> args=Json.obj(params.get("arguments"));
        String result;
        if(method.equals("initialize")){
            String want=Json.str(params.get("protocolVersion"));
            String ver=("2025-06-18".equals(want)||"2025-03-26".equals(want)||"2024-11-05".equals(want))?want:"2025-03-26";
            result="{\"protocolVersion\":\""+ver+"\",\"capabilities\":{\"tools\":{\"listChanged\":false}},\"serverInfo\":{\"name\":\"YuCapture\",\"version\":\"0.1.0\"}}";
        }else if(method.equals("ping")){
            result="{}";
        }else if(method.equals("tools/list")){
            String readTools="{\"name\":\"status\",\"description\":\"Capture status, proxy port, apps, cert\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"list_records\",\"description\":\"List records; filters q/method/host/status/type/onlyFailed/limit\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"q\":{\"type\":\"string\"},\"method\":{\"type\":\"string\"},\"host\":{\"type\":\"string\"},\"status\":{\"type\":\"integer\"},\"type\":{\"type\":\"string\"},\"onlyFailed\":{\"type\":\"boolean\"},\"limit\":{\"type\":\"integer\"}}}}"
                +",{\"name\":\"get_record\",\"description\":\"Get one record by id\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}},\"required\":[\"id\"]}}"
                +",{\"name\":\"health\",\"description\":\"Capture status\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"export_har\",\"description\":\"Export records as HAR 1.2 text\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\"}}}}"
                +",{\"name\":\"list_rules\",\"description\":\"List rewrite rules\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"get_apps\",\"description\":\"Selected capture apps\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"cert_status\",\"description\":\"CA certificate status\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"stats\",\"description\":\"Record statistics by status/type/host/app\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"list_favorites\",\"description\":\"Favorite records\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"list_collections\",\"description\":\"API collection items (name/method/url/folder)\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"list_history\",\"description\":\"History sessions\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"proxy_status\",\"description\":\"Proxy/capture/cert status\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"generate_code\",\"description\":\"Generate code for a record: id, lang\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"lang\":{\"type\":\"string\"}},\"required\":[\"id\"]}}";
            String writeTools=",{\"name\":\"start_capture\",\"description\":\"Start capture (VPN needs prior user authorization)\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"stop_capture\",\"description\":\"Stop capture\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"set_apps\",\"description\":\"Set capture apps: packages[], all, exclude\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"packages\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"all\":{\"type\":\"boolean\"},\"exclude\":{\"type\":\"boolean\"}}}}"
                +",{\"name\":\"pause_record\",\"description\":\"Pause/resume recording\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"paused\":{\"type\":\"boolean\"}}}}"
                +",{\"name\":\"clear_records\",\"description\":\"Clear current records\",\"inputSchema\":{\"type\":\"object\"}}"
                +",{\"name\":\"set_rule_enabled\",\"description\":\"Enable/disable a rewrite rule\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"enabled\":{\"type\":\"boolean\"}},\"required\":[\"id\",\"enabled\"]}}"
                +",{\"name\":\"set_proxy_port\",\"description\":\"Set proxy port (applies next capture start)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"port\":{\"type\":\"integer\"}},\"required\":[\"port\"]}}"
                +",{\"name\":\"resend_record\",\"description\":\"Resend a record by id, keeps original app, badge resent\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}},\"required\":[\"id\"]}}";
            result="{\"tools\":["+readTools+writeTools+"]}";
        }else if(method.equals("tools/call")){
            String tool=Json.str(params.get("name"));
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
                    StringBuilder sb=new StringBuilder("{\"records\":[");boolean f=true;
                    for(Record r:state.store.records)if(r.favorite){if(!f)sb.append(',');f=false;sb.append(recordJson(r,false));}
                    text=sb.append("]}").toString(); break;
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
                    long rid=args.get("id") instanceof Number?((Number)args.get("id")).longValue():0;
                    String lang=Json.str(args.get("lang")); if(lang.isEmpty())lang="Python - Requests";
                    Record found=null; for(Record r:state.store.records)if(r.id==rid)found=r;
                    if(found==null){text="{\"error\":\"not found\"}";isError=true;}
                    else text=Export.code(found,lang);
                    break;
                }
                case "resend_record": {
                    long rid=args.get("id") instanceof Number?((Number)args.get("id")).longValue():0;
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
                          .append(",\"match\":").append(q(r.match)).append('}');
                    }
                    text=sb.append("]}").toString(); break;
                }
                case "export_har": {
                    long lim=args.get("limit") instanceof Number?((Number)args.get("limit")).longValue():200;
                    lim=Math.max(1,Math.min(1000,lim));
                    List<Record> rs=new ArrayList<>(state.store.records);
                    if(rs.size()>lim)rs=rs.subList(rs.size()-(int)lim,rs.size());
                    text=Export.har(rs,state.store.settings.maskData); break;
                }
                case "get_record": {
                    long rid=args.get("id") instanceof Number?((Number)args.get("id")).longValue():0;
                    Record found=null;
                    for(Record r:state.store.records)if(r.id==rid)found=r;
                    if(found==null){text="{\"error\":\"not found\"}";isError=true;}
                    else text=recordJson(found,true);
                    break;
                }
                case "list_records": {
                    String qv=Json.str(args.get("q"));
                    long lim=args.get("limit") instanceof Number?((Number)args.get("limit")).longValue():50;
                    lim=Math.max(1,Math.min(500,lim));
                    Query.Filter f=new Query.Filter();
                    f.text=state.store.settings.maskData?"":qv;
                    if(!Json.str(args.get("method")).isEmpty())f.methods.add(Json.str(args.get("method")).toUpperCase(Locale.ROOT));
                    if(Boolean.TRUE.equals(args.get("onlyFailed")))f.onlyFailed=true;
                    List<Record> rs=Query.apply(new ArrayList<>(state.store.records),f,"ID",true);
                    String hostF=Json.str(args.get("host")).toLowerCase(Locale.ROOT);
                    String typeF=Json.str(args.get("type"));
                    long statusF=args.get("status") instanceof Number?((Number)args.get("status")).longValue():-1;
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
                    Store.Settings st=state.store.settings;
                    if(args.containsKey("all")){st.captureAllApps=Boolean.TRUE.equals(args.get("all"));if(st.captureAllApps&&!args.containsKey("packages"))st.selectedApps.clear();}
                    if(args.containsKey("exclude"))st.appsExcludeMode=Boolean.TRUE.equals(args.get("exclude"));
                    if(args.containsKey("packages")){
                        st.selectedApps.clear();
                        for(Object o:Json.arr(args.get("packages"))){
                            String pkg=Json.str(o).trim();
                            if(pkg.matches("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+"))
                                st.selectedApps.add(pkg);
                        }
                        if(!st.selectedApps.isEmpty()&&!args.containsKey("all"))st.captureAllApps=false;
                    }
                    state.saveSettings();
                    text="{\"ok\":true,\"note\":\"applies to next capture start (restart capture to take effect)\",\"apps\":"+appsJson()+"}";
                    break;
                }
                case "pause_record": {
                    Object pv=args.get("paused");
                    state.store.recordPaused=!(pv instanceof Boolean)||(Boolean)pv;
                    text="{\"ok\":true,\"paused\":"+state.store.recordPaused+"}"; break;
                }
                case "clear_records":
                    state.store.clear(); text="{\"ok\":true,\"records\":0}"; break;
                case "set_rule_enabled": {
                    long rid=args.get("id") instanceof Number?((Number)args.get("id")).longValue():-1;
                    boolean en=Boolean.TRUE.equals(args.get("enabled"));
                    Rules.Rule found=null;
                    for(Rules.Rule r:state.store.rules.rules)if(r.id==rid)found=r;
                    if(found==null){text="{\"error\":\"rule not found\"}";isError=true;}
                    else{found.enabled=en;state.store.rules.save(state.historyDir);
                        text="{\"ok\":true,\"id\":"+rid+",\"enabled\":"+en+"}";}
                    break;
                }
                case "set_proxy_port": {
                    long port=args.get("port") instanceof Number?((Number)args.get("port")).longValue():0;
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
          .append(",\"note\":").append(q(r.note))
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
        for(String[] h:hs){
            if(!first)sb.append(',');first=false;
            String v=Export.maskHeaderValue(h[0],h[1],state.store.settings.maskData);
            sb.append("{\"name\":").append(q(h[0])).append(",\"value\":").append(q(v)).append('}');
        }
        return sb.append(']').toString();
    }
    String trunc(String s){return s.length()>20000?s.substring(0,20000)+"\n[truncated: showing 20000 of "+s.length()+" chars]":s;}
    String bodyText(byte[] b){
        if(b==null||b.length==0)return "";
        for(int i=0;i<Math.min(b.length,4096);i++)
            if(b[i]==0)return "[binary "+b.length+" bytes, base64] "
                +trunc(java.util.Base64.getEncoder().encodeToString(b));
        String t=new String(b,StandardCharsets.UTF_8);
        return trunc(state.store.settings.maskData?Export.maskBodyText(t):t);
    }
    static String q(String s){
        if(s==null)s="";
        StringBuilder sb=new StringBuilder("\"");
        for(char c:s.toCharArray()){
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
