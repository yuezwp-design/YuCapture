
package com.yuez.yucapture.core;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.net.ssl.*;
/** Direct request sender for resend / API compose. Records into store. */
public final class Sender {
    private Sender(){}
    public interface Protector{boolean protect(Socket s);}
    /** Percent-encode spaces/non-ASCII in path+query (pasted URLs with
     *  Chinese paths or spaces threw in URI.create); authority is left
     *  for IDN conversion in hostOf. */
    static String normalizeUrl(String url){
        int auth=url.indexOf("://");
        int pathStart=auth>=0?url.indexOf('/',auth+3):-1;
        int q=url.indexOf('?');
        int cut=pathStart>=0?pathStart:(q>=0?q:url.length());
        StringBuilder sb=new StringBuilder(url.substring(0,cut));
        for(int i=cut;i<url.length();){
            int cp=url.codePointAt(i);i+=Character.charCount(cp);
            if(cp==' '){sb.append("%20");}
            else if(cp<0x20||cp==0x7f||"\\<>\"{}\\|^`".indexOf(cp)>=0){
                // Pasted URLs with backslashes/braces/controls threw in
                // URI.create; percent-encode instead of failing the send.
                sb.append('%').append(String.format("%02X",cp));
            }
            else if(cp>127){
                for(byte b:new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8))
                    sb.append('%').append(String.format("%02X",b&0xff));
            }else sb.append((char)cp);
        }
        return sb.toString();
    }
    /** URI.getHost() is null for IDN/underscore hosts; fall back to the
     *  raw authority and punycode it. */
    static String hostOf(URI uri){
        String h=uri.getHost();
        if(h!=null&&!h.isEmpty())return h;
        String auth=uri.getRawAuthority();
        if(auth==null)return "";
        int at=auth.lastIndexOf('@');
        if(at>=0)auth=auth.substring(at+1);
        if(auth.startsWith("[")){
            int close=auth.indexOf(']');
            return close>0?auth.substring(1,close):"";
        }
        int colon=auth.lastIndexOf(':');
        if(colon>0)auth=auth.substring(0,colon);
        try{return java.net.IDN.toASCII(auth);}
        catch(Exception e){return auth;}
    }
    public static Record send(Store store,String method,String url,List<String[]> headers,byte[] body,Protector protector){
        return send(store,method,url,headers,body,protector,null);
    }
    public static Record send(Store store,String method,String url,List<String[]> headers,byte[] body,Protector protector,SSLSocketFactory sslFactory){
        return send(store,method,url,headers,body,protector,sslFactory,false);
    }
    public static Record send(Store store,String method,String url,List<String[]> headers,byte[] body,Protector protector,SSLSocketFactory sslFactory,boolean useUpstream){
        return send(store,method,url,headers,body,protector,sslFactory,useUpstream,false);
    }
    public static Record send(Store store,String method,String url,List<String[]> headers,byte[] body,Protector protector,SSLSocketFactory sslFactory,boolean useUpstream,boolean forceHttp11){
        Record r=store.newRecord();
        r.method=(method==null||method.trim().isEmpty()?"GET":method.trim()).toUpperCase(Locale.ROOT);
        r.url=url==null?"":url; r.protocol="HTTP/1.1";
        if(headers==null)headers=new ArrayList<>();
        // Explicit user send: always recorded, even while recording is
        // paused or the host is on the 永不记录名单.
        r.proxyProtocol="直连发送";
        r.reqHeaders=new ArrayList<>(); for(String[] h:headers) if(h!=null&&h.length>0) r.reqHeaders.add(new String[]{h[0],h.length>1&&h[1]!=null?h[1]:""}); r.reqBody=body==null?new byte[0]:body.clone();
        r.reqStart=System.currentTimeMillis();
        store.add(r);
        Socket sockRef=null;
        // vc832 batch5: streaming capture (editor SSE/gRPC direct send
        // used to buffer to END_STREAM / socket timeout and lose it all)
        final ByteArrayOutputStream streamCap=new ByteArrayOutputStream();
        final long[] streamLastNotify={0};
        final boolean[] streamIsSse={false};
        try{
            if(!r.method.matches("[A-Z][A-Z0-9_-]{0,19}"))
                throw new IOException("方法不合法: "+r.method);
            if(url==null||url.trim().isEmpty())throw new IOException("URL为空");
            URI uri=URI.create(normalizeUrl(url.trim()));
            String scheme=uri.getScheme()==null?"http":uri.getScheme().toLowerCase(Locale.ROOT);
            if(!scheme.equals("http")&&!scheme.equals("https"))throw new IOException("不支持的协议: "+scheme);
            String host=hostOf(uri);
            if(host.isEmpty())throw new IOException("URL缺少主机名");
            r.scheme=scheme; r.host=host;
            // ":abc"/":0" authorities parse with getPort()=-1/0 and
            // silently fell back to the default port, sending to a
            // different endpoint than the URL named.
            String rawAuth=uri.getRawAuthority();
            if(rawAuth!=null){
                String a2=rawAuth.substring(rawAuth.lastIndexOf('@')+1);
                int pc=a2.startsWith("[")?a2.indexOf(']')+1:a2.lastIndexOf(':');
                if(pc>0&&pc<a2.length()&&a2.charAt(pc)==':'){
                    String ps=a2.substring(pc+1);
                    if(!ps.matches("[0-9]{1,5}")||Integer.parseInt(ps)<1)
                        throw new IOException("端口无效: "+ps);
                }
            }
            int port=uri.getPort()>0?uri.getPort():(scheme.equals("https")?443:80);
            if(port<1||port>65535)throw new IOException("端口无效: "+port);
            String path=uri.getRawPath()==null||uri.getRawPath().isEmpty()?"/":uri.getRawPath();
            if(uri.getRawQuery()!=null)path+="?"+uri.getRawQuery();
            Socket raw=new Socket(); sockRef=raw;
            if(protector!=null&&!protector.protect(raw))
                throw new IOException("protect failed");
            if(useUpstream){
                Store.Settings st=store.settings;
                // Same fail-closed validation as the capture path:
                // empty host / bad port / non-exact type (lowercase
                // "socks5" included) error instead of silently
                // switching protocol or dialing direct (batchF H2).
                String cfgErr=Proxy.upstreamConfigError(st);
                if(cfgErr!=null)throw new IOException(cfgErr);
                raw.connect(new InetSocketAddress(st.upstreamHost.trim(),st.upstreamPort),15000);
                raw.setSoTimeout(30000);
                if("SOCKS5".equals(st.upstreamType))
                    Proxy.socks5Handshake(st,raw,r.host,port);
                else if("HTTP CONNECT".equals(st.upstreamType)
                        ||"HTTP".equals(st.upstreamType))
                    Proxy.httpConnectHandshake(st,raw,r.host,port);
                else throw new IOException("二级代理类型无效: "+st.upstreamType);
                r.proxyProtocol="二级代理 "+st.upstreamType+" "
                    +st.upstreamHost.trim()+":"+st.upstreamPort;
            }else{
                raw.connect(new InetSocketAddress(r.host,port),15000);
                raw.setSoTimeout(30000);
            }
            Socket s=raw;
            if(scheme.equals("https")){
                SSLSocketFactory sf=sslFactory!=null?sslFactory:(SSLSocketFactory)SSLSocketFactory.getDefault();
                SSLSocket st=(SSLSocket)sf.createSocket(raw,r.host,port,true);
                SSLParameters p=st.getSSLParameters();
                if(!Proxy.isIpLiteral(r.host))
                    p.setServerNames(Collections.singletonList(new SNIHostName(r.host)));
                p.setEndpointIdentificationAlgorithm("HTTPS"); // IP: iPAddress SAN
                try{p.setApplicationProtocols(forceHttp11
                        ?new String[]{"http/1.1"}
                        :new String[]{"h2","http/1.1"});}catch(Throwable ignored){}
                st.setSSLParameters(p); st.startHandshake(); s=st;
                try{r.tlsAlpn=st.getApplicationProtocol()==null?"":st.getApplicationProtocol();}catch(Throwable ignored){}
                r.tlsVersion=st.getSession().getProtocol(); r.tlsCipher=st.getSession().getCipherSuite(); r.tlsSni=r.host;
            }
            r.serverAddr=String.valueOf(s.getRemoteSocketAddress());
            List<String[]> hs=new ArrayList<>();
            boolean hasHost=false;
            for(String[] h:headers){
                if(h==null||h.length==0||h[0]==null)continue; // malformed saved header: skip, not NPE the whole send
                String hv=h.length>1&&h[1]!=null?h[1]:"";
                // Drop framing/hop-by-hop + duplicate Host: user-supplied
                // TE/CL/Host duplicates are request-smuggling vectors.
                if(h[0].equalsIgnoreCase("host")){
                    if(hasHost)continue;
                    // A saved Host with spaces/slashes/@ would emit a
                    // malformed authority for a different vhost than
                    // the socket target; fall back to the URL host.
                    String hv0=hv.trim();
                    if(hv0.isEmpty()||hv0.indexOf(' ')>=0||hv0.indexOf('/')>=0
                            ||hv0.indexOf('@')>=0||hv0.indexOf('\t')>=0)
                        continue;
                    hasHost=true;
                }
                if(!h[0].equalsIgnoreCase("content-length")&&!h[0].equalsIgnoreCase("connection")
                        &&!h[0].equalsIgnoreCase("expect")
                        &&!h[0].equalsIgnoreCase("transfer-encoding")
                        &&!h[0].equalsIgnoreCase("proxy-authorization")
                        &&!h[0].equalsIgnoreCase("proxy-connection"))
                    {String sn=Http.sanitizeName(h[0]);if(sn!=null){String sv=Http.sanitizeLine(hv);
                        // No Brotli/Zstd decoder: never advertise br/zstd, else
                        // servers reply unreadable binary (saved drafts carry br).
                        if(sn.equalsIgnoreCase("accept-encoding")){
                            StringBuilder ae=new StringBuilder();
                            for(String tok:sv.split(",")){String t=tok.trim().toLowerCase(java.util.Locale.ROOT);
                                String coding=t.split(";",2)[0].trim();
                                if(coding.equals("br")||coding.equals("zstd"))continue;
                                if(ae.length()>0)ae.append(", ");ae.append(tok.trim());}
                            sv=ae.length()==0?"gzip, deflate":ae.toString();}
                        hs.add(new String[]{sn,sv});}}
            }
            if(!hasHost)hs.add(0,new String[]{"Host",Proxy.authority(r.host,port,scheme.equals("https")?443:80)});
            // URL userinfo (http://user:pass@host) used to be silently
            // dropped, sending unauthenticated; convert to Basic auth
            // unless the user already set Authorization.
            String userInfo=uri.getRawUserInfo();
            if(userInfo!=null&&!userInfo.isEmpty()){
                boolean hasAuth=false;
                for(String[] h:hs)if(h[0].equalsIgnoreCase("authorization"))hasAuth=true;
                if(!hasAuth){
                    String decoded;
                    try{decoded=URLDecoder.decode(userInfo.replace("+","%2B"),"UTF-8");}
                    catch(Exception e){decoded=userInfo;}
                    hs.add(new String[]{"Authorization","Basic "+Base64.getEncoder()
                        .encodeToString(decoded.getBytes(StandardCharsets.UTF_8))});
                }
            }
            hs.add(new String[]{"Connection","close"});
            boolean hasAe=false,hasUa=false,hasAc=false;
            for(String[] h:hs){if(h[0].equalsIgnoreCase("accept-encoding"))hasAe=true;
                if(h[0].equalsIgnoreCase("user-agent"))hasUa=true;
                if(h[0].equalsIgnoreCase("accept"))hasAc=true;}
            if(!hasAe)hs.add(new String[]{"Accept-Encoding","gzip, deflate"});
            if(!hasUa)hs.add(new String[]{"User-Agent","YuCapture/0.1.0"});
            if(!hasAc)hs.add(new String[]{"Accept","*/*"});
            r.reqHeadSize=Record.estimateHeadSize(r.method+" "+path+" HTTP/1.1",hs);
            r.reqRawSize=r.reqHeadSize+r.reqBody.length;
            r.reqEnd=System.currentTimeMillis();
            OutputStream out=s.getOutputStream();
            r.respStart=System.currentTimeMillis();
            Http.Message resp;
            if("h2".equals(r.tlsAlpn)){
                r.protocol="h2";
                Http2Client h2c=new Http2Client(s.getInputStream(),out,Http.MAX_BODY_BYTES);
                final byte[] fBody=r.reqBody;
                Http2Client.Response hr=h2c.exchange(r.method,scheme,
                    Proxy.authority(r.host,port,scheme.equals("https")?443:80),path,hs,
                    fBody.length>0?sink->{sink.write(fBody,0,fBody.length);return null;}:null,
                    new Http2Client.Listener(){
                        public void onHead(int status,List<String[]> headers){
                            r.statusCode=status; r.statusText=Proxy.statusTextOf(status);
                            r.respHeaders=headers;
                            for(String[] h:headers)if(h[0].equalsIgnoreCase("content-type")
                                    &&h[1].toLowerCase(Locale.ROOT).contains("text/event-stream")){
                                streamIsSse[0]=true; r.protocol="SSE";
                            }
                            store.notifyChanged();
                        }
                        public void onData(byte[] b,int off,int len){
                            int room=8*1024*1024-streamCap.size();
                            if(room>0)streamCap.write(b,off,Math.min(room,len));
                            long now=System.currentTimeMillis();
                            if(now-streamLastNotify[0]>=500){
                                streamLastNotify[0]=now;
                                r.respBody=streamCap.toByteArray();
                                store.notifyChanged();
                            }
                        }
                    });
                resp=new Http.Message();
                resp.startLine="HTTP/1.1 "+hr.status+" "+Proxy.statusTextOf(hr.status);
                resp.headers=hr.headers; resp.trailers=hr.trailers;
                resp.body=streamCap.toByteArray();
                resp.rawHead=Http.buildStreamHead(resp.startLine,hr.headers,null);
                resp.rawSize=resp.rawHead.length+hr.bodyTotal;
                if(hr.bodyTotal>streamCap.size()){
                    r.respBodyTotal=hr.bodyTotal; r.respBodyTruncated=true;
                }
            }else{
                out.write(Http.build(r.method+" "+path+" HTTP/1.1",hs,r.reqBody,null)); out.flush();
                BufferedInputStream bin=new BufferedInputStream(s.getInputStream());
                Http.Message head=Http.readHead(bin);
                if(head==null)throw new EOFException("empty response");
                String ct=head.header("Content-Type");
                streamIsSse[0]=ct!=null&&ct.toLowerCase(Locale.ROOT).contains("text/event-stream");
                if(streamIsSse[0])r.protocol="SSE";
                r.statusCode=Http.statusCode(head.startLine);
                r.respHeaders=head.headers; store.notifyChanged();
                if(Http.noBody(head,true,r.method)){
                    resp=Http.readBody(head,bin,true,r.method,null,0);
                }else{
                    Http.PumpResult pr=Http.pumpBody(head,bin,true,r.method,(b,off,len)->{
                        int room=8*1024*1024-streamCap.size();
                        if(room>0)streamCap.write(b,off,Math.min(room,len));
                        long now=System.currentTimeMillis();
                        if(streamIsSse[0]&&now-streamLastNotify[0]>=500){
                            streamLastNotify[0]=now;
                            r.respBody=streamCap.toByteArray();
                            store.notifyChanged();
                        }
                    });
                    resp=head; resp.body=streamCap.toByteArray();
                    resp.trailers=pr.trailers;
                    resp.rawSize=head.rawHead.length+pr.rawBytes;
                    if(pr.bodyBytes>streamCap.size()){
                        r.respBodyTotal=pr.bodyBytes; r.respBodyTruncated=true;
                    }
                }
            }
            if(resp==null)throw new EOFException("empty response");
            r.statusCode=Http.statusCode(resp.startLine);
            String[] sp=resp.startLine.split(" ",3); r.statusText=sp.length>2?sp[2]:"";
            r.respHeaders=resp.headers; r.respTrailers=resp.trailers;
            r.respHeadSize=resp.rawHead.length;
            r.respBody=Http.decodeContent(resp.body,resp.header("Content-Encoding"));
            if(r.respBody.length>8*1024*1024){
                r.respBodyTotal=r.respBody.length;r.respBodyTruncated=true;
                r.respBody=Arrays.copyOf(r.respBody,8*1024*1024);
            }
            r.respRawSize=resp.rawSize; r.respEnd=System.currentTimeMillis(); r.state="完成";
        }catch(Exception e){
            if(streamCap.size()>0&&r.statusCode>0){
                // Partial stream (SSE idle timeout etc.): keep what arrived
                // instead of discarding the whole response.
                r.respBody=streamCap.toByteArray();
                r.state="完成";
                r.note=(streamIsSse[0]?"SSE 流结束/超时，已保留已收到事件：":"流式响应中断，已保留已收到内容：")
                    +e.getClass().getSimpleName();
            }else{
                r.state="失败"; r.note=e.getClass().getSimpleName()+": "+(e.getMessage()==null?"":e.getMessage());
            }
            r.respEnd=System.currentTimeMillis();
        }finally{
            try{if(sockRef!=null)sockRef.close();}catch(Exception ignored){}
        }
        store.notifyChanged();
        return r;
    }
}
