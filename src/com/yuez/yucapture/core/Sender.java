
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
        try{
            if(!r.method.matches("[A-Z][A-Z0-9_-]{0,19}"))
                throw new IOException("方法不合法: "+r.method);
            URI uri=URI.create(url);
            String scheme=uri.getScheme()==null?"http":uri.getScheme().toLowerCase(Locale.ROOT);
            if(!scheme.equals("http")&&!scheme.equals("https"))throw new IOException("不支持的协议: "+scheme);
            if(uri.getHost()==null||uri.getHost().isEmpty())throw new IOException("URL缺少主机名");
            r.scheme=scheme; r.host=uri.getHost()==null?"":uri.getHost();
            int port=uri.getPort()>0?uri.getPort():(scheme.equals("https")?443:80);
            String path=uri.getRawPath()==null||uri.getRawPath().isEmpty()?"/":uri.getRawPath();
            if(uri.getRawQuery()!=null)path+="?"+uri.getRawQuery();
            Socket raw=new Socket(); sockRef=raw;
            if(protector!=null&&!protector.protect(raw))
                throw new IOException("protect failed");
            if(useUpstream){
                Store.Settings st=store.settings;
                if(st.upstreamHost==null||st.upstreamHost.trim().isEmpty())
                    throw new IOException("已选择二级代理，但未配置上游主机");
                if(st.upstreamPort<1||st.upstreamPort>65535)
                    throw new IOException("二级代理端口无效");
                raw.connect(new InetSocketAddress(st.upstreamHost.trim(),st.upstreamPort),15000);
                raw.setSoTimeout(30000);
                if("SOCKS5".equals(st.upstreamType))
                    Proxy.socks5Handshake(st,raw,r.host,port);
                else Proxy.httpConnectHandshake(st,raw,r.host,port);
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
                // Drop framing/hop-by-hop + duplicate Host: user-supplied
                // TE/CL/Host duplicates are request-smuggling vectors.
                if(h[0].equalsIgnoreCase("host")){
                    if(hasHost)continue; hasHost=true;
                }
                if(!h[0].equalsIgnoreCase("content-length")&&!h[0].equalsIgnoreCase("connection")
                        &&!h[0].equalsIgnoreCase("expect")
                        &&!h[0].equalsIgnoreCase("transfer-encoding")
                        &&!h[0].equalsIgnoreCase("proxy-authorization")
                        &&!h[0].equalsIgnoreCase("proxy-connection"))
                    {String sn=Http.sanitizeName(h[0]);if(sn!=null){String sv=Http.sanitizeLine(h[1]);
                        // No Brotli/Zstd decoder: never advertise br/zstd, else
                        // servers reply unreadable binary (saved drafts carry br).
                        if(sn.equalsIgnoreCase("accept-encoding")){
                            StringBuilder ae=new StringBuilder();
                            for(String tok:sv.split(",")){String t=tok.trim().toLowerCase(java.util.Locale.ROOT);
                                if(t.startsWith("br")||t.startsWith("zstd"))continue;
                                if(ae.length()>0)ae.append(", ");ae.append(tok.trim());}
                            sv=ae.length()==0?"gzip, deflate":ae.toString();}
                        hs.add(new String[]{sn,sv});}}
            }
            if(!hasHost)hs.add(0,new String[]{"Host",Proxy.authority(r.host,port,scheme.equals("https")?443:80)});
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
                    fBody.length>0?sink->{sink.write(fBody,0,fBody.length);return null;}:null);
                resp=new Http.Message();
                resp.startLine="HTTP/1.1 "+hr.status+" "+Proxy.statusTextOf(hr.status);
                resp.headers=hr.headers; resp.trailers=hr.trailers; resp.body=hr.body;
                resp.rawHead=Http.buildStreamHead(resp.startLine,hr.headers,null);
                resp.rawSize=resp.rawHead.length+hr.bodyTotal;
            }else{
                out.write(Http.build(r.method+" "+path+" HTTP/1.1",hs,r.reqBody,null)); out.flush();
                resp=Http.read(new BufferedInputStream(s.getInputStream()),true,r.method);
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
            r.state="失败"; r.note=e.getClass().getSimpleName()+": "+(e.getMessage()==null?"":e.getMessage());
            r.respEnd=System.currentTimeMillis();
        }finally{
            try{if(sockRef!=null)sockRef.close();}catch(Exception ignored){}
        }
        store.notifyChanged();
        return r;
    }
}
