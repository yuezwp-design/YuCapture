
package com.yuez.yucapture.core;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** Import HAR 1.2 into records; session compare summary. */
public final class HarImport {
    private HarImport(){}
    public static List<Record> parse(String har,long sessionId){
        List<Record> out=new ArrayList<>();
        Object root; try{root=Json.parse(har);}catch(Exception e){return out;}
        Map<String,Object> log=Json.obj(Json.obj(root).get("log"));
        long id=1;
        int entryCount=0;
        for(Object eObj:Json.arr(log.get("entries"))){
            if(++entryCount>10000)break; // import cap
            Map<String,Object> e=Json.obj(eObj);
            Map<String,Object> req=Json.obj(e.get("request"));
            Map<String,Object> resp=Json.obj(e.get("response"));
            Record r=new Record();
            r.id=id++; r.sessionId=sessionId;
            r.method=Json.str(req.get("method")).trim();
            r.url=Json.str(req.get("url")).trim();
            // Crafted method ("GET\r\nInject: x") must not become a
            // header injection when the imported record is resent.
            if(!r.method.matches("[A-Za-z][A-Za-z0-9_-]{0,19}")
                    ||r.url.isEmpty())continue;
            try{
                java.net.URI u=java.net.URI.create(r.url);
                r.host=u.getHost()==null?"":u.getHost();
                r.scheme=u.getScheme()==null?"http":u.getScheme();
            }catch(Exception ignored){}
            r.protocol=Json.str(req.get("httpVersion"));
            if(r.protocol.isEmpty())r.protocol="HTTP/1.1";
            r.reqHeaders=headers(req.get("headers"));
            // Round-trip fields our exporter writes (and other HAR
            // tools): server IP / connection / trailers were dropped.
            String serverIp=Json.str(e.get("serverIPAddress")).trim()
                    .replace('\r',' ').replace('\n',' ');
            if(!serverIp.isEmpty())r.serverAddr=serverIp;
            try{r.connectionId=Long.parseLong(Json.str(e.get("connection")).trim());}
            catch(Exception ignored){}
            addCookiesFallback(r.reqHeaders,req.get("cookies"),"Cookie");
            Map<String,Object> post=Json.obj(req.get("postData"));
            String postText=Json.str(post.get("text"));
            if(postText.isEmpty()&&post.get("params")!=null){
                StringBuilder fb=new StringBuilder();
                for(Object po:Json.arr(post.get("params"))){
                    Map<String,Object> pm=Json.obj(po);
                    // Multipart file params have no body text to rebuild
                    // from; fabricating a form field corrupts the request.
                    if(!Json.str(pm.get("fileName")).isEmpty())continue;
                    if(fb.length()>0)fb.append('&');
                    // Params are form fields: & or = inside a value
                    // would corrupt the rebuilt body if joined raw.
                    try{
                        fb.append(java.net.URLEncoder.encode(Json.str(pm.get("name")),"UTF-8"))
                          .append('=')
                          .append(java.net.URLEncoder.encode(Json.str(pm.get("value")),"UTF-8"));
                    }catch(Exception ignored){
                        fb.append(Json.str(pm.get("name"))).append('=').append(Json.str(pm.get("value")));
                    }
                }
                postText=fb.toString();
            }
            if("base64".equalsIgnoreCase(Json.str(post.get("encoding")).trim())){
                // MIME-wrapped / url-safe base64 from other HAR
                // writers: strict decode fell back to the base64
                // TEXT as body, silently corrupting the request.
                try{r.reqBody=Query.b64DecodeLenient(postText);}
                catch(Exception ex){r.reqBody=postText.getBytes(StandardCharsets.UTF_8);}
            }else r.reqBody=postText.getBytes(StandardCharsets.UTF_8);
            if(r.reqBody.length>2*1024*1024){
                r.reqBodyTotal=r.reqBody.length;
                r.reqBodyTruncated=true;
                r.reqBody=Arrays.copyOf(r.reqBody,2*1024*1024);
            }
            long reqBodySize=Json.numLong(req.get("bodySize"));
            if(reqBodySize>r.reqBody.length){
                // Exporter kept only a head cap of a streamed body.
                r.reqBodyTotal=reqBodySize;
                r.reqBodyTruncated=true;
            }
            addContentTypeFallback(r.reqHeaders,Json.str(post.get("mimeType")));
            r.statusCode=Math.max(0,Math.min(999,Json.num(resp.get("status"))));
            r.statusText=Json.str(resp.get("statusText"))
                    .replace('\r',' ').replace('\n',' ');
            r.respHeaders=headers(resp.get("headers"));
            addCookiesFallback(r.respHeaders,resp.get("cookies"),"Set-Cookie");
            String redirect=Json.str(resp.get("redirectURL")).trim()
                    .replace('\r',' ').replace('\n',' ');
            if(!redirect.isEmpty()&&!hasHeader(r.respHeaders,"Location"))
                r.respHeaders.add(new String[]{"Location",redirect});
            r.respTrailers=headers(resp.get("_trailers"));
            Map<String,Object> content=Json.obj(resp.get("content"));
            String text=Json.str(content.get("text"));
            if("base64".equalsIgnoreCase(Json.str(content.get("encoding")).trim())){
                try{r.respBody=Query.b64DecodeLenient(text);}
                catch(Exception ex){r.respBody=text.getBytes(StandardCharsets.UTF_8);}
            }else r.respBody=text.getBytes(StandardCharsets.UTF_8);
            if(r.respBody.length>2*1024*1024){
                r.respBodyTotal=r.respBody.length;
                r.respBodyTruncated=true;
                r.respBody=Arrays.copyOf(r.respBody,2*1024*1024);
            }
            long contentSize=Json.numLong(content.get("size"));
            if(contentSize>r.respBody.length){
                r.respBodyTotal=contentSize;
                r.respBodyTruncated=true;
            }
            addContentTypeFallback(r.respHeaders,Json.str(content.get("mimeType")));
            int reqHs=Json.num(req.get("headersSize")); if(reqHs>0)r.reqHeadSize=reqHs;
            int respHs=Json.num(resp.get("headersSize")); if(respHs>0)r.respHeadSize=respHs;
            r.reqRawSize=r.reqHeadSize+r.reqBody.length; r.respRawSize=r.respHeadSize+r.respBody.length;
            r.state=r.statusCode>0?"完成":"失败";
            r.note="HAR 导入";
            r.proxyProtocol="HAR 导入";
            r.reqStart=parseTime(Json.str(e.get("startedDateTime")));
            if(r.reqStart<=0)r.reqStart=System.currentTimeMillis();
            // time is ms; a crafted 1e19 overflowed respEnd negative.
            long durMs=Math.max(0,Math.min(7L*86400000L,
                    Json.numLong(e.get("time"))));
            r.respEnd=r.reqStart+durMs;
            out.add(r);
        }
        return out;
    }
    public static long parseTime(String s){
        if(s==null||s.isEmpty())return 0;
        s=s.trim();
        // Normalize the ISO-8601 variants real HAR writers emit:
        // fractional digits other than 3, +0800 / +08 offsets, space
        // separator. The old 4-pattern list silently fell back to
        // import time for all of those.
        java.util.regex.Matcher m=java.util.regex.Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2})[T ](\\d{2}:\\d{2}:\\d{2})(?:\\.(\\d+))?(Z|[+-]\\d{2}(?::?\\d{2})?)?$")
            .matcher(s);
        if(m.matches()){
            String frac=m.group(3)==null?"000"
                :(m.group(3)+"000").substring(0,3);
            String zone=m.group(4);
            if(zone==null)zone="+00:00";
            else if(zone.equals("Z"))zone="+00:00";
            else if(zone.length()==3)zone=zone+":00";
            else if(zone.length()==5)zone=zone.substring(0,3)+":"+zone.substring(3);
            s=m.group(1)+"T"+m.group(2)+"."+frac+zone;
        }
        try{
            java.text.SimpleDateFormat df=new java.text.SimpleDateFormat(
                "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",Locale.ROOT);
            df.setLenient(false);
            return df.parse(s).getTime();
        }catch(Exception ignored){return 0;}
    }
    static boolean hasHeader(List<String[]> hs,String name){
        if(hs!=null)for(String[] h:hs)
            if(h!=null&&h.length>0&&h[0]!=null&&h[0].equalsIgnoreCase(name))
                return true;
        return false;
    }
    static void addContentTypeFallback(List<String[]> hs,String mime){
        if(mime==null||mime.trim().isEmpty()||hasHeader(hs,"Content-Type"))return;
        hs.add(new String[]{"Content-Type",mime.trim()
            .replace('\r',' ').replace('\n',' ')});
    }
    /** Some HAR writers keep cookies only in the cookies array. */
    static void addCookiesFallback(List<String[]> hs,Object cookies,String header){
        if(hasHeader(hs,header))return;
        StringBuilder sb=new StringBuilder();
        for(Object co:Json.arr(cookies)){
            Map<String,Object> cm=Json.obj(co);
            String n=Json.str(cm.get("name")).trim();
            String v=Json.str(cm.get("value"));
            if(n.isEmpty()||n.indexOf(';')>=0||n.indexOf('=')>=0
                    ||n.indexOf('\r')>=0||n.indexOf('\n')>=0
                    ||v.indexOf(';')>=0||v.indexOf('\r')>=0
                    ||v.indexOf('\n')>=0)continue;
            if(header.equals("Set-Cookie")){
                hs.add(new String[]{header,n+"="+v}); // one line per cookie
            }else{
                if(sb.length()>0)sb.append("; ");
                sb.append(n).append('=').append(v);
            }
        }
        if(sb.length()>0)hs.add(new String[]{header,sb.toString()});
    }
    static List<String[]> headers(Object o){
        List<String[]> out=new ArrayList<>();
        for(Object h:Json.arr(o)){
            if(out.size()>=2000)break;
            Map<String,Object> m=Json.obj(h);
            String hn=Json.str(m.get("name")).trim();
            // Crafted HAR header names/values must not become header
            // injection when the imported record is resent.
            if(hn.isEmpty()||(Http.sanitizeName(hn)==null
                    &&!(hn.startsWith(":")
                        &&Http.sanitizeName(hn.substring(1))!=null)))continue;
            // Value kept verbatim for record fidelity; Sender
            // sanitizes CRLF at send time.
            out.add(new String[]{hn,Json.str(m.get("value"))});
        }
        return out;
    }
    /** Compare two record sets by method+scheme+host+port+path+query,
     *  pairing duplicates in order so repeated calls to the same
     *  endpoint are not collapsed. A pair counts as changed when the
     *  status, response-body length/content, or request-body content
     *  differs (same-length different bytes used to read as 相同).
     *  Detail lines are capped so a huge session cannot pour ~100k
     *  chars into the compare dialog (vc855 M5). */
    static final int COMPARE_MAX_LINES=200;
    public static String compare(List<Record> a,List<Record> b){
        if(a==null)a=Collections.emptyList();
        if(b==null)b=Collections.emptyList();
        Map<String,List<Record>> ma=index(a),mb=index(b);
        List<String> lines=new ArrayList<>();
        int onlyA=0,onlyB=0,changed=0,same=0;
        for(Map.Entry<String,List<Record>> e:ma.entrySet()){
            List<Record> la=e.getValue();
            List<Record> lb=mb.getOrDefault(e.getKey(),java.util.Collections.emptyList());
            for(int i=0;i<la.size();i++){
                Record ra=la.get(i);
                if(i>=lb.size()){onlyA++;lines.add("仅A: "+dispKey(e.getKey())+" -> "+ra.statusCode);}
                else{
                    Record other=lb.get(i);
                    long lenA=Math.max(ra.respBodyTotal,
                            ra.respBody==null?0:ra.respBody.length);
                    long lenB=Math.max(other.respBodyTotal,
                            other.respBody==null?0:other.respBody.length);
                    boolean respDiff=lenB!=lenA
                            ||bodyHash(ra.respBody)!=bodyHash(other.respBody);
                    boolean reqDiff=bodyHash(ra.reqBody)!=bodyHash(other.reqBody)
                            ||(ra.reqBody==null?0:ra.reqBody.length)
                              !=(other.reqBody==null?0:other.reqBody.length);
                    if(other.statusCode!=ra.statusCode||respDiff||reqDiff){
                        changed++;
                        StringBuilder line=new StringBuilder("变化: ")
                          .append(dispKey(e.getKey()))
                          .append(" 状态 ").append(ra.statusCode).append("->").append(other.statusCode)
                          .append(" 响应体 ").append(lenA).append("->").append(lenB)
                          .append(" B");
                        if(respDiff&&lenB==lenA)line.append("（内容不同）");
                        if(reqDiff)line.append("（请求体不同）");
                        lines.add(line.toString());
                    }else same++;
                }
            }
            for(int i=la.size();i<lb.size();i++){onlyB++;lines.add("仅B: "+dispKey(e.getKey()));}
        }
        for(Map.Entry<String,List<Record>> e:mb.entrySet())
            if(!ma.containsKey(e.getKey()))
                for(int i=0;i<e.getValue().size();i++){onlyB++;lines.add("仅B: "+dispKey(e.getKey()));}
        StringBuilder sb=new StringBuilder();
        sb.append("A ").append(a.size()).append(" 条 · B ").append(b.size())
          .append(" 条 · 相同 ").append(same).append(" · 变化 ").append(changed)
          .append(" · 仅A ").append(onlyA).append(" · 仅B ").append(onlyB)
          .append("\n\n");
        int shown=Math.min(lines.size(),COMPARE_MAX_LINES);
        for(int i=0;i<shown;i++)sb.append(lines.get(i)).append('\n');
        if(lines.size()>shown)
            sb.append("…还有 ").append(lines.size()-shown)
              .append(" 条明细未显示（共 ").append(lines.size()).append(" 条）\n");
        return sb.toString();
    }
    /** Display form of a compare key, bounded so one giant query
     *  string cannot blow up the dialog either. */
    static String dispKey(String k){
        return k.length()<=200?k:k.substring(0,200)+"…";
    }
    /** Content fingerprint for compare: length is compared by the
     *  caller for respBody; this catches same-length edits. */
    static int bodyHash(byte[] b){
        return b==null?0:Arrays.hashCode(b);
    }
    static Map<String,List<Record>> index(List<Record> rs){
        Map<String,List<Record>> m=new LinkedHashMap<>();
        if(rs==null)return m;
        for(Record r:rs){
            if(r==null)continue;
            String key=r.url==null?"":r.url;
            try{
                java.net.URI u=java.net.URI.create(r.url);
                if(u.getHost()!=null){
                    String scheme=u.getScheme()==null?"http"
                            :u.getScheme().toLowerCase(Locale.ROOT);
                    int port=u.getPort();
                    boolean dfltPort=port<0
                            ||("http".equals(scheme)||"ws".equals(scheme))&&port==80
                            ||("https".equals(scheme)||"wss".equals(scheme))&&port==443;
                    StringBuilder kb=new StringBuilder();
                    kb.append(scheme).append("://")
                      .append(u.getHost().toLowerCase(Locale.ROOT));
                    if(!dfltPort)kb.append(':').append(port);
                    kb.append(u.getRawPath()==null?"":u.getRawPath());
                    if(u.getRawQuery()!=null)
                        kb.append('?').append(u.getRawQuery());
                    key=kb.toString();
                }
            }catch(Exception ignored){}
            String method=r.method==null?"":r.method.toUpperCase(Locale.ROOT);
            m.computeIfAbsent(method+" "+key,k->new ArrayList<>()).add(r);
        }
        return m;
    }
}
