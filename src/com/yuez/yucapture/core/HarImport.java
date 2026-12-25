
package com.yuez.yucapture.core;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** Import HAR 1.2 into records; session compare summary. */
public final class HarImport {
    private HarImport(){}
    public static List<Record> parse(String har,long sessionId){
        List<Record> out=new ArrayList<>();
        Object root=Json.parse(har);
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
            r.method=Json.str(req.get("method"));
            r.url=Json.str(req.get("url"));
            try{
                java.net.URI u=java.net.URI.create(r.url);
                r.host=u.getHost()==null?"":u.getHost();
                r.scheme=u.getScheme()==null?"http":u.getScheme();
            }catch(Exception ignored){}
            r.protocol=Json.str(req.get("httpVersion"));
            if(r.protocol.isEmpty())r.protocol="HTTP/1.1";
            r.reqHeaders=headers(req.get("headers"));
            Map<String,Object> post=Json.obj(req.get("postData"));
            String postText=Json.str(post.get("text"));
            if(postText.isEmpty()&&post.get("params")!=null){
                StringBuilder fb=new StringBuilder();
                for(Object po:Json.arr(post.get("params"))){
                    Map<String,Object> pm=Json.obj(po);
                    if(fb.length()>0)fb.append('&');
                    fb.append(Json.str(pm.get("name"))).append('=').append(Json.str(pm.get("value")));
                }
                postText=fb.toString();
            }
            if("base64".equals(Json.str(post.get("encoding")))){
                try{r.reqBody=Base64.getDecoder().decode(postText);}
                catch(Exception ex){r.reqBody=postText.getBytes(StandardCharsets.UTF_8);}
            }else r.reqBody=postText.getBytes(StandardCharsets.UTF_8);
            if(r.reqBody.length>2*1024*1024)r.reqBody=Arrays.copyOf(r.reqBody,2*1024*1024);
            r.statusCode=Json.num(resp.get("status"));
            r.statusText=Json.str(resp.get("statusText"));
            r.respHeaders=headers(resp.get("headers"));
            Map<String,Object> content=Json.obj(resp.get("content"));
            String text=Json.str(content.get("text"));
            if("base64".equals(Json.str(content.get("encoding")))){
                try{r.respBody=Base64.getDecoder().decode(text);}
                catch(Exception ex){r.respBody=text.getBytes(StandardCharsets.UTF_8);}
            }else r.respBody=text.getBytes(StandardCharsets.UTF_8);
            if(r.respBody.length>2*1024*1024)r.respBody=Arrays.copyOf(r.respBody,2*1024*1024);
            int reqHs=Json.num(req.get("headersSize")); if(reqHs>0)r.reqHeadSize=reqHs;
            int respHs=Json.num(resp.get("headersSize")); if(respHs>0)r.respHeadSize=respHs;
            r.reqRawSize=r.reqHeadSize+r.reqBody.length; r.respRawSize=r.respHeadSize+r.respBody.length;
            r.state=r.statusCode>0?"完成":"失败";
            r.note="HAR 导入";
            r.proxyProtocol="HAR 导入";
            r.reqStart=parseTime(Json.str(e.get("startedDateTime")));
            if(r.reqStart<=0)r.reqStart=System.currentTimeMillis();
            r.respEnd=r.reqStart+Math.max(0,(long)Json.num(e.get("time")));
            out.add(r);
        }
        return out;
    }
    static long parseTime(String s){
        if(s==null||s.isEmpty())return 0;
        String[] pats={"yyyy-MM-dd'T'HH:mm:ss.SSSXXX","yyyy-MM-dd'T'HH:mm:ssXXX",
            "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'","yyyy-MM-dd'T'HH:mm:ss'Z'"};
        for(String pat:pats){
            try{
                java.text.SimpleDateFormat df=new java.text.SimpleDateFormat(pat,Locale.ROOT);
                if(pat.endsWith("'Z'"))df.setTimeZone(TimeZone.getTimeZone("UTC"));
                return df.parse(s).getTime();
            }catch(Exception ignored){}
        }
        return 0;
    }
    static List<String[]> headers(Object o){
        List<String[]> out=new ArrayList<>();
        for(Object h:Json.arr(o)){
            if(out.size()>=2000)break;
            Map<String,Object> m=Json.obj(h);
            out.add(new String[]{Json.str(m.get("name")),Json.str(m.get("value"))});
        }
        return out;
    }
    /** Compare two record sets by method+host+path, pairing duplicates
     *  in order so repeated calls to the same endpoint are not collapsed. */
    public static String compare(List<Record> a,List<Record> b){
        Map<String,List<Record>> ma=index(a),mb=index(b);
        StringBuilder sb=new StringBuilder();
        int onlyA=0,onlyB=0,changed=0,same=0;
        for(Map.Entry<String,List<Record>> e:ma.entrySet()){
            List<Record> la=e.getValue();
            List<Record> lb=mb.getOrDefault(e.getKey(),java.util.Collections.emptyList());
            for(int i=0;i<la.size();i++){
                Record ra=la.get(i);
                if(i>=lb.size()){onlyA++;sb.append("仅A: ").append(e.getKey()).append(" -> ").append(ra.statusCode).append('\n');}
                else{
                    Record other=lb.get(i);
                    if(other.statusCode!=ra.statusCode||other.respBody.length!=ra.respBody.length){
                        changed++;
                        sb.append("变化: ").append(e.getKey())
                          .append(" 状态 ").append(ra.statusCode).append("->").append(other.statusCode)
                          .append(" 响应体 ").append(ra.respBody.length).append("->").append(other.respBody.length)
                          .append(" B\n");
                    }else same++;
                }
            }
            for(int i=la.size();i<lb.size();i++){onlyB++;sb.append("仅B: ").append(e.getKey()).append('\n');}
        }
        for(Map.Entry<String,List<Record>> e:mb.entrySet())
            if(!ma.containsKey(e.getKey()))
                for(int i=0;i<e.getValue().size();i++){onlyB++;sb.append("仅B: ").append(e.getKey()).append('\n');}
        return "A "+a.size()+" 条 · B "+b.size()+" 条 · 相同 "+same+" · 变化 "+changed
                +" · 仅A "+onlyA+" · 仅B "+onlyB+"\n\n"+sb;
    }
    static Map<String,List<Record>> index(List<Record> rs){
        Map<String,List<Record>> m=new LinkedHashMap<>();
        for(Record r:rs){
            String path=r.url;
            try{java.net.URI u=java.net.URI.create(r.url);path=u.getHost()+u.getRawPath();}catch(Exception ignored){}
            m.computeIfAbsent(r.method+" "+path,k->new ArrayList<>()).add(r);
        }
        return m;
    }
}
