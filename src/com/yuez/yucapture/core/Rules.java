
package com.yuez.yucapture.core;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;
/**
 * Rewrite rules + breakpoints, applied inside the MITM proxy.
 * Rule types: redirect / reqHeader / respHeader / reqBody / respBody /
 * status / mapLocal / block. Match: URL contains or regex.
 */
public final class Rules {
    public static final class Rule implements Serializable {
        // Pinned to the previously computed default UID (serialver on the
        // pre-change class) so existing rules.bin files still deserialize;
        // adding fields later must keep this value.
        private static final long serialVersionUID = 921880353048400640L;
        public long id; public boolean enabled=true;
        public String name=""; public String type="respBody";
        public String match=""; public boolean regex=false;
        public String arg1=""; // header name / find text / target url / status code / local content
        public String arg2=""; // header value (empty=delete) / replace text / content-type
        public boolean breakpointReq=false, breakpointResp=false;
        // Rewrite-page parity fields (added later; serialVersionUID pinned
        // above so old rules.bin loads with these defaults — but Java
        // deserialization does NOT run field initializers for added
        // fields, so every use must null-guard strings. normalize() does.)
        public String group;        // 分组/标签, "" = 未分组
        public String methodMatch;  // "" = any, else e.g. "GET" or "GET,POST"
        public String hostMatch;    // "" = any, else substring or *.suffix
        public String stage;        // request / response / both
        public int priority;        // smaller runs first; list order breaks ties
        public int delayMs;         // type=delay: sleep before origin/response
        public String mapFile;      // type=mapLocal: local file path (wins over arg1 text)
        public long hitCount;       // times this rule actually applied
        // throttle （弱网） fields; delayMs doubles as base latency
        public int downKbps, upKbps, jitterMs, dropPercent;
        public long lastHitAt;
        public void normalize(){
            if(name==null)name=""; if(type==null)type="respBody";
            if(match==null)match=""; if(arg1==null)arg1=""; if(arg2==null)arg2="";
            if(group==null)group=""; if(methodMatch==null)methodMatch="";
            if(hostMatch==null)hostMatch=""; if(mapFile==null)mapFile="";
            if(stage==null||stage.isEmpty())stage=stageOf(type);
            if(delayMs<0)delayMs=0; if(delayMs>30000)delayMs=30000;
            if(downKbps<0)downKbps=0; if(upKbps<0)upKbps=0;
            if(jitterMs<0)jitterMs=0; if(jitterMs>30000)jitterMs=30000;
            if(dropPercent<0)dropPercent=0; if(dropPercent>100)dropPercent=100;
        }
        public String displayName(){return name==null||name.isEmpty()?type:name;}
    }
    /** Natural stage of a rule type; explicit stage field overrides. */
    public static String stageOf(String type){
        if(type==null)return "both";
        switch(type){
            case "respHeader": case "respBody": case "status": case "respCrypto": return "response";
            case "script": case "throttle": return "both";
            default: return "request";
        }
    }
    public final List<Rule> rules=new CopyOnWriteArrayList<>();
    public volatile boolean breakpointsOn=true;
    public volatile int breakpointTimeoutSec=60;

    // Precompiled-pattern cache: matches()/applyBodyReplace() run per
    // request on proxy threads, recompiling the same regex every time was
    // pure waste. Bounded (cleared wholesale when full — rule counts are
    // small) and length-capped so a pathological pattern cannot burn CPU
    // compiling/matching on every request. Invalid patterns are cached
    // too, so a broken rule does not re-throw per request.
    static final int MAX_PATTERN_LEN=512;
    static final int PATTERN_CACHE_MAX=128;
    private static final ConcurrentHashMap<String,Pattern> PATTERN_CACHE=new ConcurrentHashMap<>();
    private static final Set<String> PATTERN_INVALID=
            Collections.newSetFromMap(new ConcurrentHashMap<String,Boolean>());
    /** Compiled pattern, or null when over-length / invalid. */
    /** Nested-quantifier heuristic: Android ICU matching cannot be
     *  interrupted by DeadlineSeq, so reject classic catastrophic
     *  patterns like (a+)+ / (a*)* / (a|aa)+ outright. */
    static boolean dangerousRegex(String regex){
        if(regex==null)return false;
        java.util.regex.Matcher m=java.util.regex.Pattern.compile(
            "\\([^()]*[+*][^()]*\\)\\s*[+*]").matcher(regex);
        if(m.find())return true;
        return regex.contains(")+")&&regex.contains("|")
            &&java.util.regex.Pattern.compile(
                "\\([^()]*\\|[^()]*\\)\\s*[+*]").matcher(regex).find();
    }
    static Pattern compiled(String regex){
        if(regex==null||regex.length()>MAX_PATTERN_LEN)return null;
        if(dangerousRegex(regex))return null;
        Pattern p=PATTERN_CACHE.get(regex);
        if(p!=null)return p;
        if(PATTERN_INVALID.contains(regex))return null;
        try{p=Pattern.compile(regex);}
        catch(Exception e){
            if(PATTERN_INVALID.size()>=PATTERN_CACHE_MAX)PATTERN_INVALID.clear();
            PATTERN_INVALID.add(regex);
            return null;
        }
        if(PATTERN_CACHE.size()>=PATTERN_CACHE_MAX)PATTERN_CACHE.clear();
        Pattern prev=PATTERN_CACHE.putIfAbsent(regex,p);
        return prev!=null?prev:p;
    }
    public static int patternCacheSize(){return PATTERN_CACHE.size();}
    /** CharSequence that aborts regex matching past a deadline
     *  (catastrophic backtracking guard). */
    static final class DeadlineSeq implements CharSequence{
        final String s; final long deadline; int checks;
        DeadlineSeq(String s,long ms){this.s=s;deadline=System.currentTimeMillis()+ms;}
        public int length(){return s.length();}
        public char charAt(int i){
            if((++checks&0x3FF)==0&&System.currentTimeMillis()>deadline)
                throw new IllegalStateException("regex timeout");
            return s.charAt(i);
        }
        public CharSequence subSequence(int a,int b){return s.subSequence(a,b);}
        public String toString(){return s;}
    }
    public boolean matches(Rule r,String url){
        String match=r.match;
        if(match==null||match.trim().isEmpty())return true;
        if(r.regex){
            Pattern p=compiled(match);
            if(p==null)return false;
            try{return p.matcher(new DeadlineSeq(url,200)).find();}
            catch(Exception e){return false;}
        }
        return url.toLowerCase(Locale.ROOT).contains(match.trim().toLowerCase(Locale.ROOT));
    }
    public List<Rule> matching(String url){return matching(url,null,null,null);}
    /** Rules matching URL + method + host + stage, priority order
     *  (smaller priority first, list order breaks ties). Null method/host/
     *  stage means "don't filter on it" (legacy callers/tests). */
    public List<Rule> matching(String url,String method,String host,String stage){
        List<Rule> out=new ArrayList<>();
        for(Rule r:rules){
            if(!r.enabled)continue;
            r.normalize();
            if(stage!=null&&!r.stage.equals("both")&&!r.stage.equals(stage))continue;
            if(method!=null&&!r.methodMatch.trim().isEmpty()){
                boolean ok=false;
                for(String m:r.methodMatch.split("[,\\s]+"))
                    if(m.equalsIgnoreCase(method))ok=true;
                if(!ok)continue;
            }
            if(host!=null&&!r.hostMatch.trim().isEmpty()){
                String hm=r.hostMatch.trim().toLowerCase(Locale.ROOT);
                String h=host.toLowerCase(Locale.ROOT);
                boolean ok=hm.startsWith("*.")
                    ?h.endsWith(hm.substring(1))||h.equals(hm.substring(2))
                    :h.equals(hm)||h.endsWith("."+hm);
                if(!ok)continue;
            }
            if(matches(r,url))out.add(r);
        }
        // stable sort by priority; CopyOnWriteArrayList snapshot order kept
        out.sort(Comparator.comparingInt(r->r.priority));
        return out;
    }
    public Rule firstOfType(String url,String type){
        for(Rule r:matching(url))if(r.type.equals(type))return r;
        return null;
    }
    public Rule firstOfType(String url,String method,String host,String stage,String type){
        for(Rule r:matching(url,method,host,stage))if(r.type.equals(type))return r;
        return null;
    }
    /** Record that a rule actually applied: counter + record annotation. */
    public static void markHit(Rule r,Record rec){
        r.normalize();r.hitCount++;r.lastHitAt=System.currentTimeMillis();
        if(rec!=null){
            String n=r.displayName();
            if(rec.rewriteHits==null)rec.rewriteHits="";
            if(!Arrays.asList(rec.rewriteHits.split("、")).contains(n))
                rec.rewriteHits=rec.rewriteHits.isEmpty()?n:rec.rewriteHits+"、"+n;
        }
    }
    /** Validate before save; returns error text or null when valid. */
    /** Header rule pairs: arg1 single name + arg2 value, or arg1 multi-line "Name: value" (empty value = delete). */
    public static java.util.List<String[]> headerPairs(Rule r){
        java.util.List<String[]> out=new java.util.ArrayList<>();
        if(r.arg1!=null&&r.arg1.contains("\n")){
            for(String line:r.arg1.split("\n")){
                String ln=line.trim(); if(ln.isEmpty())continue;
                int c=ln.indexOf(':');
                if(c<0)out.add(new String[]{ln,""});
                else out.add(new String[]{ln.substring(0,c).trim(),ln.substring(c+1).trim()});
            }
        }else if(r.arg1!=null&&!r.arg1.trim().isEmpty()){
            out.add(new String[]{r.arg1.trim(),r.arg2==null?"":r.arg2});
        }
        return out;
    }
    public static java.util.List<String[]> applyHeaderRule(java.util.List<String[]> headers,Rule r){
        java.util.List<String[]> out=headers;
        for(String[] kv:headerPairs(r))out=applyHeader(out,kv[0],kv[1]);
        return out;
    }
    public static String validate(Rule r){
        r.normalize();
        // Stage must match the action, otherwise the rule silently never fires.
        boolean reqOnly=r.type.equals("redirect")||r.type.equals("block")||r.type.equals("mapRemote")
            ||r.type.equals("mapLocal")||r.type.equals("reqHeader")||r.type.equals("reqBody");
        boolean respOnly=r.type.equals("respHeader")||r.type.equals("respBody")
            ||r.type.equals("status");
        if(reqOnly&&r.stage.equals("response"))return "该动作只能在请求阶段执行";
        if(respOnly&&r.stage.equals("request"))return "该动作只能在响应阶段执行";
        if(r.regex&&!r.match.trim().isEmpty()&&compiled(r.match)==null)
            return "URL 正则无效或过长";
        switch(r.type){
            case "redirect":
                if(!r.arg1.trim().startsWith("http://")&&!r.arg1.trim().startsWith("https://"))
                    return "重定向目标必须是 http(s):// 开头的 URL";
                break;
            case "status":
                try{int c=Integer.parseInt(r.arg1.trim());
                    if(c<100||c>599)return "状态码需在 100-599";
                }catch(Exception e){return "状态码必须是数字";}
                break;
            case "reqHeader": case "respHeader": {
                java.util.List<String[]> pairs=headerPairs(r);
                if(pairs.isEmpty())return "头名称不能为空";
                for(String[] kv:pairs){
                    if(kv[0].isEmpty()||kv[0].contains(" ")||kv[0].contains("\r"))
                        return "头名称不合法: "+kv[0];
                    if(kv[1].contains("\r"))return "头值不能含换行";
                }
                break; }
            case "reqBody": case "respBody":
                if(r.arg1.isEmpty())return "查找文本不能为空";
                if(r.regex&&compiled(r.arg1)==null)
                    return "Body 正则无效或过长（上限 512 字符）";
                break;
            case "mapLocal":
                if(r.arg1.isEmpty()&&r.mapFile.trim().isEmpty())
                    return "Map Local 需填响应内容或选本地文件";
                break;
            case "delay":
                if(r.delayMs<=0)return "延迟需大于 0 毫秒";
                break;
            case "block":
                if(!r.arg1.isEmpty()&&!r.arg1.equals("403")&&!r.arg1.equals("empty")
                        &&!r.arg1.equals("disconnect"))
                    return "屏蔽方式只能是 403 / empty / disconnect";
                break;
            case "script": {
                String err=Script.validate(r.arg1);
                if(err!=null)return err;
                break;
            }
            case "mapRemote":
                if(!r.arg1.trim().startsWith("http://")&&!r.arg1.trim().startsWith("https://"))
                    return "Map Remote 目标必须是 http(s):// 开头的 URL（可用 $1 引用正则捕获组）";
                if(!r.arg2.isEmpty()&&!r.arg2.equals("keep")&&!r.arg2.equals("target"))
                    return "Host 策略只能是 keep（保留原 Host）或 target（改目标 Host）";
                break;
            case "reqCrypto": case "respCrypto": {
                String err=Crypto.validate(r.arg1,r.arg2);
                if(err!=null)return err;
                break;
            }
            case "throttle":
                if(r.delayMs<=0&&r.downKbps<=0&&r.upKbps<=0&&r.jitterMs<=0&&r.dropPercent<=0)
                    return "弱网至少设置一项：延迟/抖动/上行/下行/丢包";
                break;
            default: return "未知规则类型: "+r.type;
        }
        return null;
    }
    // ---- JSON export / import ----
    public static String jq(String s){
        StringBuilder sb=new StringBuilder("\"");
        for(char c:(s==null?"":s).toCharArray()){
            switch(c){
                case '"':sb.append("\\\"");break;
                case '\\':sb.append("\\\\");break;
                case '\n':sb.append("\\n");break;
                case '\r':sb.append("\\r");break;
                case '\t':sb.append("\\t");break;
                default:
                    if(c<0x20)sb.append(String.format("\\u%04x",(int)c));
                    else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
    public String toJson(){
        StringBuilder sb=new StringBuilder("{\"app\":\"YuCapture\",\"kind\":\"rewrite-rules\",\"version\":1,\"rules\":[");
        boolean first=true;
        for(Rule r:rules){
            r.normalize();
            if(!first)sb.append(',');first=false;
            sb.append('{')
              .append("\"name\":").append(jq(r.name))
              .append(",\"type\":").append(jq(r.type))
              .append(",\"match\":").append(jq(r.match))
              .append(",\"regex\":").append(r.regex)
              .append(",\"arg1\":").append(jq(r.arg1))
              .append(",\"arg2\":").append(jq(r.arg2))
              .append(",\"group\":").append(jq(r.group))
              .append(",\"methodMatch\":").append(jq(r.methodMatch))
              .append(",\"hostMatch\":").append(jq(r.hostMatch))
              .append(",\"stage\":").append(jq(r.stage))
              .append(",\"priority\":").append(r.priority)
              .append(",\"delayMs\":").append(r.delayMs)
              .append(",\"downKbps\":").append(r.downKbps)
              .append(",\"upKbps\":").append(r.upKbps)
              .append(",\"jitterMs\":").append(r.jitterMs)
              .append(",\"dropPercent\":").append(r.dropPercent)
              .append(",\"mapFile\":").append(jq(r.mapFile))
              .append(",\"enabled\":").append(r.enabled)
              .append(",\"breakpointReq\":").append(r.breakpointReq)
              .append(",\"breakpointResp\":").append(r.breakpointResp)
              .append('}');
        }
        return sb.append("]}").toString();
    }
    /** Import rules from toJson() output. Returns count imported;
     *  invalid entries are skipped. New ids are assigned. */
    public int importJson(String json){
        Object root=Json.parse(json);
        List<Object> arr;
        if(root instanceof List)arr=Json.arr(root);
        else arr=Json.arr(Json.obj(root).get("rules"));
        int n=0;
        for(Object o:arr){
            Map<String,Object> m=Json.obj(o);
            if(m.isEmpty())continue;
            Rule r=new Rule();
            r.id=System.currentTimeMillis()+n;
            r.name=Json.str(m.get("name"));r.type=Json.str(m.get("type"));
            r.match=Json.str(m.get("match"));
            r.regex=Boolean.TRUE.equals(m.get("regex"));
            r.arg1=Json.str(m.get("arg1"));r.arg2=Json.str(m.get("arg2"));
            r.group=Json.str(m.get("group"));
            r.methodMatch=Json.str(m.get("methodMatch"));
            r.hostMatch=Json.str(m.get("hostMatch"));
            r.stage=Json.str(m.get("stage"));
            r.priority=Json.num(m.get("priority"));
            r.delayMs=Json.num(m.get("delayMs"));
            r.downKbps=Json.num(m.get("downKbps"));r.upKbps=Json.num(m.get("upKbps"));
            r.jitterMs=Json.num(m.get("jitterMs"));r.dropPercent=Json.num(m.get("dropPercent"));
            r.mapFile=""; // never import local paths: a crafted rule could point at private files (e.g. CA key)
            // Imported rules start disabled: a crafted file must not
            // silently rewrite traffic / exfiltrate via script rules.
            r.enabled=false;
            r.breakpointReq=Boolean.TRUE.equals(m.get("breakpointReq"));
            r.breakpointResp=Boolean.TRUE.equals(m.get("breakpointResp"));
            r.normalize();
            if(validate(r)!=null)continue;
            rules.add(r);n++;
        }
        return n;
    }
    /** Apply header set/delete. Returns new list. */
    public static List<String[]> applyHeader(List<String[]> headers,String name,String value){
        List<String[]> out=new ArrayList<>();
        String n=name==null?"":name.trim();
        // header injection guard: reject CRLF / colon / spaces in name,
        // CRLF in value (script/rule supplied)
        if(n.isEmpty()||n.contains(":")||n.contains(" ")||n.contains("\r")||n.contains("\n"))
            return new ArrayList<>(headers);
        String v=value==null?"":value;
        if(v.contains("\r")||v.contains("\n"))return new ArrayList<>(headers);
        boolean replaced=false;
        for(String[] h:headers){
            if(h[0].equalsIgnoreCase(n)){
                if(!replaced&&!v.isEmpty()){out.add(new String[]{n,v});replaced=true;}
                // empty value = delete header
            }else out.add(h);
        }
        if(!replaced&&!v.isEmpty())out.add(new String[]{n,v});
        return out;
    }
    static final int MAX_REPLACE_OUT=16*1024*1024;
    public static byte[] applyBodyReplace(byte[] body,String find,String replace,boolean regex){
        if(body==null||find==null||find.isEmpty())return body;
        String s;
        try{
            s=StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(body)).toString();
        }catch(Exception e){return body;} // non-UTF-8: never lossy-replace
        String rep=replace==null?"":replace;
        // expansion cap: estimate worst case for literal replace
        if(!regex&&rep.length()>find.length()){
            long est=(long)s.length()+(long)(s.length()/Math.max(1,find.length()))*(rep.length()-find.length());
            if(est>MAX_REPLACE_OUT)return body;
        }
        if(rep.length()>65536)return body; // replacement string cap
        String out;
        if(regex){
            Pattern p=compiled(find);
            if(p==null)return body;
            try{
                // Stream appendReplacement with running length cap so a
                // per-char match + large replacement cannot OOM before
                // the post-check (replaceAll builds the whole string).
                Matcher m=p.matcher(new DeadlineSeq(s,1000));
                StringBuffer sb=new StringBuffer(Math.min(s.length(),1<<20));
                int hits=0;
                while(m.find()){
                    if(++hits>100000)return body;
                    m.appendReplacement(sb,Matcher.quoteReplacement(expandGroups(rep,m)));
                    if(sb.length()>MAX_REPLACE_OUT)return body;
                }
                m.appendTail(sb);out=sb.toString();
            }catch(Exception e){return body;}
        }else out=s.replace(find,rep);
        if(out.length()>MAX_REPLACE_OUT)return body;
        // No change: return original bytes untouched (UTF-8 round-trip
        // would corrupt binary / non-UTF-8 bodies).
        if(out.equals(s))return body;
        return out.getBytes(StandardCharsets.UTF_8);
    }
    /** Dynamic replacement: $1..$9 = capture groups, $$ = literal $. */
    static String expandGroups(String rep,Matcher m){
        StringBuilder b=new StringBuilder();
        for(int i=0;i<rep.length();i++){
            char c=rep.charAt(i);
            if(c=='$'&&i+1<rep.length()){
                char n=rep.charAt(i+1);
                if(n=='$'){b.append('$');i++;continue;}
                if(n>='1'&&n<='9'){int g=n-'0';if(g<=m.groupCount()&&m.group(g)!=null)b.append(m.group(g));i++;continue;}
            }
            b.append(c);
        }
        return b.toString();
    }
    // persistence
    public synchronized boolean save(File dir){
        try{
            // atomic temp-file + rename (see Store.atomicWrite): a kill
            // mid-save must not truncate rules.bin
            Store.atomicWrite(new File(dir,"rules.bin"),o->{
                o.writeInt(rules.size());
                for(Rule r:rules)o.writeObject(r);
            });
            return true;
        }catch(Exception e){return false;}
    }
    public synchronized void load(File dir){
        File f=new File(dir,"rules.bin");
        if(!f.exists())return;
        try(ObjectInputStream o=new ObjectInputStream(new BufferedInputStream(new FileInputStream(f)))){
            try{ // ObjectInputFilter via reflection (not in Android API surface)
                Class<?> cfg=Class.forName("java.io.ObjectInputFilter$Config");
                Object filter=cfg.getMethod("createFilter",String.class).invoke(null,
                    "com.yuez.yucapture.core.Rules$Rule;java.lang.String;java.lang.Number;java.lang.Boolean;!*");
                Class<?> oif=Class.forName("java.io.ObjectInputFilter");
                o.getClass().getMethod("setObjectInputFilter",oif).invoke(o,filter);
            }catch(Throwable ignored){}
            int n=o.readInt();
            if(n<0||n>10000)throw new IOException("bad rule count: "+n);
            List<Rule> loaded=new ArrayList<>();
            for(int i=0;i<n;i++)loaded.add((Rule)o.readObject());
            for(Rule r:loaded)r.normalize();
            rules.clear();rules.addAll(loaded);
        }catch(Exception e){Store.backupCorrupt(f);}
    }
    // ---- breakpoint coordination ----
    public static final class Pending {
        public long id; public String stage; // 请求/响应
        public Record record;
        public volatile String decision=""; // 放行/中断
        public volatile String editedMethod,editedUrl;
        public volatile List<String[]> editedHeaders;
        public volatile byte[] editedBody;
        public volatile int editedStatus;
        // Current to-be-sent headers/body (after rewrite rules), shown in
        // the dialog so unedited release does not revert rule changes.
        public volatile List<String[]> currentHeaders;
        public volatile byte[] currentBody;
        public volatile long deadlineAt=0;
        final CountDownLatch latch=new CountDownLatch(1);
        public final java.util.concurrent.atomic.AtomicBoolean decided=
                new java.util.concurrent.atomic.AtomicBoolean(false);
    }
    public final List<Pending> pendings=new CopyOnWriteArrayList<>();
    public interface BreakpointListener{void onPending(Pending p);}
    public volatile BreakpointListener bpListener;
    private long nextBp=1;
    /** Blocks the proxy thread until UI decides or timeout (auto-release). */
    public Pending awaitBreakpoint(String stage,Record record){
        return awaitBreakpoint(stage,record,null,null);
    }
    public Pending awaitBreakpoint(String stage,Record record,
                                   List<String[]> curHeaders,byte[] curBody){
        Pending p=new Pending();
        synchronized(this){p.id=nextBp++;}
        p.stage=stage;p.record=record;p.currentHeaders=curHeaders;p.currentBody=curBody;
        p.deadlineAt=System.currentTimeMillis()
                +Math.max(5,breakpointTimeoutSec)*1000L;
        pendings.add(p);
        if(bpListener!=null)bpListener.onPending(p);
        try{p.latch.await(Math.max(5,breakpointTimeoutSec),TimeUnit.SECONDS);}
        catch(InterruptedException ignored){}
        pendings.remove(p);
        if(p.decided.compareAndSet(false,true)){p.decision="放行";p.latch.countDown();}
        else {try{p.latch.await(2,TimeUnit.SECONDS);}catch(InterruptedException ignored){}
              if(p.decision==null||p.decision.isEmpty())p.decision="放行";}
        return p;
    }
    /** First decision wins; later clicks (e.g. after timeout auto-release
     *  already resumed the proxy thread) are ignored. Returns applied. */
    /** Release all pendings (capture stop): interrupt, do not forward. */
    public void releaseAll(String decision){
        for(Pending p:new ArrayList<>(pendings))decide(p,decision);
    }
    public boolean decide(Pending p,String decision){
        synchronized(p){if(p.decided.get())return false;p.decision=decision;p.decided.set(true);}
        p.latch.countDown();
        return true;
    }
    public boolean needsBreakpoint(String url,boolean isRequest){
        return needsBreakpoint(url,null,null,isRequest);
    }
    public boolean needsBreakpoint(String url,String method,String host,boolean isRequest){
        if(!breakpointsOn)return false;
        for(Rule r:matching(url,method,host,null)){
            if(isRequest&&r.breakpointReq)return true;
            if(!isRequest&&r.breakpointResp)return true;
        }
        return false;
    }
}
