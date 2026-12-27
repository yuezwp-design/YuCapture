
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
            if(stage==null||!(stage.equals("request")||stage.equals("response")||stage.equals("both")))stage=stageOf(type); // imported/legacy junk stage would silently never match
            if(delayMs<0)delayMs=0; if(delayMs>30000)delayMs=30000;
            if(downKbps<0)downKbps=0; if(downKbps>10000000)downKbps=10000000;
            if(upKbps<0)upKbps=0; if(upKbps>10000000)upKbps=10000000;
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
    // Precompiled: compiled() runs per request per regex rule, and
    // recompiling these two heuristics each time defeated the cache.
    private static final Pattern DANGER1=
        Pattern.compile("\\([^()]*[+*][^()]*\\)\\s*[+*]");
    private static final Pattern DANGER2=
        Pattern.compile("\\([^()]*\\|[^()]*\\)\\s*[+*]");
    static boolean dangerousRegex(String regex){
        if(regex==null)return false;
        // Heuristics run on the blanked form too: ([+*])+ is a
        // character class, not a nested quantifier.
        String blanked=blankEscapesAndClasses(regex);
        if(DANGER1.matcher(blanked).find())return true;
        if(blanked.contains(")+")&&blanked.contains("|")
            &&DANGER2.matcher(blanked).find())return true;
        // The two heuristics missed (a|aa)* (star, not plus),
        // ((a+))+ (nested parens) and (a+){2,} (brace quantifier):
        // all classic catastrophic shapes. Scan groups properly:
        // a quantified group whose body itself contains a
        // quantifier or alternation is rejected. Escapes and
        // character classes are blanked first so ([+*])+ and
        // (a\|b)+ are not false positives.
        String t=blanked;
        java.util.Deque<Integer> stack=new java.util.ArrayDeque<>();
        for(int i=0;i<t.length();i++){
            char c=t.charAt(i);
            if(c=='(')stack.push(i);
            else if(c==')'&&!stack.isEmpty()){
                int open=stack.pop();
                boolean quantified=i+1<t.length()
                    &&(t.charAt(i+1)=='+'||t.charAt(i+1)=='*'
                        ||(t.charAt(i+1)=='{'&&i+2<t.length()
                            &&Character.isDigit(t.charAt(i+2))));
                if(quantified){
                    String body=t.substring(open+1,i);
                    // '?' past position 0 is a quantifier; at 0 it
                    // is (?:...) / (?=...) group syntax.
                    if(body.indexOf('+')>=0||body.indexOf('*')>=0
                            ||body.indexOf('|')>=0
                            ||body.indexOf('?',1)>=0
                            ||body.indexOf('{')>=0)return true;
                }
            }
        }
        return false;
    }
    private static String blankEscapesAndClasses(String regex){
        StringBuilder sb=new StringBuilder(regex.length());
        boolean inClass=false;
        for(int i=0;i<regex.length();i++){
            char c=regex.charAt(i);
            if(c=='\\'&&i+1<regex.length()){sb.append("  ");i++;continue;}
            if(c=='[')inClass=true;
            else if(c==']')inClass=false;
            sb.append(inClass?' ':c);
        }
        return sb.toString();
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
        return matches(r,url,null);
    }
    boolean matches(Rule r,String url,String urlLower){
        String match=r.match;
        if(match==null||match.trim().isEmpty())return true;
        if(url==null)return false;
        if(r.regex){
            Pattern p=compiled(match);
            if(p==null)return false;
            try{return p.matcher(new DeadlineSeq(url,200)).find();}
            catch(Exception e){return false;}
        }
        // matching() lowers the URL once for all rules instead of
        // re-lowering it per rule on every captured request.
        String ul=urlLower!=null?urlLower:url.toLowerCase(Locale.ROOT);
        return ul.contains(match.trim().toLowerCase(Locale.ROOT));
    }
    public List<Rule> matching(String url){return matching(url,null,null,null);}
    /** Rules matching URL + method + host + stage, priority order
     *  (smaller priority first, list order breaks ties). Null method/host/
     *  stage means "don't filter on it" (legacy callers/tests). */
    public List<Rule> matching(String url,String method,String host,String stage){
        List<Rule> out=new ArrayList<>();
        String urlLower=url==null?null:url.toLowerCase(Locale.ROOT);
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
                // CONNECT/URL hosts arrive as example.com. or
                // example.com:8080; neither matched a plain
                // hostMatch, so the rule silently never fired.
                if(hm.length()>1&&hm.endsWith("."))
                    hm=hm.substring(0,hm.length()-1);
                if(h.length()>1&&h.endsWith("."))
                    h=h.substring(0,h.length()-1);
                int colon=h.lastIndexOf(':');
                if(colon>0&&h.indexOf(':')==colon
                        &&h.substring(colon+1).matches("[0-9]+"))
                    h=h.substring(0,colon);
                boolean ok;
                if(hm.startsWith("*.")){
                    String bare=hm.substring(2);
                    // *.com would suffix-match the whole TLD; a
                    // wildcard needs a real domain (or *.localhost).
                    ok=(bare.contains(".")||bare.equals("localhost"))
                        &&(h.endsWith(hm.substring(1))||h.equals(bare));
                }else if(!hm.contains(".")){
                    // Single label (com / localhost / intranet name):
                    // exact host only, never a TLD-wide suffix match
                    // (hostMatch=com used to fire on every .com).
                    ok=h.equals(hm);
                }else ok=h.equals(hm)||h.endsWith("."+hm);
                if(!ok)continue;
            }
            if(matches(r,url,urlLower))out.add(r);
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
    static boolean hasCtlOrSpace(String s){
        if(s==null)return false;
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(c<=' '||c==0x7f)return true;
        }
        return false;
    }
    /** Real target-URL check for redirect/mapRemote: scheme alone let
     *  http:// , https://?x=1, :99999 and [::1 through validate, and the
     *  rule then silently never applied (or emitted a broken Location).
     *  mapRemote $1/${name} placeholders are substituted before parsing.
     *  Returns error text or null. */
    static String validateTargetUrl(String raw,boolean mapRemote){
        String t=raw==null?"":raw.trim();
        String low=t.toLowerCase(Locale.ROOT);
        if(!low.startsWith("http://")&&!low.startsWith("https://"))
            return mapRemote
                ?"Map Remote 目标必须是 http(s):// 开头的 URL（可用 $1 引用正则捕获组）"
                :"重定向目标必须是 http(s):// 开头的 URL";
        if(hasCtlOrSpace(t))
            return (mapRemote?"Map Remote":"重定向")+"目标不能含空格或控制字符";
        if(mapRemote&&t.indexOf('#')>=0)
            return "Map Remote 目标不能含 #fragment（不会发送到目标）";
        String probe=mapRemote
            ?t.replaceAll("\\$\\{[^}]*\\}","1").replaceAll("\\$[0-9]","1"):t;
        java.net.URI uri;
        try{uri=new java.net.URI(probe);}
        catch(Exception e){return (mapRemote?"Map Remote":"重定向")+"目标 URL 不合法: "+t;}
        String auth=uri.getRawAuthority();
        if(auth==null||auth.isEmpty())
            return (mapRemote?"Map Remote":"重定向")+"目标缺少主机: "+t;
        int at=auth.lastIndexOf('@');
        String hostPort=at>=0?auth.substring(at+1):auth;
        String host;String portStr=null;
        if(hostPort.startsWith("[")){
            int close=hostPort.indexOf(']');
            if(close<0)return (mapRemote?"Map Remote":"重定向")+"目标 IPv6 主机不合法: "+t;
            host=hostPort.substring(1,close);
            String rest=hostPort.substring(close+1);
            if(!rest.isEmpty()){
                if(!rest.startsWith(":"))return (mapRemote?"Map Remote":"重定向")+"目标 URL 不合法: "+t;
                portStr=rest.substring(1);
            }
            // Bracketed host must be a real IPv6 literal.
            if(!host.contains(":")||!host.matches("[0-9a-fA-F:.]+"))
                return (mapRemote?"Map Remote":"重定向")+"目标 IPv6 主机不合法: "+t;
            try{java.net.InetAddress.getByName(host);}
            catch(Exception e){return (mapRemote?"Map Remote":"重定向")+"目标 IPv6 主机不合法: "+t;}
        }else{
            int colon=hostPort.lastIndexOf(':');
            if(colon>=0){host=hostPort.substring(0,colon);portStr=hostPort.substring(colon+1);}
            else host=hostPort;
            if(host.isEmpty())
                return (mapRemote?"Map Remote":"重定向")+"目标缺少主机: "+t;
            // mapRemote is applied via URI.getHost() at runtime, which is
            // null for underscore/IDN hosts: such a rule can never fire,
            // so reject it here instead of saving a fake rule. Redirect
            // only emits a Location header, so underscore/IDN stays legal.
            if(mapRemote&&uri.getHost()==null)
                return "Map Remote 目标主机不合法（不支持下划线/中文主机名）: "+host;
            if(!mapRemote&&host.matches(".*[\\s\\u0000-\\u001f\\u007f].*"))
                return "重定向目标主机不合法: "+host;
        }
        if(portStr!=null){
            if(!portStr.matches("[0-9]+"))
                return (mapRemote?"Map Remote":"重定向")+"目标端口不合法: "+portStr;
            long p;
            try{p=Long.parseLong(portStr);}catch(Exception e){p=-1;}
            if(p<1||p>65535)
                return (mapRemote?"Map Remote":"重定向")+"目标端口需在 1-65535: "+portStr;
        }
        return null;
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
    /** Map Remote $1 / ${name} placeholders must be expandable at
     *  runtime: validate used to accept ${name} (and placeholders on
     *  non-regex rules / unknown groups) that the runtime then left
     *  unexpanded and silently forwarded to the original address
     *  (batchF H4). $$ is an escaped literal dollar. */
    static String validateMapRemotePlaceholders(Rule r){
        String t=r.arg1==null?"":r.arg1;
        java.util.regex.Pattern pat=r.regex?compiled(r.match):null;
        java.util.Set<String> named=new java.util.HashSet<>();
        if(r.match!=null){
            java.util.regex.Matcher nm=java.util.regex.Pattern
                .compile("\\(\\?<([A-Za-z][A-Za-z0-9_]*)>").matcher(r.match);
            while(nm.find())named.add(nm.group(1));
        }
        int groups=pat==null?-1:pat.matcher("").groupCount();
        for(int i=0;i<t.length();i++){
            if(t.charAt(i)!='$'||i+1>=t.length())continue;
            char n=t.charAt(i+1);
            if(n=='$'){i++;continue;}
            if(n=='{'){
                int close=t.indexOf('}',i+2);
                if(close<0)return "Map Remote 占位符 ${...} 缺少 }";
                String name=t.substring(i+2,close);
                if(!name.matches("[A-Za-z][A-Za-z0-9_]*"))
                    return "Map Remote 占位符名称不合法: ${"+name+"}";
                if(!r.regex)
                    return "Map Remote 使用 ${"+name+"} 需开启正则匹配并在匹配中命名捕获组";
                if(pat==null)return "Map Remote 使用占位符需填写有效的 URL 正则";
                if(!named.contains(name))
                    return "Map Remote 占位符 ${"+name+"} 在匹配正则中没有同名捕获组";
                i=close;continue;
            }
            if(Character.isDigit(n)){
                if(!r.regex)
                    return "Map Remote 使用 $"+n+" 需开启正则匹配";
                if(pat==null)return "Map Remote 使用占位符需填写有效的 URL 正则";
                int j=i+1;while(j<t.length()&&Character.isDigit(t.charAt(j)))j++;
                boolean ok=false;
                for(int k=j;k>i+1;k--){
                    long g;
                    try{g=Long.parseLong(t.substring(i+1,k));}
                    catch(Exception e){continue;}
                    if(g<=groups){ok=true;break;}
                }
                if(!ok)return "Map Remote 占位符 $"+t.substring(i+1,j)
                    +" 超出匹配正则的捕获组数 "+groups;
                i=j-1;
            }
        }
        return null;
    }
    public static String validate(Rule r){
        r.normalize();
        // Stage must match the action, otherwise the rule silently never fires.
        boolean reqOnly=r.type.equals("redirect")||r.type.equals("block")||r.type.equals("mapRemote")
            ||r.type.equals("mapLocal")||r.type.equals("reqHeader")||r.type.equals("reqBody")
            ||r.type.equals("reqCrypto");
        boolean respOnly=r.type.equals("respHeader")||r.type.equals("respBody")
            ||r.type.equals("status")||r.type.equals("respCrypto");
        // Method/host filters that can never match make a fake rule:
        // reject at save instead of silently never firing.
        if(!r.methodMatch.trim().isEmpty()){
            // Split on commas keeping empties: "GET,,POST" / "GET," /
            // "," used to pass validate (split "[,\\s]+" swallows empty
            // names) and "," then never matched anything (fake rule).
            for(String part:r.methodMatch.split(",",-1)){
                if(part.trim().isEmpty())
                    return "方法条件有空项: "+r.methodMatch+"（多个方法用逗号分隔，不要多写逗号）";
                for(String m:part.trim().split("\\s+"))
                    if(!m.matches("[A-Za-z][A-Za-z0-9_-]{0,19}"))
                        return "方法条件不合法: "+m+"（多个方法用逗号分隔）";
            }
        }
        if(!r.hostMatch.trim().isEmpty()){
            String hm=r.hostMatch.trim().toLowerCase(Locale.ROOT);
            String bare=hm.startsWith("*.")?hm.substring(2):hm;
            if(bare.isEmpty()||bare.length()>253||bare.contains("..")
                    ||!bare.matches("[a-z0-9._-]+")||bare.startsWith(".")||bare.startsWith("-")
                    ||bare.endsWith(".")||bare.endsWith("-"))
                return "主机条件不合法: "+r.hostMatch+"（填域名或 *.域名）";
            // Single-label suffix (com / *.com) would hit the whole
            // TLD; localhost stays legal as an exact/local name.
            if(!bare.contains(".")&&!bare.equals("localhost"))
                return "主机条件需填完整域名（如 example.com 或 *.example.com），单标签会命中整个顶级域: "+r.hostMatch;
        }
        if(reqOnly&&r.stage.equals("response"))return "该动作只能在请求阶段执行";
        if(respOnly&&r.stage.equals("request"))return "该动作只能在响应阶段执行";
        if(r.regex&&!r.match.trim().isEmpty()&&compiled(r.match)==null)
            return "URL 正则无效或过长";
        switch(r.type){
            case "redirect": {
                String err=validateTargetUrl(r.arg1,false);
                if(err!=null)return err;
                break; }
            case "status":
                try{int c=Integer.parseInt(r.arg1.trim());
                    if(c<100||c>599)return "状态码需在 100-599";
                }catch(Exception e){return "状态码必须是数字";}
                break;
            case "reqHeader": case "respHeader": {
                // Multi-line arg1 mode ignores arg2 entirely; a filled
                // arg2 used to be silently dropped (fake rule).
                if(r.arg1.contains("\n")&&!r.arg2.isEmpty())
                    return "多行头模式下参数2不生效：请清空参数2，或改成单行头名+参数2填头值";
                java.util.List<String[]> pairs=headerPairs(r);
                if(pairs.isEmpty())return "头名称不能为空";
                for(String[] kv:pairs){
                    // applyHeader rejects these silently; validate must
                    // catch them or the saved rule never applies (fake).
                    if(kv[0].isEmpty()||!kv[0].matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+"))
                        return "头名称不合法: "+kv[0];
                    // Mirror applyHeader's CTL guard exactly (tab stays
                    // legal): \u0001 etc. passed validate before and the
                    // header was then silently not applied.
                    for(int i=0;i<kv[1].length();i++){
                        char c=kv[1].charAt(i);
                        if((c<0x20&&c!='\t')||c==0x7f)
                            return "头值不能含控制字符: "+kv[0];
                    }
                }
                break; }
            case "reqBody": case "respBody":
                if(r.arg1.isEmpty())return "查找文本不能为空";
                // applyBodyReplace silently returns the original body
                // past this cap; reject at save instead of a fake rule.
                if(r.arg2.length()>65536)
                    return "替换文本过长（上限 65536 字符，当前 "+r.arg2.length()+"）";
                if(r.regex&&compiled(r.arg1)==null)
                    return "Body 正则无效或过长（上限 512 字符）";
                break;
            case "mapLocal":
                if(r.arg1.isEmpty()&&r.mapFile.trim().isEmpty())
                    return "Map Local 需填响应内容或选本地文件";
                break;
            case "delay":
                // stage=both is legal: Proxy executes delay only in the
                // request stage for both (once, one hit), response-stage
                // loops skip both-rules. See Proxy delay sites.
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
            case "mapRemote": {
                String err=validateTargetUrl(r.arg1,true);
                if(err!=null)return err;
                err=validateMapRemotePlaceholders(r);
                if(err!=null)return err;
                if(!r.arg2.isEmpty()&&!r.arg2.equals("keep")&&!r.arg2.equals("target"))
                    return "Host 策略只能是 keep（保留原 Host）或 target（改目标 Host）";
                break; }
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
        String t=s==null?"":s;
        StringBuilder sb=new StringBuilder("\"");
        for(int i=0;i<t.length();i++){
            char c=t.charAt(i);
            switch(c){
                case '"':sb.append("\\\"");break;
                case '\\':sb.append("\\\\");break;
                case '\n':sb.append("\\n");break;
                case '\r':sb.append("\\r");break;
                case '\t':sb.append("\\t");break;
                default:{
                    // Lone surrogate written raw becomes U+FFFD in the
                    // exported UTF-8 file and reimports as a different
                    // rule name/match; escape it (Json.stringify does).
                    boolean lone=(Character.isHighSurrogate(c)
                            &&(i+1>=t.length()||!Character.isLowSurrogate(t.charAt(i+1))))
                        ||(Character.isLowSurrogate(c)
                            &&(i==0||!Character.isHighSurrogate(t.charAt(i-1))));
                    if(c<0x20||lone)sb.append(String.format("\\u%04x",(int)c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }
    /** Placeholder body for a file-type mapLocal rule in exported JSON:
     *  the local path is never exported, and an empty arg1 made the rule
     *  fail validate on import and silently vanish (count just dropped
     *  by one). The placeholder keeps the rule visible (imported rules
     *  start disabled) and tells the user to re-pick the file. */
    public static final String MAPLOCAL_FILE_PLACEHOLDER=
        "【文件型 Map Local 规则：本地文件未随导出，导入后请重新选择本地文件】";
    /** Last importJson() outcome detail for UI/tests: how many entries
     *  were skipped as invalid and how many file-type mapLocal rules
     *  need their file re-picked. importJson's int return is unchanged. */
    public volatile int lastImportSkipped=0;
    public volatile int lastImportMapFileOmitted=0;
    public volatile String lastImportNote="";
    public String toJson(){
        StringBuilder sb=new StringBuilder("{\"app\":\"YuCapture\",\"kind\":\"rewrite-rules\",\"version\":1,\"rules\":[");
        boolean first=true;
        for(Rule r:rules){
            r.normalize();
            if(!first)sb.append(',');first=false;
            boolean fileType=r.type.equals("mapLocal")&&!r.mapFile.trim().isEmpty();
            sb.append('{')
              .append("\"name\":").append(jq(r.name))
              .append(",\"type\":").append(jq(r.type))
              .append(",\"match\":").append(jq(r.match))
              .append(",\"regex\":").append(r.regex)
              .append(",\"arg1\":").append(jq(
                  fileType&&r.arg1.isEmpty()?MAPLOCAL_FILE_PLACEHOLDER:r.arg1))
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
              // Never export the local file path: it leaks device
              // layout in a shared rules file and import strips it
              // anyway, so exporting it only misled round-trips.
              // mapFileOmitted marks the loss explicitly so import can
              // count/report it instead of silently dropping the rule.
              .append(",\"mapFile\":").append(jq(""))
              .append(",\"mapFileOmitted\":").append(fileType)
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
        int n=0,skipped=0,mapFileOmitted=0;
        // Cap one import: matching() runs per request, an unbounded
        // crafted file would slow every capture. Ids must not collide
        // with existing rules (edit/delete/enable act by id) nor within
        // the batch when two imports land in the same millisecond.
        java.util.Set<Long> usedIds=new java.util.HashSet<>();
        for(Rule e:rules)usedIds.add(e.id);
        long nextId=System.currentTimeMillis();
        for(Object o:arr){
            if(n>=500){skipped++;continue;}
            Map<String,Object> m=Json.obj(o);
            if(m.isEmpty()){skipped++;continue;}
            Rule r=new Rule();
            while(usedIds.contains(nextId))nextId++;
            r.id=nextId++;usedIds.add(r.id);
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
            // File-type mapLocal: path never travels in the file (new
            // exports carry mapFileOmitted + placeholder arg1; old
            // exports have empty arg1/mapFile and used to fail validate
            // and silently vanish). Keep the rule, disabled, with the
            // placeholder body, and count it for the import report.
            boolean omitted=Boolean.TRUE.equals(m.get("mapFileOmitted"))
                ||(r.type.equals("mapLocal")&&r.arg1.isEmpty());
            if(r.type.equals("mapLocal")&&omitted){
                mapFileOmitted++;
                if(r.arg1.isEmpty())r.arg1=MAPLOCAL_FILE_PLACEHOLDER;
            }
            if(validate(r)!=null){skipped++;continue;}
            rules.add(r);n++;
        }
        lastImportSkipped=skipped;
        lastImportMapFileOmitted=mapFileOmitted;
        StringBuilder note=new StringBuilder();
        if(mapFileOmitted>0)note.append(mapFileOmitted)
            .append(" 条文件型 Map Local 规则需重新选择本地文件（已导入为禁用占位规则）");
        if(skipped>0){
            if(note.length()>0)note.append("；");
            note.append(skipped).append(" 条规则无效已跳过");
        }
        lastImportNote=note.toString();
        return n;
    }
    /** Apply header set/delete. Returns new list. */
    public static List<String[]> applyHeader(List<String[]> headers,String name,String value){
        List<String[]> out=new ArrayList<>();
        String n=name==null?"":name.trim();
        // header injection guard: reject CRLF / colon / spaces in name,
        // CRLF in value (script/rule supplied)
        // RFC 7230 token: anything else (space, @, non-ASCII, controls)
        // would emit a malformed header line downstream.
        if(!n.matches("[!#$%&'*+\\-.^_`|~0-9A-Za-z]+"))
            return headers==null?out:new ArrayList<>(headers);
        String v=value==null?"":value;
        for(int i=0;i<v.length();i++){
            char c=v.charAt(i);
            if((c<0x20&&c!='\t')||c==0x7f)return headers==null?out:new ArrayList<>(headers);
        }
        boolean replaced=false;
        if(headers==null){
            if(!v.isEmpty())out.add(new String[]{n,v});
            return out;
        }
        for(String[] h:headers){
            if(h==null||h.length<2||h[0]==null)continue;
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
    /** Dynamic replacement: $1..$9, ${10}/${name} = capture groups,
     *  $$ = literal $. $10 uses group 10 when it exists. */
    static String expandGroups(String rep,Matcher m){
        StringBuilder b=new StringBuilder();
        for(int i=0;i<rep.length();i++){
            char c=rep.charAt(i);
            if(c=='$'&&i+1<rep.length()){
                char n=rep.charAt(i+1);
                if(n=='$'){b.append('$');i++;continue;}
                if(n=='{'){
                    int e=rep.indexOf('}',i+2);
                    if(e>i+2){
                        String name=rep.substring(i+2,e);
                        try{
                            String v=name.matches("\\d+")
                                ?m.group(Integer.parseInt(name)):m.group(name);
                            if(v!=null)b.append(v);
                        }catch(Exception ignored){}
                        i=e;continue;
                    }
                }
                if(n>='0'&&n<='9'){
                    int g=n-'0',adv=1;
                    if(i+2<rep.length()&&Character.isDigit(rep.charAt(i+2))){
                        int g2=g*10+(rep.charAt(i+2)-'0');
                        if(g2<=m.groupCount()){g=g2;adv=2;}
                    }
                    if(g<=m.groupCount()&&m.group(g)!=null)b.append(m.group(g));
                    i+=adv;continue;
                }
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
        int timeoutSec=Math.max(5,Math.min(600,breakpointTimeoutSec));
        p.deadlineAt=System.currentTimeMillis()+timeoutSec*1000L;
        pendings.add(p);
        if(bpListener!=null){
            try{bpListener.onPending(p);}
            catch(Throwable t){
                // UI listener died: no one can decide, so release
                // now instead of leaking the pending entry and
                // throwing into the proxy thread.
                decide(p,"放行");
            }
        }
        try{p.latch.await(timeoutSec,TimeUnit.SECONDS);}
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
