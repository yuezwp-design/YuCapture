
package com.yuez.yucapture.core;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;
/** Search / filter / sort / body formatting. Pure logic, unit-tested. */
public final class Query {
    private Query(){}
    public static final class Filter {
        public String text=""; public boolean caseSensitive=false, regex=false;
        public Set<String> methods=new HashSet<>();
        public Set<Integer> codeBuckets=new HashSet<>(); //2,3,4,5,0=failed/bypass
        public Set<String> types=new HashSet<>(); //json,JS,img,globe,file,link
        public boolean onlyFailed=false;
        public Set<String> sessions=new HashSet<>(); // HTTP/HTTPS/WebSocket/SSE
        public Set<String> protocols=new HashSet<>(); // HTTP1/HTTP2
        public boolean isEmpty(){return text.isEmpty()&&methods.isEmpty()&&codeBuckets.isEmpty()&&types.isEmpty()&&!onlyFailed&&sessions.isEmpty()&&protocols.isEmpty();}
        /** Set by apply(): non-empty when regex mode has an invalid pattern
         *  (result is then empty, never a silent plain-text fallback). */
        public String regexError="";
    }
    public static List<Record> apply(List<Record> src, Filter f, String sortField, boolean reverse){
        List<Record> out=new ArrayList<>();
        Pattern pat=null;
        if(f!=null){
            f.regexError="";
            if(f.regex&&!f.text.isEmpty()){
                if(f.text.length()>512){f.regexError="正则过长（上限512）";return out;}
                if(Rules.dangerousRegex(f.text)){f.regexError="正则含嵌套量词，可能灾难性回溯，已拒绝";return out;}
                try{pat=Pattern.compile(f.text,f.caseSensitive?0:Pattern.CASE_INSENSITIVE);}
                catch(Exception e){
                    f.regexError=e.getMessage()==null?e.toString():e.getMessage();
                    return out; // invalid regex matches nothing; UI shows regexError
                }
            }
        }
        long deadline=System.currentTimeMillis()+3000;
        // Precompute needle bytes/skip once: bodyContains used to
        // re-encode the needle and rebuild the skip table for every
        // record body (5000x per search keystroke).
        Needle needle=(f!=null&&!f.text.isEmpty()&&pat==null)
            ?new Needle(f.text,f.caseSensitive):null;
        for(Record r:src){
            if(f!=null&&!f.text.isEmpty()&&System.currentTimeMillis()>deadline){
                f.regexError="搜索超时，结果可能不完整（已扫 "+out.size()+" 条命中）";
                break;
            }
            if(f!=null){
                if(f.onlyFailed&&!("失败".equals(r.state)||r.statusCode>=400))continue;
                if(!f.methods.isEmpty()&&!f.methods.contains(nz(r.method).toUpperCase(Locale.ROOT)))continue;
                if(!f.codeBuckets.isEmpty()){
                    int b=r.statusCode>=100?r.statusCode/100:0;
                    if(!f.codeBuckets.contains(b))continue;
                }
                if(!f.types.isEmpty()&&!f.types.contains(r.typeKind()))continue;
                if(!f.sessions.isEmpty()){
                    String sess="WebSocket".equals(r.protocol)?"WebSocket"
                        :"SSE".equals(r.protocol)?"SSE"
                        :"https".equals(r.scheme)?"HTTPS":"HTTP";
                    if(!f.sessions.contains(sess))continue;
                }
                if(!f.protocols.isEmpty()){
                    String proto="h2".equals(r.protocol)?"HTTP2":"HTTP1";
                    if(!f.protocols.contains(proto))continue;
                }
                if(!f.text.isEmpty()&&!matches(r,f,pat,needle))continue;
            }
            out.add(r);
        }
        Comparator<Record> cmp=comparator(sortField);
        // Home refresh re-applies this every 250ms during capture; the
        // record list is normally already in ID order, so an O(n)
        // sortedness check usually skips the O(n log n) sort entirely.
        boolean asc=true,desc=true;
        for(int i=1;i<out.size()&&(asc||desc);i++){
            int c=cmp.compare(out.get(i-1),out.get(i));
            if(c>0)asc=false;
            if(c<0)desc=false;
        }
        if(reverse){
            if(desc)return out;
            if(!asc)out.sort(cmp);
            Collections.reverse(out);
        }else if(!asc)out.sort(cmp);
        return out;
    }
    static final class Needle{
        final String text;final boolean caseSensitive;
        final byte[] bytes;final int[] pat;final int[] skip;
        final boolean nonAscii;
        Needle(String raw,boolean cs){
            caseSensitive=cs;
            text=cs?raw:raw.toLowerCase(Locale.ROOT);
            boolean na=false;
            for(int i=0;i<text.length();i++)if(text.charAt(i)>127)na=true;
            nonAscii=na;
            bytes=text.getBytes(StandardCharsets.UTF_8);
            pat=new int[bytes.length];
            for(int i=0;i<bytes.length;i++)pat[i]=fold(bytes[i]&0xff,cs);
            skip=new int[256];
            Arrays.fill(skip,Math.max(1,bytes.length));
            for(int i=0;i<bytes.length-1;i++)skip[pat[i]]=bytes.length-1-i;
        }
    }
    static boolean matches(Record r,Filter f,Pattern pat){return matches(r,f,pat,null);}
    static boolean matches(Record r,Filter f,Pattern pat,Needle nd){
        // Cheap fields first; bodies searched as bytes without decoding
        // (5000-record text search was ~470ms decoding every body).
        String head=nz(r.method)+" "+nz(r.url)+" "+nz(r.host)+" "+nz(r.appName)+" "+r.statusCode+" "+nz(r.state)+" "+nz(r.note)+" "+nz(r.remark);
        if(pat!=null){
            try{
                if(pat.matcher(new Rules.DeadlineSeq(head,100)).find())return true;
                if(pat.matcher(new Rules.DeadlineSeq(headersText(r.reqHeaders),100)).find())return true;
                if(pat.matcher(new Rules.DeadlineSeq(headersText(r.respHeaders),100)).find())return true;
                String rb=r.reqBody==null?"":new String(r.reqBody,0,Math.min(r.reqBody.length,65536),StandardCharsets.UTF_8);
                String sb=r.respBody==null?"":new String(r.respBody,0,Math.min(r.respBody.length,65536),StandardCharsets.UTF_8);
                return pat.matcher(new Rules.DeadlineSeq(rb,200)).find()
                    || pat.matcher(new Rules.DeadlineSeq(sb,200)).find();
            }catch(Exception e){return false;} // regex timeout: no match, no ANR
        }
        Needle needle=nd!=null?nd:new Needle(f.text,f.caseSensitive);
        if(contains(head,needle.text,f.caseSensitive))return true;
        if(headersContain(r.reqHeaders,needle.text,f.caseSensitive))return true;
        if(headersContain(r.respHeaders,needle.text,f.caseSensitive))return true;
        return bodyContains(r.reqBody,needle)
            || bodyContains(r.respBody,needle);
    }
    static boolean contains(String hay,String needleLowerOrRaw,boolean caseSensitive){
        if(caseSensitive)return hay.contains(needleLowerOrRaw);
        // ASCII ignore-case scan without lowercasing (allocating) the
        // whole haystack per record; non-ASCII falls back to Unicode
        // lowercasing for correctness.
        int n=needleLowerOrRaw.length();
        if(n==0)return true;
        boolean ascii=true;
        for(int i=0;i<n;i++)if(needleLowerOrRaw.charAt(i)>127)ascii=false;
        if(!ascii)return hay.toLowerCase(Locale.ROOT).contains(needleLowerOrRaw);
        for(int i=0;i+n<=hay.length();i++){
            int j=0;
            while(j<n){
                char c=hay.charAt(i+j);
                if(c>='A'&&c<='Z')c=(char)(c+32);
                if(c!=needleLowerOrRaw.charAt(j))break;
                j++;
            }
            if(j==n)return true;
        }
        return false;
    }
    static boolean headersContain(List<String[]> hs,String needle,boolean caseSensitive){
        if(hs==null)return false;
        for(String[] h:hs){
            if(h==null||h.length==0)continue;
            if(contains(nz(h[0]),needle,caseSensitive))return true;
            if(h.length>1&&contains(nz(h[1]),needle,caseSensitive))return true;
        }
        return false;
    }
    static int fold(int c,boolean caseSensitive){
        return (!caseSensitive&&c>='A'&&c<='Z')?c+32:c;
    }
    static boolean bodyContains(byte[] body,String needle,boolean caseSensitive){
        if(needle==null||needle.isEmpty())return false;
        return bodyContains(body,new Needle(needle,caseSensitive));
    }
    static boolean bodyContains(byte[] body,Needle nd){
        if(body==null||body.length==0||nd==null||nd.bytes.length==0)return false;
        // Non-ASCII case-insensitive: ASCII byte folding cannot match
        // e.g. needle "ä" against body "Ä" (UTF-8 differs beyond A-Z),
        // so decode (bounded) and Unicode-lowercase. The old code
        // silently missed those body hits while head search found them.
        if(nd.nonAscii&&!nd.caseSensitive){
            int cap=Math.min(body.length,1024*1024);
            String s=new String(body,0,cap,StandardCharsets.UTF_8);
            return s.toLowerCase(Locale.ROOT).contains(nd.text);
        }
        // Boyer-Moore-Horspool over UTF-8 bytes with the precomputed
        // skip table (see Needle).
        int n=nd.bytes.length;
        if(n>body.length)return false;
        int i=0,last=body.length-n;
        while(i<=last){
            int j=n-1;
            while(j>=0&&fold(body[i+j]&0xff,nd.caseSensitive)==nd.pat[j])j--;
            if(j<0)return true;
            i+=nd.skip[fold(body[i+n-1]&0xff,nd.caseSensitive)];
        }
        return false;
    }
    /** Case-insensitive occurrence count for detail search. Lowercases
     *  haystack and needle ONCE: the old detail loops re-lowercased the
     *  whole (multi-MB) body on every hit, so searching a frequent
     *  needle froze the UI quadratically. */
    public static int countOccurrences(String hay, String needle){
        if(hay==null||needle==null||needle.isEmpty())return 0;
        String h=hay.toLowerCase(Locale.ROOT), n=needle.toLowerCase(Locale.ROOT);
        int count=0,i=0;
        while(true){
            int idx=h.indexOf(n,i);
            if(idx<0)return count;
            count++; i=idx+Math.max(1,n.length());
        }
    }
    static String headersText(List<String[]> hs){StringBuilder s=new StringBuilder();if(hs!=null)for(String[] h:hs){if(h==null||h.length==0)continue;s.append(nz(h[0])).append(": ").append(h.length>1?nz(h[1]):"").append('\n');}return s.toString();}
    static String nz(String s){return s==null?"":s;}
    public static Comparator<Record> comparator(String field){
        if(field==null)field="ID";
        switch(field){
            case "状态": return Comparator.comparing((Record r)->nz(r.state)).thenComparingLong(r->r.id);
            case "名称": case "域名": return Comparator.comparing((Record r)->nz(r.host)).thenComparingLong(r->r.id);
            case "路径": return Comparator.comparing((Record r)->r.path()).thenComparingLong(r->r.id);
            case "URL": return Comparator.comparing((Record r)->nz(r.url)).thenComparingLong(r->r.id);
            case "方法": return Comparator.comparing((Record r)->nz(r.method)).thenComparingLong(r->r.id);
            case "状态码": return Comparator.comparingInt((Record r)->r.statusCode).thenComparingLong(r->r.id);
            case "协议": return Comparator.comparing((Record r)->nz(r.protocol)).thenComparingLong(r->r.id);
            case "时长": return Comparator.comparingLong((Record r)->r.durationMs()).thenComparingLong(r->r.id);
            case "大小": return Comparator.comparingLong((Record r)->{
                    long a=Math.max(0,r.reqRawSize),b=Math.max(0,r.respRawSize);
                    return a>Long.MAX_VALUE-b?Long.MAX_VALUE:a+b;
                }).thenComparingLong(r->r.id);
            // Body-size sort must use the full streamed total, not the
            // retained head: a truncated 1MB response sorted as its
            // 10-byte head, below a complete 5KB one (Export bodySize
            // already uses max(total,length) the same way).
            case "请求体大小": return Comparator.comparingLong((Record r)->Math.max(r.reqBodyTotal,r.reqBody==null?0:r.reqBody.length)).thenComparingLong(r->r.id);
            case "响应体大小": return Comparator.comparingLong((Record r)->Math.max(r.respBodyTotal,r.respBody==null?0:r.respBody.length)).thenComparingLong(r->r.id);
            case "时间": case "请求开始时间": return Comparator.comparingLong((Record r)->r.reqStart).thenComparingLong(r->r.id);
            case "请求结束时间": return Comparator.comparingLong((Record r)->r.reqEnd).thenComparingLong(r->r.id);
            case "响应开始时间": return Comparator.comparingLong((Record r)->r.respStart).thenComparingLong(r->r.id);
            case "响应结束时间": return Comparator.comparingLong((Record r)->r.respEnd).thenComparingLong(r->r.id);
            case "服务器IP": return Comparator.comparing((Record r)->r.serverIp()).thenComparingLong(r->r.id);
            case "客户端IP": return Comparator.comparing((Record r)->r.clientIp()).thenComparingLong(r->r.id);
            case "应用程序": return Comparator.comparing((Record r)->nz(r.appName)).thenComparingLong(r->r.id);
            case "应用ID": return Comparator.comparing((Record r)->nz(r.appId)).thenComparingLong(r->r.id);
            case "流ID": return Comparator.comparingLong((Record r)->r.streamId).thenComparingLong(r->r.id);
            case "连接ID": return Comparator.comparingLong((Record r)->r.connectionId).thenComparingLong(r->r.id);
            default: return Comparator.comparingLong(r->r.id);
        }
    }
    // 23 fields, parity set (ID/状态/域名/路径/URL/方法/状态码/协议/
    // 时长/时间/请求·响应起止/大小/请求体/响应体/服务器IP/客户端IP/应用程序/
    // 应用ID/流ID/连接ID). "时间" kept as the legacy alias of 请求开始时间.
    public static final String[] SORT_FIELDS={"ID","状态","域名","路径","URL","方法","状态码","协议","时长","时间","请求开始时间","请求结束时间","响应开始时间","响应结束时间","大小","请求体大小","响应体大小","服务器IP","客户端IP","应用程序","应用ID","流ID","连接ID"};
    /** Pretty-print JSON; returns null if not valid JSON. */
    public static String prettyJson(String s){
        if(s==null||s.length()>512*1024)return null; s=s.trim();
        if(s.startsWith("\uFEFF"))s=s.substring(1).trim();
        if(!(s.startsWith("{")||s.startsWith("["))){
            // Scalar JSON (123 / "x" / true / null) is valid JSON; the
            // toolbox used to report it as not-JSON.
            try{Json.parse(s);return s;}catch(Exception e){return null;}
        }
        try{Json.parse(s);}catch(Exception e){return null;} // validate, don't pretty-print garbage
        StringBuilder out=new StringBuilder(); int indent=0; boolean inStr=false,esc=false;
        for(int i=0;i<s.length();i++){
            if(out.length()>2*1024*1024||indent>512)return null;
            char c=s.charAt(i);
            if(inStr){out.append(c);if(esc)esc=false;else if(c=='\\')esc=true;else if(c=='"')inStr=false;continue;}
            switch(c){
                case '"':inStr=true;out.append(c);break;
                case '{':case '[':out.append(c);indent++;
                    // "{ }" / "[ ]" are empty too: looking only at the
                    // next char produced "{\n  \n}".
                    int nx=i+1;while(nx<s.length()&&Character.isWhitespace(s.charAt(nx)))nx++;
                    if(nx<s.length()&&(s.charAt(nx)=='}'||s.charAt(nx)==']')){/*empty*/}
                    else{out.append('\n');pad(out,indent);}break;
                case '}':case ']':indent--;if(indent<0)return null;
                    int pv=i-1;while(pv>=0&&Character.isWhitespace(s.charAt(pv)))pv--;
                    if(pv>=0&&(s.charAt(pv)=='{'||s.charAt(pv)=='['))out.append(c);
                    else{out.append('\n');pad(out,indent);out.append(c);}break;
                case ',':out.append(c).append('\n');pad(out,indent);break;
                case ':':out.append(": ");break;
                case ' ':case '\n':case '\r':case '\t':break;
                default:out.append(c);
            }
        }
        if(inStr||indent!=0)return null;
        return out.toString();
    }
    static void pad(StringBuilder o,int n){for(int i=0;i<n;i++)o.append("  ");}
    /** Pretty-print XML; returns null if not well-formed XML (mismatched or
     *  unclosed tags, stray text outside the root, not starting with '<').
     *  Attributes, entities, comments, CDATA, processing instructions and
     *  DOCTYPE are preserved verbatim; an element whose only content is
     *  text stays on one line. */
    public static String prettyHtml(String s){
        if(s==null||s.length()>512*1024)return null;
        String t=s.trim();
        if(t.startsWith("\uFEFF"))t=t.substring(1).trim();
        if(!t.startsWith("<"))return null;
        java.util.Set<String> voidTags=new java.util.HashSet<>(java.util.Arrays.asList("meta","link","br","hr","img","input","source","area","base","col","embed","track","wbr"));
        StringBuilder out=new StringBuilder(); int depth=0,i=0,n=t.length();
        while(i<n){
            // Deep nesting made indent padding quadratic: 44KB of
            // nested <div> produced a 32MB string (detail freeze/OOM).
            if(depth>256||out.length()>2*1024*1024)return null;
            int lt=t.indexOf('<',i);
            if(lt<0){ String txt=t.substring(i).trim(); if(!txt.isEmpty()){for(int k=0;k<depth;k++)out.append("  ");out.append(txt).append('\n');} break; }
            if(lt>i){ String txt=t.substring(i,lt).trim(); if(!txt.isEmpty()){for(int k=0;k<depth;k++)out.append("  ");out.append(txt).append('\n');} }
            int gt;
            if(t.startsWith("<!--",lt)){
                int e=t.indexOf("-->",lt+4); if(e<0)return null; gt=e+2;
            }else{
                // '>' inside a quoted attribute value does not end the tag
                gt=-1; char q=0;
                for(int j=lt+1;j<n;j++){
                    char c=t.charAt(j);
                    if(q!=0){if(c==q)q=0;}
                    else if(c=='"'||c=='\'')q=c;
                    else if(c=='>'){gt=j;break;}
                }
                if(gt<0)return null;
            }
            String tag=t.substring(lt,gt+1);
            String inner=tag.substring(1,tag.length()-1).trim();
            boolean closing=inner.startsWith("/");
            String name=inner.replaceFirst("^/","").split("[\\s/>]")[0].toLowerCase(java.util.Locale.ROOT);
            boolean selfClose=inner.endsWith("/")||voidTags.contains(name)||name.startsWith("!")||name.startsWith("?");
            if(closing)depth=Math.max(0,depth-1);
            for(int k=0;k<depth;k++)out.append("  ");
            out.append(tag).append('\n');
            if(!closing&&!selfClose)depth++;
            i=gt+1;
            // Raw-text elements: '<' inside script/style/textarea/title
            // is code/text, not markup (if(a<b) was split as a tag);
            // <pre> whitespace is significant and must not be trimmed.
            if(!closing&&!selfClose&&(name.equals("script")||name.equals("style")
                    ||name.equals("textarea")||name.equals("title")||name.equals("pre"))){
                String close="</"+name;
                int e=-1;
                for(int j=i;j+close.length()<=n;j++)
                    if(t.regionMatches(true,j,close,0,close.length())){e=j;break;}
                if(e<0)return null;
                String raw=t.substring(i,e);
                if(!raw.trim().isEmpty()){
                    for(int k=0;k<depth;k++)out.append("  ");
                    out.append(name.equals("pre")?raw.replaceAll("^\\n|\\n$",""):raw.trim()).append('\n');
                }
                i=e;
            }
        }
        String r=out.toString().trim();
        return r.contains("\n")?r:null;
    }
    public static String prettyCss(String text) {
        if (text == null) return null;
        String t = text.trim();
        if (t.startsWith("\uFEFF")) t = t.substring(1).trim();
        if (t.length() < 2 || t.length() > 524288 || !t.contains("{") || !t.contains("}")) return null;
        StringBuilder out = new StringBuilder();
        int depth = 0;
        int paren = 0;
        boolean inStr = false;
        boolean esc = false;
        boolean lineComment = false;
        boolean blockComment = false;
        char quote = 0;
        for (int i = 0; i < t.length(); i++) {
            if (depth > 256 || out.length() > 2 * 1024 * 1024) return null;
            char c = t.charAt(i);
            if (lineComment) {
                out.append(c);
                if (c == '\n') lineComment = false;
                continue;
            }
            if (blockComment) {
                out.append(c);
                if (c == '/' && i > 0 && t.charAt(i - 1) == '*') blockComment = false;
                continue;
            }
            if (inStr) {
                out.append(c);
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == quote) inStr = false;
                continue;
            }
            if (c == '/' && i + 1 < t.length() && t.charAt(i + 1) == '*') { blockComment = true; out.append(c); continue; }
            if (paren == 0 && c == '/' && i + 1 < t.length() && t.charAt(i + 1) == '/' && (i == 0 || "\n;{}".indexOf(t.charAt(i - 1)) >= 0)) { lineComment = true; out.append(c); continue; }
            // Inside (...) a ';' is data (url(data:image/png;base64,...)),
            // not a declaration end; braces there are not blocks either.
            if (c == '(') { paren++; out.append(c); continue; }
            if (c == ')') { if (paren > 0) paren--; out.append(c); continue; }
            if (paren > 0) { out.append(c); continue; }
            if (c == '"' || c == '\'' || c == '`') { inStr = true; esc = false; quote = c; out.append(c); continue; }
            if (c == '{') {
                out.append(" {\n");
                depth++;
                for (int d = 0; d < depth; d++) out.append("  ");
            } else if (c == '}') {
                depth = Math.max(0, depth - 1);
                out.append("\n");
                for (int d = 0; d < depth; d++) out.append("  ");
                out.append("}\n");
                for (int d = 0; d < depth; d++) out.append("  ");
            } else if (c == ';') {
                out.append(";\n");
                for (int d = 0; d < depth; d++) out.append("  ");
            } else if (c == '\n' || c == '\r' || c == '\t') {
                if (out.length() > 0 && out.charAt(out.length() - 1) != ' ' && out.charAt(out.length() - 1) != '\n') out.append(' ');
            } else {
                out.append(c);
            }
        }
        String r = out.toString().replaceAll("[ \t]+\n", "\n").replaceAll("\n{3,}", "\n\n").replaceAll("\n\n(\\s*\\})", "\n$1").trim();
        return r.contains("\n") ? r : null;
    }

    public static String sseEvents(String s){
        if(s==null||s.length()>512*1024)return null;
        if(s.startsWith("\uFEFF"))s=s.substring(1);
        if(!s.contains("data:")&&!s.contains("event:")
                &&!s.startsWith("data\n")&&!s.contains("\ndata\n"))return null;
        StringBuilder out=new StringBuilder(); int ev=0;
        for(String block:s.replace("\r\n","\n").replace('\r','\n').split("\n\n+")){
            String b=block.trim(); if(b.isEmpty())continue;
            boolean hasField=false;
            for(String line:b.split("\n"))
                if(!line.startsWith(":")){hasField=true;break;}
            if(!hasField)continue; // heartbeat comment, not an event
            ev++;
            String evName=null;
            for(String line:b.split("\n"))
                if(line.startsWith("event:")){evName=line.substring(6).trim();break;}
            out.append("\u2014 \u4e8b\u4ef6 ").append(ev);
            if(evName!=null&&!evName.isEmpty())out.append(" \u00b7 ").append(evName);
            out.append(" \u2014\n");
            for(String line:b.split("\n")) if(!line.startsWith(":")) out.append(line).append("\n");
            out.append("\n");
        }
        return ev>0?out.toString().trim():null;
    }
    public static String prettyXml(String s){
        if(s==null||s.length()>512*1024)return null;
        s=s.trim();
        if(s.startsWith("\uFEFF"))s=s.substring(1).trim(); // BOM before <?xml
        if(!s.startsWith("<"))return null;
        // tokenize: {kind, name, raw} kind=open/close/self/text/raw
        List<String[]> toks=new ArrayList<>();
        int i=0,n=s.length();
        while(i<n){
            if(s.charAt(i)=='<'){
                if(s.startsWith("<!--",i)){
                    int e=s.indexOf("-->",i+4); if(e<0)return null;
                    toks.add(new String[]{"raw","",s.substring(i,e+3)}); i=e+3;
                }else if(s.startsWith("<![CDATA[",i)){
                    int e=s.indexOf("]]>",i+9); if(e<0)return null;
                    toks.add(new String[]{"raw","",s.substring(i,e+3)}); i=e+3;
                }else if(s.startsWith("<?",i)){
                    int e=s.indexOf("?>",i+2); if(e<0)return null;
                    toks.add(new String[]{"raw","",s.substring(i,e+2)}); i=e+2;
                }else if(s.startsWith("<!",i)){
                    // DOCTYPE / declaration: scan to '>' respecting [] and quotes
                    int j=i+2,depth=0; char q=0; boolean closed=false;
                    while(j<n){
                        char c=s.charAt(j);
                        if(q!=0){if(c==q)q=0;}
                        else if(c=='"'||c=='\'')q=c;
                        else if(c=='[')depth++;
                        else if(c==']')depth--;
                        else if(c=='>'&&depth<=0){closed=true;break;}
                        j++;
                    }
                    if(!closed)return null;
                    toks.add(new String[]{"raw","",s.substring(i,j+1)}); i=j+1;
                }else{
                    // open / close / self-closing tag; '>' inside quotes ignored
                    int j=i+1; char q=0; boolean closed=false;
                    while(j<n){
                        char c=s.charAt(j);
                        if(q!=0){if(c==q)q=0;}
                        else if(c=='"'||c=='\'')q=c;
                        else if(c=='>'){closed=true;break;}
                        else if(c=='<')return null;
                        j++;
                    }
                    if(!closed)return null;
                    String raw=s.substring(i,j+1);
                    String inner=raw.substring(1,raw.length()-1).trim();
                    if(inner.startsWith("/")){
                        String name=inner.substring(1).trim();
                        if(!isXmlName(name))return null;
                        toks.add(new String[]{"close",name,raw});
                    }else{
                        boolean self=inner.endsWith("/");
                        String body=self?inner.substring(0,inner.length()-1).trim():inner;
                        int sp=0;
                        while(sp<body.length()&&!Character.isWhitespace(body.charAt(sp)))sp++;
                        String name=body.substring(0,sp);
                        if(!isXmlName(name))return null;
                        if(!validXmlAttrs(body.substring(sp)))return null;
                        toks.add(new String[]{self?"self":"open",name,raw});
                    }
                    i=j+1;
                }
            }else{
                int e=s.indexOf('<',i);
                if(e<0)e=n;
                String text=s.substring(i,e);
                if(!validXmlEntities(text))return null;
                if(!text.trim().isEmpty())toks.add(new String[]{"text","",text});
                i=e;
            }
        }
        if(toks.isEmpty())return null;
        // Mixed content (<p>Hello <b>w</b> !</p>): block re-layout and
        // text trimming change meaning/spacing. Mark such parents and
        // render their children inline with raw text preserved.
        java.util.Set<Integer> mixedOpen=new java.util.HashSet<>();
        {
            List<Integer> st=new ArrayList<>();
            java.util.Set<Integer> hasText=new java.util.HashSet<>(),hasElem=new java.util.HashSet<>();
            for(int t=0;t<toks.size();t++){
                String[] tok=toks.get(t);
                if(tok[0].equals("open")){
                    if(!st.isEmpty())hasElem.add(st.get(st.size()-1));
                    st.add(t);
                }else if(tok[0].equals("close")){
                    if(!st.isEmpty())st.remove(st.size()-1);
                }else if(tok[0].equals("text")){
                    if(!st.isEmpty())hasText.add(st.get(st.size()-1));
                }else if(!st.isEmpty())hasElem.add(st.get(st.size()-1));
            }
            for(int idx:hasText)if(hasElem.contains(idx))mixedOpen.add(idx);
        }
        StringBuilder out=new StringBuilder();
        List<String> stack=new ArrayList<>();
        List<Boolean> stackMixed=new ArrayList<>();
        boolean sawRoot=false,rootClosed=false;
        for(int t=0;t<toks.size();t++){
            if(out.length()>2*1024*1024||stack.size()>512)return null;
            String[] tok=toks.get(t);
            switch(tok[0]){
                case "raw":
                    if(stack.isEmpty()){
                        if(rootClosed&&!tok[2].startsWith("<!--")&&!tok[2].startsWith("<?"))return null;
                        if(out.length()>0)out.append('\n');
                        out.append(tok[2]);
                    }else if(stackMixed.get(stackMixed.size()-1)){
                        out.append(tok[2]);
                    }else{
                        out.append('\n');pad(out,stack.size());out.append(tok[2]);
                    }
                    break;
                case "text":
                    if(stack.isEmpty())return null; // text outside root
                    if(stackMixed.get(stackMixed.size()-1))out.append(tok[2]);
                    else{out.append('\n');pad(out,stack.size());out.append(tok[2].trim());}
                    break;
                case "self":
                    if(stack.isEmpty()){
                        if(sawRoot)return null;
                        sawRoot=true;rootClosed=true;
                        if(out.length()>0)out.append('\n');
                        out.append(tok[2]);
                    }else if(stackMixed.get(stackMixed.size()-1)){
                        out.append(tok[2]);
                    }else{
                        out.append('\n');pad(out,stack.size());out.append(tok[2]);
                    }
                    break;
                case "open": {
                    if(stack.isEmpty()){
                        if(sawRoot)return null;
                        sawRoot=true;
                        if(out.length()>0)out.append('\n');
                        out.append(tok[2]);
                    }else if(stackMixed.get(stackMixed.size()-1)){
                        out.append(tok[2]);
                    }else{
                        out.append('\n');pad(out,stack.size());out.append(tok[2]);
                    }
                    // inline: <a>text</a> or <a></a> on one line
                    String[] n1=t+1<toks.size()?toks.get(t+1):null;
                    String[] n2=t+2<toks.size()?toks.get(t+2):null;
                    if(n1!=null&&n1[0].equals("close")&&n1[1].equals(tok[1])){
                        out.append(n1[2]);t+=1;
                        if(stack.isEmpty())rootClosed=true;
                    }else if(n1!=null&&n1[0].equals("text")&&n2!=null
                            &&n2[0].equals("close")&&n2[1].equals(tok[1])){
                        out.append(n1[2].trim()).append(n2[2]);t+=2;
                        if(stack.isEmpty())rootClosed=true;
                    }else{stack.add(tok[1]);stackMixed.add(mixedOpen.contains(t));}
                    break;
                }
                case "close": {
                    if(stack.isEmpty())return null;
                    String top=stack.remove(stack.size()-1);
                    boolean wasMixed=stackMixed.remove(stackMixed.size()-1);
                    if(!top.equals(tok[1]))return null;
                    if(wasMixed)out.append(tok[2]);
                    else{out.append('\n');pad(out,stack.size());out.append(tok[2]);}
                    if(stack.isEmpty())rootClosed=true;
                    break;
                }
                default:return null;
            }
        }
        if(!stack.isEmpty()||!sawRoot||!rootClosed)return null;
        return out.toString();
    }
    static boolean validXmlEntities(String t){
        for(int i=0;i<t.length();i++){
            if(t.charAt(i)!='&')continue;
            int e=t.indexOf(';',i);
            if(e<0||e-i>12)return false;
            String ent=t.substring(i+1,e);
            if(ent.equals("amp")||ent.equals("lt")||ent.equals("gt")
                    ||ent.equals("quot")||ent.equals("apos")){i=e;continue;}
            try{
                int cp;
                if(ent.startsWith("#x")||ent.startsWith("#X"))
                    cp=Integer.parseInt(ent.substring(2),16);
                else if(ent.startsWith("#"))cp=Integer.parseInt(ent.substring(1));
                else return false;
                if(cp<=0||cp>0x10FFFF||(cp>=0xD800&&cp<=0xDFFF))return false;
            }catch(Exception ex){return false;}
            i=e;
        }
        return true;
    }
    static boolean validXmlAttrs(String rest){
        java.util.Set<String> seen=new java.util.HashSet<>();
        int i=0,n=rest.length();
        while(true){
            while(i<n&&Character.isWhitespace(rest.charAt(i)))i++;
            if(i>=n)return true;
            int st=i;
            while(i<n&&!Character.isWhitespace(rest.charAt(i))&&rest.charAt(i)!='=')i++;
            String name=rest.substring(st,i);
            if(!isXmlName(name)||!seen.add(name))return false;
            while(i<n&&Character.isWhitespace(rest.charAt(i)))i++;
            if(i>=n||rest.charAt(i)!='=')return false;
            i++;
            while(i<n&&Character.isWhitespace(rest.charAt(i)))i++;
            if(i>=n||(rest.charAt(i)!='"'&&rest.charAt(i)!='\''))return false;
            char q=rest.charAt(i++);int vs=i;
            while(i<n&&rest.charAt(i)!=q)i++;
            if(i>=n)return false;
            String val=rest.substring(vs,i);i++;
            if(val.indexOf('<')>=0||!validXmlEntities(val))return false;
            if(i<n&&!Character.isWhitespace(rest.charAt(i)))return false;
        }
    }
    static boolean isXmlName(String name){
        if(name==null||name.isEmpty())return false;
        if(name.indexOf(':')!=name.lastIndexOf(':')
                ||name.startsWith(":")||name.endsWith(":"))return false;
        for(int i=0;i<name.length();i++){
            char c=name.charAt(i);
            if(!(Character.isLetterOrDigit(c)||c=='_'||c=='-'||c=='.'||c==':'))return false;
            if(i==0&&!(Character.isLetter(c)||c=='_'||c==':'))return false;
        }
        return true;
    }
    private static final char[] HEX="0123456789abcdef".toCharArray();
    public static String hexDump(byte[] b,int max){
        if(b==null||max<=0)return "";
        int n=Math.min(b.length,max);
        StringBuilder sb=new StringBuilder((int)Math.min(1<<20,(long)n*5+64));
        for(int off=0;off<n;off+=8){
            for(int k=28;k>=0;k-=4)sb.append(HEX[(off>>>k)&0xf]);
            sb.append("  ");
            for(int i=0;i<8;i++){
                if(off+i<n){int v=b[off+i]&0xff;sb.append(HEX[v>>>4]).append(HEX[v&0xf]).append(' ');}
                else sb.append("   ");
                if(i==3)sb.append(' ');
            }
            sb.append(" |");
            for(int i=0;i<8&&off+i<n;i++){int c=b[off+i]&0xff;sb.append(c>=32&&c<127?(char)c:'.');}
            sb.append("|\n");
        }
        if(b.length>max)sb.append("... 共 ").append(b.length).append(" 字节，仅显示前 ").append(max).append('\n');
        return sb.toString();
    }
    public static String humanSize(long n){
        if(n<0)n=0;
        if(n<1024)return n+" B";
        String[] units={"KB","MB","GB","TB","PB"};
        double v=n/1024.0; int u=0;
        // 1048575 formatted as "1024.0 KB" instead of promoting.
        while(u<units.length-1&&v>=1023.95){v/=1024.0;u++;}
        return String.format(Locale.ROOT,u==0?"%.1f %s":"%.2f %s",v,units[u]);
    }
    /** Text line tools (ProxyPin 文本编辑参考): mode sort/dedup/trim/upper/lower/reverse, default dedup. */
    public static String textLines(String text,String mode){
        java.util.List<String> lines=new java.util.ArrayList<>();
        String norm=(text==null?"":text).replace("\r\n","\n").replace('\r','\n');
        for(String l:norm.split("\n",-1))lines.add(l);
        // A trailing newline terminates the last line; it is not an
        // extra empty line (dedup/sort kept it as a phantom row).
        if(norm.endsWith("\n")&&!lines.isEmpty())lines.remove(lines.size()-1);
        String m=mode==null?"":mode.trim().toLowerCase(java.util.Locale.ROOT);
        if(m.equals("sort"))java.util.Collections.sort(lines);
        else if(m.equals("reverse"))java.util.Collections.reverse(lines);
        else if(m.equals("upper")){for(int i=0;i<lines.size();i++)lines.set(i,lines.get(i).toUpperCase(java.util.Locale.ROOT));}
        else if(m.equals("lower")){for(int i=0;i<lines.size();i++)lines.set(i,lines.get(i).toLowerCase(java.util.Locale.ROOT));}
        else if(m.equals("trim")){java.util.List<String> o=new java.util.ArrayList<>();for(String l:lines)if(!l.trim().isEmpty())o.add(l.trim());lines=o;}
        else if(m.isEmpty()||m.equals("dedup")){
            // HashSet dedup: List.contains made this O(n^2) and froze the
            // toolbox on large pastes.
            java.util.Set<String> seen=new java.util.HashSet<>();
            java.util.List<String> o=new java.util.ArrayList<>();
            for(String l:lines)if(seen.add(l))o.add(l);
            lines=o;
        }else return "未知行处理模式："+mode+"（可用 sort/reverse/upper/lower/trim/dedup，密钥框填模式名）";
        return String.join("\n",lines);
    }
    public static String diffLines(String a,String b){
        String[] x=splitLines(a),y=splitLines(b);
        // Positional compare marked every line after an insertion as
        // changed. LCS diff up to a size where the DP table is sane;
        // beyond that, say so and fall back to positional.
        if((long)x.length*y.length>4_000_000L){
            StringBuilder sb=new StringBuilder();
            for(int i=0;i<Math.max(x.length,y.length);i++){
                // Past the shorter side there is no counterpart line:
                // emitting "- x\n+ " invented a phantom empty added
                // line for every extra line (and vice versa).
                if(i>=y.length){sb.append("- ").append(x[i]).append("\n");continue;}
                if(i>=x.length){sb.append("+ ").append(y[i]).append("\n");continue;}
                String u=x[i],v=y[i];
                if(u.equals(v))sb.append("  ").append(u);
                else sb.append("- ").append(u).append("\n+ ").append(v);
                sb.append("\n");}
            return stripTrailingNewline(sb.toString())
                +"\n（文本过大，按行位置对比）";
        }
        int[][] dp=new int[x.length+1][y.length+1];
        for(int i=x.length-1;i>=0;i--)
            for(int j=y.length-1;j>=0;j--)
                dp[i][j]=x[i].equals(y[j])?dp[i+1][j+1]+1
                    :Math.max(dp[i+1][j],dp[i][j+1]);
        StringBuilder sb=new StringBuilder();
        int i=0,j=0;
        while(i<x.length&&j<y.length){
            if(x[i].equals(y[j])){sb.append("  ").append(x[i]).append("\n");i++;j++;}
            else if(dp[i+1][j]>=dp[i][j+1]){sb.append("- ").append(x[i]).append("\n");i++;}
            else{sb.append("+ ").append(y[j]).append("\n");j++;}
        }
        while(i<x.length)sb.append("- ").append(x[i++]).append("\n");
        while(j<y.length)sb.append("+ ").append(y[j++]).append("\n");
        // trim() would eat the two-space indent of a leading
        // unchanged line.
        return stripTrailingNewline(sb.toString());
    }
    private static String stripTrailingNewline(String s){
        return s.endsWith("\n")?s.substring(0,s.length()-1):s;
    }
    private static String[] splitLines(String s){
        String norm=(s==null?"":s).replace("\r\n","\n").replace('\r','\n');
        if(norm.isEmpty())return new String[0];
        String[] parts=norm.split("\n",-1);
        if(norm.endsWith("\n"))
            parts=java.util.Arrays.copyOf(parts,parts.length-1);
        return parts;
    }
    /** Lenient Base64: whitespace, URL-safe alphabet and missing
     *  padding all accepted (copied from JWTs/URLs/mail). Throws
     *  IllegalArgumentException on genuinely invalid input. */
    public static byte[] b64DecodeLenient(String text){
        String t=(text==null?"":text).trim();
        if(t.regionMatches(true,0,"data:",0,5)){
            int comma=t.indexOf(',');
            if(comma>0&&t.substring(0,comma).toLowerCase(java.util.Locale.ROOT).contains(";base64"))
                t=t.substring(comma+1);
        }
        t=t.replaceAll("\\s+","").replace('-','+').replace('_','/');
        int rem=t.length()%4;
        if(rem==1)throw new IllegalArgumentException("Base64 长度不合法");
        if(rem>0)t+="====".substring(0,4-rem);
        return java.util.Base64.getDecoder().decode(t);
    }
    /** encodeURIComponent-style: space is %20 (URLEncoder's '+' is form
     *  encoding and breaks path segments copied from the toolbox). */
    public static String urlEncodeComponent(String s){
        StringBuilder sb=new StringBuilder();
        for(byte b:(s==null?"":s).getBytes(java.nio.charset.StandardCharsets.UTF_8)){
            int c=b&0xff;
            if((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')
                    ||"-_.!~*'()".indexOf(c)>=0)sb.append((char)c);
            else sb.append('%').append(String.format("%02X",c));
        }
        return sb.toString();
    }
    public static String urlDecodeComponent(String s){
        // '+' is a literal plus in a component (form decoding turned
        // "a+b" into "a b"); %20 still decodes to space.
        String t=(s==null?"":s).replace("+","%2B");
        try{return java.net.URLDecoder.decode(t,"UTF-8");}
        catch(Exception e){throw new IllegalArgumentException("URL 解码失败");}
    }
    /** Timestamp tool both ways: epoch s/ms/fraction -> date, and
     *  "yyyy-MM-dd HH:mm:ss" (or T separator / date only) -> epoch. */
    public static String timestampTool(String text){
        String tt=text==null?"":text.trim();
        java.text.SimpleDateFormat df=new java.text.SimpleDateFormat(
            "yyyy-MM-dd HH:mm:ss",java.util.Locale.ROOT);
        df.setLenient(false);
        if(tt.matches("-?\\d+(\\.\\d+)?")){
            long v;
            try{
                if(tt.contains(".")){
                    double d=Double.parseDouble(tt);
                    if(!Double.isFinite(d)||Math.abs(d)>8.64e15)
                        return "时间戳超出可表示范围";
                    // Same sec/ms split as the integer path: a ms
                    // timestamp with a fraction (1700000000000.5)
                    // was read as seconds, landing in year 55840.
                    v=Math.abs(d)>=100000000000.0
                            ?Math.round(d):Math.round(d*1000.0);
                }else{
                    // A 20-digit paste threw NumberFormatException out
                    // of the tool; report it like other bad input.
                    v=Long.parseLong(tt);
                    if(v>-100000000000L&&v<100000000000L)v*=1000;
                }
            }catch(NumberFormatException e){return "时间戳超出可表示范围";}
            if(v>8640000000000000L||v<-8640000000000000L)
                return "时间戳超出可表示范围";
            return df.format(new java.util.Date(v))
                +" ("+df.getTimeZone().getID()+")\n秒: "
                +Math.floorDiv(v,1000L)+"  毫秒: "+v;
        }
        String norm=tt.replace('T',' ');
        for(String pat:new String[]{"yyyy-MM-dd HH:mm:ss","yyyy-MM-dd HH:mm","yyyy-MM-dd"}){
            try{
                java.text.SimpleDateFormat p=new java.text.SimpleDateFormat(pat,java.util.Locale.ROOT);
                p.setLenient(false);
                // parse() stops at the first unparsable char and
                // ignores the rest: "2026-01-02junk" silently became
                // midnight that day. Require full consumption.
                java.text.ParsePosition pos=new java.text.ParsePosition(0);
                java.util.Date d=p.parse(norm,pos);
                if(d==null||pos.getIndex()!=norm.length())continue;
                return "秒: "+Math.floorDiv(d.getTime(),1000L)
                    +"\n毫秒: "+d.getTime()
                    +"\n("+p.getTimeZone().getID()+")";
            }catch(Exception ignored){}
        }
        return "输入秒/毫秒时间戳，或 yyyy-MM-dd HH:mm:ss 日期";
    }
    /** Unicode tool both ways: text -> \\uXXXX, \\uXXXX -> text. */
    public static String unicodeTool(String text){
        String t=text==null?"":text;
        if(t.contains("\\u")){
            StringBuilder sb=new StringBuilder();
            for(int i=0;i<t.length();i++){
                if(t.charAt(i)=='\\'&&i+1<t.length()&&t.charAt(i+1)=='u'){
                    // Brace form (JS/Rust/Swift) entered the decode
                    // branch but was left literal; decode it too,
                    // including astral code points.
                    if(i+2<t.length()&&t.charAt(i+2)=='{'){
                        int close=t.indexOf('}',i+3);
                        if(close>i+3&&close-i<=9){
                            try{
                                int cp=Integer.parseInt(t.substring(i+3,close),16);
                                if(cp>=0&&cp<=0x10FFFF){
                                    sb.appendCodePoint(cp);i=close;continue;
                                }
                            }catch(Exception ignored){}
                        }
                    }else if(i+6<=t.length()){
                        try{sb.append((char)Integer.parseInt(t.substring(i+2,i+6),16));i+=5;continue;}
                        catch(Exception ignored){}
                    }
                }
                sb.append(t.charAt(i));
            }
            return sb.toString();
        }
        StringBuilder sb=new StringBuilder();
        for(char ch:t.toCharArray()){
            if(ch<128)sb.append(ch);
            else sb.append(String.format("\\u%04x",(int)ch));
        }
        return sb.toString();
    }
    public static String regexFind(String pattern,String text){
        // Toolbox runs on the UI thread: an unguarded catastrophic
        // pattern froze the app (no length cap, no dangerous check, no
        // deadline, unbounded text/output).
        if(pattern==null||pattern.isEmpty())return "先在密钥框填正则表达式";
        if(pattern.length()>512)return "正则过长（上限512）";
        if(Rules.dangerousRegex(pattern))return "正则含嵌套量词，可能灾难性回溯，已拒绝";
        String t=text==null?"":text;
        boolean truncated=t.length()>262144;
        if(truncated)t=t.substring(0,262144);
        java.util.regex.Matcher m;
        try{m=java.util.regex.Pattern.compile(pattern)
            .matcher(new Rules.DeadlineSeq(t,1000));}
        catch(Exception e){return "正则无效："+e.getMessage();}
        StringBuilder sb=new StringBuilder();int n=0;
        try{
            while(m.find()&&n<50){
                String g=m.group();
                if(g.length()>500)g=g.substring(0,500)+"…";
                sb.append(++n).append(". ").append(g);
                for(int i=1;i<=m.groupCount();i++){
                    String gv=m.group(i);
                    if(gv!=null&&gv.length()>200)gv=gv.substring(0,200)+"…";
                    sb.append("  $").append(i).append("=").append(gv);
                }
                sb.append("\n");
                if(sb.length()>32768)break;
            }
        }catch(Exception e){return "正则匹配超时（1s），已停止；缩小文本或简化正则";}
        if(n==0)return truncated?"无匹配（仅查前256K字符）":"无匹配";
        if(truncated)sb.append("（文本过长，仅查前256K字符）\n");
        return sb.toString().trim();
    }
}
