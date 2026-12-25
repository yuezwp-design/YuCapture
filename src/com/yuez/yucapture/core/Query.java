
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
        for(Record r:src){
            if(f!=null&&!f.text.isEmpty()&&System.currentTimeMillis()>deadline){
                f.regexError="搜索超时，结果可能不完整（已扫 "+out.size()+" 条命中）";
                break;
            }
            if(f!=null){
                if(f.onlyFailed&&!(r.state.equals("失败")||r.statusCode>=400))continue;
                if(!f.methods.isEmpty()&&!f.methods.contains(r.method.toUpperCase(Locale.ROOT)))continue;
                if(!f.codeBuckets.isEmpty()){
                    int b=r.statusCode>=100?r.statusCode/100:0;
                    if(!f.codeBuckets.contains(b))continue;
                }
                if(!f.types.isEmpty()&&!f.types.contains(r.typeKind()))continue;
                if(!f.sessions.isEmpty()){
                    String sess=r.protocol.equals("WebSocket")?"WebSocket"
                        :r.protocol.equals("SSE")?"SSE"
                        :r.scheme.equals("https")?"HTTPS":"HTTP";
                    if(!f.sessions.contains(sess))continue;
                }
                if(!f.protocols.isEmpty()){
                    String proto=r.protocol.equals("h2")?"HTTP2":"HTTP1";
                    if(!f.protocols.contains(proto))continue;
                }
                if(!f.text.isEmpty()&&!matches(r,f,pat))continue;
            }
            out.add(r);
        }
        Comparator<Record> cmp=comparator(sortField);
        out.sort(cmp);
        if(reverse)Collections.reverse(out);
        return out;
    }
    static boolean matches(Record r,Filter f,Pattern pat){
        // Cheap fields first; bodies searched as bytes without decoding
        // (5000-record text search was ~470ms decoding every body).
        String head=nz(r.method)+" "+nz(r.url)+" "+nz(r.host)+" "+nz(r.appName)+" "+r.statusCode+" "+nz(r.state)+" "+nz(r.note)+" "+nz(r.remark);
        if(pat!=null){
            try{
                if(pat.matcher(new Rules.DeadlineSeq(head,100)).find())return true;
                if(pat.matcher(new Rules.DeadlineSeq(headersText(r.reqHeaders),100)).find())return true;
                if(pat.matcher(new Rules.DeadlineSeq(headersText(r.respHeaders),100)).find())return true;
                String rb=new String(r.reqBody,0,Math.min(r.reqBody.length,65536),StandardCharsets.UTF_8);
                String sb=new String(r.respBody,0,Math.min(r.respBody.length,65536),StandardCharsets.UTF_8);
                return pat.matcher(new Rules.DeadlineSeq(rb,200)).find()
                    || pat.matcher(new Rules.DeadlineSeq(sb,200)).find();
            }catch(Exception e){return false;} // regex timeout: no match, no ANR
        }
        String needle=f.caseSensitive?f.text:f.text.toLowerCase(Locale.ROOT);
        if(contains(head,needle,f.caseSensitive))return true;
        for(String[] h:r.reqHeaders)
            if(contains(nz(h[0]),needle,f.caseSensitive)||contains(h.length>1?nz(h[1]):"",needle,f.caseSensitive))return true;
        for(String[] h:r.respHeaders)
            if(contains(nz(h[0]),needle,f.caseSensitive)||contains(h.length>1?nz(h[1]):"",needle,f.caseSensitive))return true;
        return bodyContains(r.reqBody,needle,f.caseSensitive)
            || bodyContains(r.respBody,needle,f.caseSensitive);
    }
    static boolean contains(String hay,String needleLowerOrRaw,boolean caseSensitive){
        if(caseSensitive)return hay.contains(needleLowerOrRaw);
        return hay.toLowerCase(Locale.ROOT).contains(needleLowerOrRaw);
    }
    static boolean bodyContains(byte[] body,String needle,boolean caseSensitive){
        if(body==null||body.length==0||needle==null||needle.isEmpty())return false;
        // Search the needle's UTF-8 bytes directly: decoding a multi-MB
        // body per record for a Chinese needle was the slow path.
        byte[] nb=needle.getBytes(StandardCharsets.UTF_8);
        int n=nb.length;
        if(n>body.length)return false;
        outer:
        for(int i=0;i+n<=body.length;i++){
            for(int j=0;j<n;j++){
                int c=body[i+j]&0xff, nc=nb[j]&0xff;
                if(!caseSensitive){
                    if(c>='A'&&c<='Z')c+=32;
                    if(nc>='A'&&nc<='Z')nc+=32;
                }
                if(c!=nc)continue outer;
            }
            return true;
        }
        return false;
    }
    static String headersText(List<String[]> hs){StringBuilder s=new StringBuilder();for(String[] h:hs)s.append(h[0]).append(": ").append(h[1]).append('\n');return s.toString();}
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
            case "大小": return Comparator.comparingLong((Record r)->r.reqRawSize+r.respRawSize).thenComparingLong(r->r.id);
            case "请求体大小": return Comparator.comparingLong((Record r)->r.reqBody==null?0:r.reqBody.length).thenComparingLong(r->r.id);
            case "响应体大小": return Comparator.comparingLong((Record r)->r.respBody==null?0:r.respBody.length).thenComparingLong(r->r.id);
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
        if(!(s.startsWith("{")||s.startsWith("[")))return null;
        try{Json.parse(s);}catch(Exception e){return null;} // validate, don't pretty-print garbage
        StringBuilder out=new StringBuilder(); int indent=0; boolean inStr=false,esc=false;
        for(int i=0;i<s.length();i++){
            if(out.length()>2*1024*1024||indent>512)return null;
            char c=s.charAt(i);
            if(inStr){out.append(c);if(esc)esc=false;else if(c=='\\')esc=true;else if(c=='"')inStr=false;continue;}
            switch(c){
                case '"':inStr=true;out.append(c);break;
                case '{':case '[':out.append(c);indent++;
                    if(i+1<s.length()&&(s.charAt(i+1)=='}'||s.charAt(i+1)==']')){/*empty*/}
                    else{out.append('\n');pad(out,indent);}break;
                case '}':case ']':indent--;if(indent<0)return null;
                    if(i>0&&(s.charAt(i-1)=='{'||s.charAt(i-1)=='['))out.append(c);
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
        String t=s.trim(); if(!t.startsWith("<"))return null;
        java.util.Set<String> voidTags=new java.util.HashSet<>(java.util.Arrays.asList("meta","link","br","hr","img","input","source","area","base","col","embed","track","wbr"));
        StringBuilder out=new StringBuilder(); int depth=0,i=0,n=t.length();
        while(i<n){
            int lt=t.indexOf('<',i);
            if(lt<0){ String txt=t.substring(i).trim(); if(!txt.isEmpty()){for(int k=0;k<depth;k++)out.append("  ");out.append(txt).append('\n');} break; }
            if(lt>i){ String txt=t.substring(i,lt).trim(); if(!txt.isEmpty()){for(int k=0;k<depth;k++)out.append("  ");out.append(txt).append('\n');} }
            int gt=t.indexOf('>',lt); if(gt<0)return null;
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
        }
        String r=out.toString().trim();
        return r.contains("\n")?r:null;
    }
    public static String prettyCss(String text) {
        if (text == null) return null;
        String t = text.trim();
        if (t.length() < 2 || t.length() > 524288 || !t.contains("{") || !t.contains("}")) return null;
        StringBuilder out = new StringBuilder();
        int depth = 0;
        boolean inStr = false;
        boolean esc = false;
        boolean lineComment = false;
        boolean blockComment = false;
        char quote = 0;
        for (int i = 0; i < t.length(); i++) {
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
            if (c == '/' && i + 1 < t.length() && t.charAt(i + 1) == '/' && (i == 0 || "\n;{}".indexOf(t.charAt(i - 1)) >= 0)) { lineComment = true; out.append(c); continue; }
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
        if(!s.contains("data:")&&!s.contains("event:"))return null;
        StringBuilder out=new StringBuilder(); int ev=0;
        for(String block:s.replace("\r\n","\n").split("\n\n+")){
            String b=block.trim(); if(b.isEmpty())continue; ev++;
            out.append("\u2014 \u4e8b\u4ef6 ").append(ev).append(" \u2014\n");
            for(String line:b.split("\n")) out.append(line).append("\n");
            out.append("\n");
        }
        return ev>0?out.toString().trim():null;
    }
    public static String prettyXml(String s){
        if(s==null||s.length()>512*1024)return null;
        s=s.trim();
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
                        toks.add(new String[]{self?"self":"open",name,raw});
                    }
                    i=j+1;
                }
            }else{
                int e=s.indexOf('<',i);
                if(e<0)e=n;
                String text=s.substring(i,e);
                if(!text.trim().isEmpty())toks.add(new String[]{"text","",text.trim()});
                i=e;
            }
        }
        if(toks.isEmpty())return null;
        StringBuilder out=new StringBuilder();
        List<String> stack=new ArrayList<>();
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
                    }else{
                        out.append('\n');pad(out,stack.size());out.append(tok[2]);
                    }
                    break;
                case "text":
                    if(stack.isEmpty())return null; // text outside root
                    out.append('\n');pad(out,stack.size());out.append(tok[2]);
                    break;
                case "self":
                    if(stack.isEmpty()){
                        if(sawRoot)return null;
                        sawRoot=true;rootClosed=true;
                        if(out.length()>0)out.append('\n');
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
                        out.append(n1[2]).append(n2[2]);t+=2;
                        if(stack.isEmpty())rootClosed=true;
                    }else stack.add(tok[1]);
                    break;
                }
                case "close": {
                    if(stack.isEmpty())return null;
                    String top=stack.remove(stack.size()-1);
                    if(!top.equals(tok[1]))return null;
                    out.append('\n');pad(out,stack.size());out.append(tok[2]);
                    if(stack.isEmpty())rootClosed=true;
                    break;
                }
                default:return null;
            }
        }
        if(!stack.isEmpty()||!sawRoot||!rootClosed)return null;
        return out.toString();
    }
    static boolean isXmlName(String name){
        if(name==null||name.isEmpty())return false;
        for(int i=0;i<name.length();i++){
            char c=name.charAt(i);
            if(!(Character.isLetterOrDigit(c)||c=='_'||c=='-'||c=='.'||c==':'))return false;
            if(i==0&&!(Character.isLetter(c)||c=='_'||c==':'))return false;
        }
        return true;
    }
    private static final char[] HEX="0123456789abcdef".toCharArray();
    public static String hexDump(byte[] b,int max){
        int n=Math.min(b.length,max);
        StringBuilder sb=new StringBuilder(n*5+64);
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
        if(n<1024)return n+" B";
        if(n<1024*1024)return String.format(Locale.ROOT,"%.1f KB",n/1024.0);
        return String.format(Locale.ROOT,"%.2f MB",n/1048576.0);
    }
    /** Text line tools (ProxyPin 文本编辑参考): mode sort/dedup/trim/upper/lower/reverse, default dedup. */
    public static String textLines(String text,String mode){
        java.util.List<String> lines=new java.util.ArrayList<>();
        for(String l:(text==null?"":text).split("\n",-1))lines.add(l);
        String m=mode==null?"":mode.trim().toLowerCase(java.util.Locale.ROOT);
        if(m.equals("sort"))java.util.Collections.sort(lines);
        else if(m.equals("reverse"))java.util.Collections.reverse(lines);
        else if(m.equals("upper")){for(int i=0;i<lines.size();i++)lines.set(i,lines.get(i).toUpperCase(java.util.Locale.ROOT));}
        else if(m.equals("lower")){for(int i=0;i<lines.size();i++)lines.set(i,lines.get(i).toLowerCase(java.util.Locale.ROOT));}
        else if(m.equals("trim")){java.util.List<String> o=new java.util.ArrayList<>();for(String l:lines)if(!l.trim().isEmpty())o.add(l.trim());lines=o;}
        else{java.util.List<String> o=new java.util.ArrayList<>();for(String l:lines)if(!o.contains(l))o.add(l);lines=o;}
        return String.join("\n",lines);
    }
    public static String diffLines(String a,String b){
        String[] x=a.split("\n",-1),y=b.split("\n",-1);
        StringBuilder sb=new StringBuilder();
        for(int i=0;i<Math.max(x.length,y.length);i++){
            String u=i<x.length?x[i]:"",v=i<y.length?y[i]:"";
            if(u.equals(v))sb.append("  ").append(u);
            else sb.append("- ").append(u).append("\n+ ").append(v);
            sb.append("\n");}
        return sb.toString().trim();
    }
    public static String regexFind(String pattern,String text){
        java.util.regex.Matcher m=java.util.regex.Pattern.compile(pattern).matcher(text);
        StringBuilder sb=new StringBuilder();int n=0;
        while(m.find()&&n<50){sb.append(++n).append(". ").append(m.group());
            for(int g=1;g<=m.groupCount();g++)sb.append("  $").append(g).append("=").append(m.group(g));
            sb.append("\n");}
        return n==0?"无匹配":sb.toString().trim();
    }
}
