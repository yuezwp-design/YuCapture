package com.yuez.yucapture.core;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;
/**
 * Lightweight rule script sandbox. No loops/eval/network/file access:
 * only whitelisted rewrite calls, bounded length and call count.
 * Example:
 *   onRequest: setRequestHeader("X-Debug","1"); replaceRequestBody("a","b")
 *   onResponse: setStatus(201); setResponseHeader("X-From","YuCapture")
 * Calls without a section prefix apply to both stages where sensible.
 *
 * DSL extensions (vc363):
 *   let tok = jsonPath("$.data.token")
 *   let ua = getHeader("User-Agent")
 *   if (method() == "POST") { setRequestHeader("X-Tok","{{tok}}") }
 *   else { log("skip") }
 * Conditions: ==, !=, contains, startsWith against a quoted string.
 * Expressions: "literal", getHeader("X")/header("X"), jsonPath("$.a.b[0]"),
 * bodyText(), status(), method(), url(), variables, joined with +.
 * Unknown calls are reported in logs instead of silently skipped.
 */
public final class Script {
    private Script(){}
    public static final class Result {
        public List<String[]> headers;
        public byte[] body;
        public int status=0;
        public boolean block=false;
        public String redirect="";
        public List<String> logs=new ArrayList<>();
    }
    public static final class Context {
        public String method="", url="";
        public int status=0;
        public Context() {}
        public Context(String method, String url, int status) {
            this.method = method == null ? "" : method;
            this.url = url == null ? "" : url;
            this.status = status;
        }
    }
    // Arguments may contain ')' inside quotes: match quoted spans atomically.
    static final Pattern CALL=Pattern.compile(
        "(setRequestHeader|deleteRequestHeader|replaceRequestBody|setResponseHeader|deleteResponseHeader|replaceResponseBody|setStatus|block|redirect|log|console\\.log|console\\.qr)\\s*\\(((?:\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|[^)\"'])*)\\)");
    static final Set<String> KNOWN=new HashSet<>(Arrays.asList(
        "setRequestHeader","deleteRequestHeader","replaceRequestBody",
        "setResponseHeader","deleteResponseHeader","replaceResponseBody",
        "setStatus","block","redirect","log","console","qr",
        "getHeader","header","jsonPath","bodyText","status","method","url","if","let"));

    public static Result run(String script,boolean isRequest,List<String[]> headers,byte[] body){
        return run(script,isRequest,headers,body,new Context());
    }
    public static Result run(String script,boolean isRequest,List<String[]> headers,
                             byte[] body,Context ctx){
        Result r=new Result();
        r.headers=headers==null?new ArrayList<>():new ArrayList<>(headers);
        r.body=body==null?new byte[0]:body;
        if(script==null||script.isEmpty())return r;
        if(script.length()>20000)script=script.substring(0,20000);
        script=stripComments(script);
        String section=extractSection(script,isRequest?"onRequest":"onResponse");
        String code=section!=null?section:script;
        Exec ex=new Exec(r,isRequest,ctx==null?new Context():ctx);
        ex.exec(code,0);
        return r;
    }
    /** Save-time validation: unknown calls / unbalanced braces or quotes.
     *  Returns error text or null. */
    public static String validate(String script){
        if(script==null||script.trim().isEmpty())return "脚本不能为空";
        if(script.length()>20000)return "脚本过长（上限 20000 字符）";
        String noComments=stripComments(script);
        if(!quotesBalanced(noComments))return "脚本引号不匹配";
        if(hasUnterminatedBlockComment(script))return "脚本块注释未闭合（缺少 */）";
        String stripped=stripStrings(noComments);
        int depth=0;
        for(char c:stripped.toCharArray()){
            if(c=='{')depth++;
            else if(c=='}'){depth--;if(depth<0)return "脚本花括号不匹配";}
        }
        if(depth!=0)return "脚本花括号不匹配";
        // Unbalanced parens passed validation and then silently
        // never ran (log("x" saved fine, did nothing).
        int pdepth=0;
        for(char c:stripped.toCharArray()){
            if(c=='(')pdepth++;
            else if(c==')'){pdepth--;if(pdepth<0)return "脚本括号不匹配";}
        }
        if(pdepth!=0)return "脚本括号不匹配";
        String argErr=validateArgCounts(stripped,noComments);
        if(argErr!=null)return argErr;
        Matcher sm=Pattern.compile(
                "setStatus\\s*\\(\\s*\"?(-?[0-9]+)\"?\\s*\\)")
                .matcher(noComments);
        while(sm.find()){
            int code=Integer.parseInt(sm.group(1));
            if(code<100||code>599)return "setStatus 状态码需在 100-599";
        }
        Matcher sq=Pattern.compile(
                "setStatus\\s*\\(\\s*\"([^\"]*)\"\\s*\\)")
                .matcher(noComments);
        while(sq.find())
            if(!sq.group(1).trim().matches("-?[0-9]+"))
                return "setStatus 参数必须是数字";
        Matcher m=Pattern.compile("([A-Za-z_][A-Za-z0-9_]*)\\s*\\(").matcher(stripped);
        while(m.find())
            if(!KNOWN.contains(m.group(1)))
                return "未知脚本调用: "+m.group(1)+"（可用: setRequestHeader/setResponseHeader/"
                    +"replaceRequestBody/replaceResponseBody/setStatus/block/redirect/log/console.log/console.qr/"
                    +"let/if/getHeader/jsonPath）";
        return null;
    }
    /** Known calls with too few arguments saved fine and then
     *  silently no-opped at run time (setRequestHeader("X-A")). */
    private static String validateArgCounts(String stripped,String raw){
        java.util.Map<String,Integer> minArgs=new java.util.HashMap<>();
        minArgs.put("setRequestHeader",2);
        minArgs.put("setResponseHeader",2);
        minArgs.put("replaceRequestBody",2);
        minArgs.put("replaceResponseBody",2);
        minArgs.put("deleteRequestHeader",1);
        minArgs.put("deleteResponseHeader",1);
        minArgs.put("setStatus",1);
        minArgs.put("redirect",1);
        minArgs.put("getHeader",1);
        minArgs.put("header",1);
        minArgs.put("jsonPath",1);
        Matcher m=Pattern.compile("([A-Za-z_][A-Za-z0-9_]*)\\s*\\(")
                .matcher(stripped);
        while(m.find()){
            Integer min=minArgs.get(m.group(1));
            if(min==null)continue;
            // Scan the raw text (string contents count as an
            // argument; stripStrings blanks them to spaces).
            int open=m.end()-1,depth=0,args=0;boolean any=false;char q=0;
            for(int i=open;i<raw.length();i++){
                char c=raw.charAt(i);
                if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
                if(c=='"'||c=='\''){q=c;any=true;continue;}
                if(c=='('){depth++;if(depth>1)any=true;}
                else if(c==')'){depth--;if(depth==0)break;}
                else if(depth==1&&c==','){args++;any=true;}
                else if(depth>=1&&!Character.isWhitespace(c))any=true;
            }
            if(any)args++;
            if(args<min)
                return m.group(1)+" 参数太少（至少 "+min+" 个）";
        }
        return null;
    }
    private static String stripStrings(String s){
        StringBuilder sb=new StringBuilder(s.length());
        char q=0;
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(q!=0){
                if(c=='\\')i++;
                else if(c==q)q=0;
                sb.append(' ');
            }else if(c=='"'||c=='\''){q=c;sb.append(' ');}
            else sb.append(c);
        }
        return sb.toString();
    }

    /** Remove line and block comments outside strings, preserving
     *  string contents and newlines. Commented-out calls used to run:
     *  the executor skipped the slashes as junk and applied the call. */
    static String stripComments(String s){
        StringBuilder sb=new StringBuilder(s.length());
        char q=0;
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(q!=0){
                sb.append(c);
                if(c=='\\'&&i+1<s.length())sb.append(s.charAt(++i));
                else if(c==q)q=0;
            }else if(c=='"'||c=='\''){q=c;sb.append(c);}
            else if(c=='/'&&i+1<s.length()&&s.charAt(i+1)=='/'){
                while(i<s.length()&&s.charAt(i)!='\n'){sb.append(' ');i++;}
                if(i<s.length())sb.append('\n');
            }else if(c=='/'&&i+1<s.length()&&s.charAt(i+1)=='*'){
                sb.append("  ");i+=2;
                while(i<s.length()&&!(s.charAt(i)=='*'&&i+1<s.length()
                        &&s.charAt(i+1)=='/')){
                    sb.append(s.charAt(i)=='\n'?'\n':' ');i++;
                }
                if(i<s.length()){sb.append("  ");i++;}
            }else sb.append(c);
        }
        return sb.toString();
    }
    private static boolean hasUnterminatedBlockComment(String s){
        char q=0;
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(q!=0){if(c=='\\')i++;else if(c==q)q=0;}
            else if(c=='"'||c=='\'')q=c;
            else if(c=='/'&&i+1<s.length()&&s.charAt(i+1)=='/'){
                while(i<s.length()&&s.charAt(i)!='\n')i++;
            }else if(c=='/'&&i+1<s.length()&&s.charAt(i+1)=='*'){
                int e=s.indexOf("*/",i+2);
                if(e<0)return true;
                i=e+1;
            }
        }
        return false;
    }
    private static boolean quotesBalanced(String s){
        char q=0;
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(q!=0){if(c=='\\')i++;else if(c==q)q=0;}
            else if(c=='"'||c=='\'')q=c;
        }
        return q==0;
    }

    private static final class Exec {
        final Result r; final boolean isRequest; final Context ctx;
        final Map<String,String> vars=new HashMap<>(); long budgetUsed=0; static final long BUDGET=4L*1024*1024;
        int count=0; int exprDepth=0;
        final long deadline=System.currentTimeMillis()+2000;
        Exec(Result r,boolean isRequest,Context ctx){
            this.r=r;this.isRequest=isRequest;this.ctx=ctx;
        }
        void exec(String code,int depth){
            if(depth>8){r.logs.add("if 嵌套过深");return;}
            int i=0,n=code.length();
            while(i<n){
                if(count>=200)return; // call-count fuse (logs stay capped too)
                if(System.currentTimeMillis()>deadline){r.logs.add("script timeout fuse");return;}
                // skip separators / whitespace
                while(i<n&&(Character.isWhitespace(code.charAt(i))||code.charAt(i)==';'))i++;
                if(i>=n)break;
                String rest=code.substring(i);
                Matcher letM=Pattern.compile("^(?:let\\s+)?([A-Za-z_][A-Za-z0-9_]*)\\s*=(?!=)").matcher(rest);
                Matcher ifM=Pattern.compile("^if\\s*\\(").matcher(rest);
                if(letM.find()&&!(rest.startsWith("if")
                        &&(rest.length()==2
                            ||!Character.isJavaIdentifierPart(
                                rest.charAt(2))))){
                    int semi=statementEnd(code,i);
                    String expr=code.substring(i+letM.end(),semi).trim();
                    vars.put(letM.group(1),evalExpr(expr));
                    count++;
                    i=semi+1;
                }else if(ifM.find()){
                    int condEnd=matchParen(code,i+ifM.end()-1);
                    if(condEnd<0){r.logs.add("if 条件括号不匹配");return;}
                    String cond=code.substring(i+ifM.end(),condEnd).trim();
                    int brace=skipWs(code,condEnd+1);
                    String thenBlock; int after;
                    if(brace<n&&code.charAt(brace)=='{'){
                        int braceEnd=matchBrace(code,brace);
                        if(braceEnd<0){r.logs.add("if 花括号不匹配");return;}
                        thenBlock=code.substring(brace+1,braceEnd);
                        after=skipWs(code,braceEnd+1);
                    }else{
                        // Brace-less single statement, JS-style:
                        // if (c) log("x"); else log("y")
                        int e2=statementSpanEnd(code,brace);
                        if(e2<=brace){r.logs.add("if 后缺少语句");return;}
                        thenBlock=code.substring(brace,e2);
                        after=skipWs(code,e2);
                        if(after<n&&code.charAt(after)==';')after=skipWs(code,after+1);
                    }
                    String elseBlock=null;
                    if(code.startsWith("else",after)
                            &&(after+4>=n||!Character.isJavaIdentifierPart(code.charAt(after+4)))){
                        int b2=skipWs(code,after+4);
                        if(b2<n&&code.charAt(b2)=='{'){
                            int e2=matchBrace(code,b2);
                            if(e2>=0){elseBlock=code.substring(b2+1,e2);after=e2+1;}
                        }else if((code.startsWith("if",b2)&&(b2+2>=n||b2+2>=code.length()||!Character.isJavaIdentifierPart(code.charAt(b2+2))))){
                            // else if (...){...} [else ...]: capture the
                            // whole nested if as the else block.
                            int e2=ifStatementEnd(code,b2);
                            if(e2>b2){elseBlock=code.substring(b2,e2);after=e2;}
                        }else{
                            int e2=statementSpanEnd(code,b2);
                            if(e2>b2){elseBlock=code.substring(b2,e2);after=e2;}
                        }
                    }
                    count++;
                    if(evalCond(cond))exec(thenBlock,depth+1);
                    else if(elseBlock!=null)exec(elseBlock,depth+1);
                    i=after;
                }else{
                    Matcher callM=Pattern.compile(
                        "^(setRequestHeader|deleteRequestHeader|replaceRequestBody|setResponseHeader|deleteResponseHeader|replaceResponseBody|setStatus|block|redirect|log|console\\.log|console\\.qr|qr)\\s*\\(").matcher(rest);
                    Matcher anyM=Pattern.compile("^([A-Za-z_][A-Za-z0-9_]*)\\s*\\(").matcher(rest);
                    int callEnd=callM.lookingAt()?matchParen(rest,callM.end()-1):-1;
                    boolean anyFound=!callM.lookingAt()&&anyM.find();
                    if(callM.lookingAt()&&callEnd>=0){
                        count++;
                        apply(callM.group(1),parseArgs(rest.substring(callM.end(),callEnd)));
                        i+=callEnd+1;
                    }else if(anyFound&&KNOWN.contains(anyM.group(1))){
                        // Expression function as a statement
                        // (getHeader("X");): evaluate and discard
                        // instead of logging unknown-call.
                        int end=matchParen(code,i+anyM.end()-1);
                        count++;
                        if(end>=0)evalExpr(code.substring(i,end+1));
                        i=end>=0?end+1:i+anyM.end();
                    }else if(anyFound){
                        int end=matchParen(code,i+anyM.end()-1);
                        r.logs.add("未知脚本调用: "+anyM.group(1));
                        count++;
                        i=end>=0?end+1:i+anyM.end();
                    }else{
                        // skip junk token so we always make progress
                        // (identifier run or single char)
                        if(Character.isJavaIdentifierStart(code.charAt(i))){
                            while(i<n&&Character.isJavaIdentifierPart(code.charAt(i)))i++;
                        }else i++;
                    }
                }
            }
        }
        /** End (exclusive) of one statement at start: a call, let/assign
         *  or nested if, without consuming a following else. */
        int statementSpanEnd(String code,int start){
            int s=skipWs(code,start);
            if(code.startsWith("if",s)
                    &&(s+2>=code.length()||!Character.isJavaIdentifierPart(code.charAt(s+2)))){
                int e=ifStatementEnd(code,s);
                return e>0?e:s;
            }
            char q=0;int depth=0;
            for(int i=s;i<code.length();i++){
                char c=code.charAt(i);
                if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
                if(c=='"'||c=='\'')q=c;
                else if(c=='('||c=='{')depth++;
                else if(c==')'||c=='}'){depth--;if(depth==0&&c==')')return i+1;if(depth<0)return i;}
                else if((c==';'||c=='\n')&&depth==0)return i;
            }
            return code.length();
        }
        /** End index (exclusive) of an if/else-if/else statement at start, or -1. */
        int ifStatementEnd(String code,int start){
            Matcher m=Pattern.compile("^if\\s*\\(").matcher(code.substring(start));
            if(!m.find())return -1;
            int condEnd=matchParen(code,start+m.end()-1);
            if(condEnd<0)return -1;
            int brace=skipWs(code,condEnd+1);
            int braceEnd;
            if(brace<code.length()&&code.charAt(brace)=='{'){
                braceEnd=matchBrace(code,brace);
                if(braceEnd<0)return -1;
            }else{
                int e2=statementSpanEnd(code,brace);
                if(e2<=brace)return -1;
                braceEnd=e2-1;
            }
            int after=skipWs(code,braceEnd+1);
            if(after<code.length()&&code.charAt(after)==';')after=skipWs(code,after+1);
            if(code.startsWith("else",after)
                    &&(after+4>=code.length()
                        ||!Character.isJavaIdentifierPart(code.charAt(after+4)))){
                int b2=skipWs(code,after+4);
                if(b2<code.length()&&code.charAt(b2)=='{'){
                    int e2=matchBrace(code,b2);
                    if(e2>=0)return e2+1;
                }else if((code.startsWith("if",b2)&&(b2+2>=code.length()||!Character.isJavaIdentifierPart(code.charAt(b2+2))))){
                    int e2=ifStatementEnd(code,b2);
                    if(e2>b2)return e2;
                }else{
                    int e2=statementSpanEnd(code,b2);
                    if(e2>b2)return e2;
                }
            }
            return braceEnd+1;
        }
        void apply(String fn,List<String> rawArgs){
            List<String> args=new ArrayList<>();
            for(String a:rawArgs)args.add(a.startsWith("\u0001")?evalExpr(a.substring(1)):template(a));
            try{
                switch(fn){
                    case "setRequestHeader":
                        if(isRequest&&args.size()>=2&&headerBudgetOk(args))r.headers=Rules.applyHeader(r.headers,args.get(0),args.get(1));
                        break;
                    case "deleteRequestHeader":
                        if(isRequest&&args.size()>=1)r.headers=Rules.applyHeader(r.headers,args.get(0),"");
                        break;
                    case "replaceRequestBody":
                        if(isRequest&&args.size()>=2)r.body=Rules.applyBodyReplace(r.body,args.get(0),args.get(1),false);
                        break;
                    case "setResponseHeader":
                        if(!isRequest&&args.size()>=2&&headerBudgetOk(args))r.headers=Rules.applyHeader(r.headers,args.get(0),args.get(1));
                        break;
                    case "deleteResponseHeader":
                        if(!isRequest&&args.size()>=1)r.headers=Rules.applyHeader(r.headers,args.get(0),"");
                        break;
                    case "replaceResponseBody":
                        if(!isRequest&&args.size()>=2)r.body=Rules.applyBodyReplace(r.body,args.get(0),args.get(1),false);
                        break;
                    case "setStatus":
                        if(!isRequest&&args.size()>=1){
                            int statusCode=Integer.parseInt(args.get(0).trim());
                            if(statusCode>=100&&statusCode<=599)r.status=statusCode;
                            else r.logs.add("setStatus out of range: "+statusCode);
                        }
                        break;
                    case "block": if(isRequest)r.block=true; break;
                    case "redirect": if(isRequest&&args.size()>=1){
                        // Same bar as Rules.validate: a script redirect
                        // goes straight into the Location header, CRLF
                        // here was response splitting.
                        String u=args.get(0).trim();
                        String ul=u.toLowerCase(Locale.ROOT);
                        boolean ok=(ul.startsWith("http://")||ul.startsWith("https://"))
                            &&u.chars().noneMatch(ch->ch<=32||ch==127);
                        if(ok)r.redirect=u;
                        else r.logs.add("redirect 目标不合法（须 http(s):// 且无空格/控制字符）: "+u);
                    } break;
                    case "console.log":
                    case "qr":
                    case "console.qr":
                    case "log": {
                        if((fn.equals("console.qr")||fn.equals("qr"))&&!args.isEmpty()) args.set(0,"[QR] "+args.get(0));
                        String lv=args.isEmpty()?"":args.get(0);
                        long tot=0;for(String x:r.logs)tot+=x.length();
                        if(tot<16384)r.logs.add(lv.length()>4096?lv.substring(0,4096):lv);
                        break;
                    }
                }
            }catch(Exception e){r.logs.add(fn+" error: "+e.getMessage());}
        }
        boolean headerBudgetOk(List<String> args){
            if(r.headers.size()>=128){r.logs.add("脚本头个数超限");return false;}
            long tot=args.get(0).length()+args.get(1).length();
            for(String[] h:r.headers)if(h!=null&&h.length>1&&h[0]!=null&&h[1]!=null)tot+=h[0].length()+h[1].length();
            if(tot>131072){r.logs.add("脚本头总长超限");return false;}
            return true;
        }
        String template(String s){
            if(s==null||!s.contains("{{"))return s==null?"":s;
            Matcher m=Pattern.compile("\\{\\{\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*}}").matcher(s);
            StringBuffer sb=new StringBuffer();
            while(m.find()){
                String v=vars.getOrDefault(m.group(1),"");
                if(sb.length()+v.length()>65536)v=v.substring(0,Math.max(0,65536-sb.length()));
                m.appendReplacement(sb,Matcher.quoteReplacement(v));
                if(sb.length()>=65536)break;
            }
            if(sb.length()<65536)m.appendTail(sb);
            String out=sb.toString();
            return out.length()>65536?out.substring(0,65536):out;
        }
        boolean evalCond(String cond){
            cond=cond.trim();
            // Parenthesised condition ((status() == 200)) fell
            // through to bare-expr truthiness on "(status()" and
            // was always false; !cond was always true.
            if(cond.startsWith("!")&&!cond.startsWith("!="))
                return !evalCond(cond.substring(1));
            if(cond.startsWith("(")&&matchParen(cond,0)==cond.length()-1)
                return evalCond(cond.substring(1,cond.length()-1));
            // || lowest, then &&, both outside quotes/parens.
            List<String> ors=splitCond(cond,"||");
            if(ors.size()>1){for(String o:ors)if(evalCond(o))return true;return false;}
            List<String> ands=splitCond(cond,"&&");
            if(ands.size()>1){for(String o:ands)if(!evalCond(o))return false;return true;}
            // >= / endsWith used to fall through to bare-expr truthiness
            // (always true), so status()>=400 fired on 200 too.
            String[] ops={"==","!=",">=","<=",">","<","contains","startsWith","endsWith"};
            for(String op:ops){
                int idx=indexOfOp(cond,op);
                if(idx>0){
                    String left=evalExpr(cond.substring(0,idx).trim());
                    String right=evalExpr(cond.substring(idx+op.length()).trim());
                    switch(op){
                        case "==":return left.equals(right);
                        case "!=":return !left.equals(right);
                        case "contains":return left.contains(right);
                        case "startsWith":return left.startsWith(right);
                        case "endsWith":return left.endsWith(right);
                        default:{
                            int cmp;
                            try{cmp=Double.compare(Double.parseDouble(left.trim()),
                                    Double.parseDouble(right.trim()));}
                            catch(Exception e){cmp=left.compareTo(right);}
                            if(op.equals(">="))return cmp>=0;
                            if(op.equals("<="))return cmp<=0;
                            if(op.equals(">"))return cmp>0;
                            return cmp<0;
                        }
                    }
                }
            }
            String v=evalExpr(cond);
            return !v.isEmpty()&&!v.equals("false")&&!v.equals("0");
        }
        List<String> splitCond(String cond,String sep){
            List<String> out=new ArrayList<>();
            char q=0;int depth=0,last=0;
            for(int i=0;i+sep.length()<=cond.length();i++){
                char c=cond.charAt(i);
                if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
                if(c=='"'||c=='\''){q=c;continue;}
                if(c=='(')depth++;
                else if(c==')')depth--;
                else if(depth==0&&cond.startsWith(sep,i)){
                    out.add(cond.substring(last,i));last=i+sep.length();i=last-1;
                }
            }
            out.add(cond.substring(last));
            return out;
        }
        int indexOfOp(String cond,String op){
            // find operator outside quotes
            char q=0;
            for(int i=0;i+op.length()<=cond.length();i++){
                char c=cond.charAt(i);
                if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
                if(c=='"'||c=='\''){q=c;continue;}
                if(cond.startsWith(op,i)){
                    if(op.equals("contains")||op.equals("startsWith")||op.equals("endsWith")){
                        boolean leftOk=i==0||!Character.isJavaIdentifierPart(cond.charAt(i-1));
                        int after=i+op.length();
                        boolean rightOk=after>=cond.length()
                                ||!Character.isJavaIdentifierPart(cond.charAt(after));
                        if(!leftOk||!rightOk)continue;
                    }
                    return i;
                }
            }
            return -1;
        }
        /** Expression: parts joined by '+' outside quotes/parens. */
        String evalExpr(String expr){
            if(exprDepth>32){r.logs.add("表达式嵌套过深已拒绝");return "";}
            if(System.currentTimeMillis()>deadline){r.logs.add("script timeout fuse");return "";}
            exprDepth++;
            try{return evalExprInner(expr);}finally{exprDepth--;}
        }
        String evalExprInner(String expr){
            List<String> parts=splitTop(expr,'+');
            StringBuilder sb=new StringBuilder();
            for(String p:parts){
                String v=evalAtom(p.trim());
                budgetUsed+=v.length();
                if(budgetUsed>BUDGET){
                    r.logs.add("脚本总预算超限已截断");
                    int keep=(int)Math.max(0,BUDGET-(budgetUsed-v.length()));
                    if(keep>0)sb.append(v,0,Math.min(keep,v.length()));
                    break;
                }
                sb.append(v);
                if(sb.length()>1024*1024){
                    r.logs.add("脚本表达式超长已截断");
                    return sb.substring(0,1024*1024);
                }
            }
            return sb.toString();
        }
        String evalAtom(String a){
            if(a.isEmpty())return "";
            if((a.startsWith("\"")&&a.endsWith("\"")&&a.length()>=2)
                    ||(a.startsWith("'")&&a.endsWith("'")&&a.length()>=2))
                return template(unescape(a.substring(1,a.length()-1)));
            Matcher fn=Pattern.compile("^([A-Za-z_][A-Za-z0-9_]*)\\s*\\((.*)\\)$",
                    Pattern.DOTALL).matcher(a);
            if(fn.find()){
                String name=fn.group(1);
                List<String> rawA=parseArgs(fn.group(2));
                List<String> args=new ArrayList<>();
                for(String ra:rawA)args.add(ra.startsWith("\u0001")?evalExpr(ra.substring(1)):ra);
                switch(name){
                    case "getHeader": case "header": {
                        if(args.isEmpty())return "";
                        for(String[] h:r.headers)
                            if(h!=null&&h.length>0&&h[0]!=null
                                    &&h[0].equalsIgnoreCase(args.get(0)))
                                return h.length>1&&h[1]!=null?h[1]:"";
                        return "";
                    }
                    case "jsonPath":
                        return args.isEmpty()?"":jsonPath(
                                new String(r.body,StandardCharsets.UTF_8),args.get(0));
                    case "bodyText":
                        return new String(r.body,StandardCharsets.UTF_8);
                    case "status": return String.valueOf(ctx.status);
                    case "method": return ctx.method;
                    case "url": return ctx.url;
                    default:
                        r.logs.add("未知脚本调用: "+name);
                        return "";
                }
            }
            if(vars.containsKey(a))return vars.get(a);
            return template(a);
        }
    }
    static String jsonPath(String json,String path){
        try{
            Object cur=Json.parse(json);
            String p=path.trim();
            if(p.startsWith("$"))p=p.substring(1);
            // Whole path must be .key / [index] segments: "$.a-b" used
            // to silently return $.a, ignoring the trailing garbage.
            if(!p.matches("(\\.[A-Za-z0-9_\\-\\u0080-\\uFFFF]+|\\[\\d+]|\\['[^']*']|\\[\"[^\"]*\"])+")&&!p.isEmpty())
                return "";
            Matcher m=Pattern.compile(
                "\\.([A-Za-z0-9_\\-\\u0080-\\uFFFF]+)|\\[(\\d+)]|\\['([^']*)']|\\[\"([^\"]*)\"]").matcher(p);
            while(m.find()){
                if(m.group(1)!=null)cur=Json.obj(cur).get(m.group(1));
                else if(m.group(3)!=null)cur=Json.obj(cur).get(m.group(3));
                else if(m.group(4)!=null)cur=Json.obj(cur).get(m.group(4));
                else{
                    List<Object> arr=Json.arr(cur);
                    int idx=Integer.parseInt(m.group(2));
                    cur=idx<arr.size()?arr.get(idx):null;
                }
                if(cur==null)return "";
            }
            if(cur instanceof Double){
                double d=(Double)cur;
                return d==Math.floor(d)&&!Double.isInfinite(d)
                        ?String.valueOf((long)d):String.valueOf(d);
            }
            return cur instanceof Map||cur instanceof List?"":String.valueOf(cur);
        }catch(Exception e){return "";}
    }
    private static List<String> splitTop(String s,char sep){
        List<String> out=new ArrayList<>();
        int depth=0,start=0;char q=0;
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
            if(c=='"'||c=='\'')q=c;
            else if(c=='(')depth++;
            else if(c==')')depth--;
            else if(c==sep&&depth==0){out.add(s.substring(start,i));start=i+1;}
        }
        out.add(s.substring(start));
        return out;
    }
    private static int skipWs(String s,int i){
        while(i<s.length()&&Character.isWhitespace(s.charAt(i)))i++;
        return i;
    }
    private static int statementEnd(String s,int from){
        char q=0;int depth=0;
        for(int i=from;i<s.length();i++){
            char c=s.charAt(i);
            if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
            if(c=='"'||c=='\'')q=c;
            else if(c=='(')depth++;
            else if(c==')')depth--;
            else if((c==';'||c=='\n')&&depth==0)return i;
        }
        return s.length();
    }
    private static int matchParen(String s,int open){
        int depth=0;char q=0;
        for(int i=open;i<s.length();i++){
            char c=s.charAt(i);
            if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
            if(c=='"'||c=='\'')q=c;
            else if(c=='(')depth++;
            else if(c==')'){depth--;if(depth==0)return i;}
        }
        return -1;
    }
    private static int matchBrace(String s,int open){
        int depth=0;char q=0;
        for(int i=open;i<s.length();i++){
            char c=s.charAt(i);
            if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
            if(c=='"'||c=='\'')q=c;
            else if(c=='{')depth++;
            else if(c=='}'){depth--;if(depth==0)return i;}
        }
        return -1;
    }
    private static String unescape(String s){
        StringBuilder sb=new StringBuilder();
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(c=='\\'&&i+1<s.length()){
                char e=s.charAt(++i);
                if(e=='u'&&i+4<s.length()
                        &&s.substring(i+1,i+5).matches("[0-9A-Fa-f]{4}")){
                    sb.append((char)Integer.parseInt(s.substring(i+1,i+5),16));
                    i+=4;
                }else if(e=='x'&&i+2<s.length()
                        &&s.substring(i+1,i+3).matches("[0-9A-Fa-f]{2}")){
                    sb.append((char)Integer.parseInt(s.substring(i+1,i+3),16));
                    i+=2;
                }else sb.append(e=='n'?'\n':e=='t'?'\t':e=='r'?'\r':e);
            }else sb.append(c);
        }
        return sb.toString();
    }
    static String extractSection(String script,String name){
        // Only a real "onRequest:" / "onResponse:" header counts; the word
        // inside a string argument must not trigger section extraction.
        Matcher hm=Pattern.compile("(?m)(?:^|[;\\n])\\s*(onRequest|onResponse)\\s*:").matcher(script);
        String found=null;
        int start=-1,end=script.length();
        while(hm.find()){
            if(start>=0){end=hm.start();break;}
            if(hm.group(1).equals(name)){start=hm.end();}
            else if(found==null){found="other";}
        }
        if(start<0)return found!=null?"":null;
        return script.substring(start,end);
    }
    static List<String> parseArgs(String s){
        // Split on top-level commas only. A part that is one whole
        // quoted string is a literal; anything else ("a"+"b",
        // getHeader("X"), var) is an expression, prefixed \u0001 so
        // callers evalExpr it. The old scanner returned "a" and
        // +"b" as two args, silently dropping the concatenation.
        List<String> out=new ArrayList<>();
        if(s.trim().isEmpty())return out;
        for(String part:splitTop(s,',')){
            String a=part.trim();
            if(a.length()>=2&&(a.charAt(0)=='"'||a.charAt(0)=='\'')
                    &&quotedSpanEnd(a)==a.length())
                out.add(unescape(a.substring(1,a.length()-1)));
            else out.add("\u0001"+a);
        }
        return out;
    }
    /** Index just past the closing quote of a string starting at 0, or -1. */
    private static int quotedSpanEnd(String a){
        char q=a.charAt(0);
        for(int i=1;i<a.length();i++){
            char c=a.charAt(i);
            if(c=='\\')i++;
            else if(c==q)return i+1;
        }
        return -1;
    }
}
