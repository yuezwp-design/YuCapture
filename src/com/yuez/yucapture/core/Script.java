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
        r.headers=new ArrayList<>(headers);
        r.body=body==null?new byte[0]:body;
        if(script==null||script.isEmpty())return r;
        if(script.length()>20000)script=script.substring(0,20000);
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
        String stripped=stripStrings(script);
        int depth=0;
        for(char c:stripped.toCharArray()){
            if(c=='{')depth++;
            else if(c=='}'){depth--;if(depth<0)return "脚本花括号不匹配";}
        }
        if(depth!=0)return "脚本花括号不匹配";
        Matcher m=Pattern.compile("([A-Za-z_][A-Za-z0-9_]*)\\s*\\(").matcher(stripped);
        while(m.find())
            if(!KNOWN.contains(m.group(1)))
                return "未知脚本调用: "+m.group(1)+"（可用: setRequestHeader/setResponseHeader/"
                    +"replaceRequestBody/replaceResponseBody/setStatus/block/redirect/log/console.log/console.qr/"
                    +"let/if/getHeader/jsonPath）";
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
                Matcher letM=Pattern.compile("^let\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*=").matcher(rest);
                Matcher ifM=Pattern.compile("^if\\s*\\(").matcher(rest);
                if(letM.find()){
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
                    if(brace>=n||code.charAt(brace)!='{'){r.logs.add("if 后缺少 {");return;}
                    int braceEnd=matchBrace(code,brace);
                    if(braceEnd<0){r.logs.add("if 花括号不匹配");return;}
                    String thenBlock=code.substring(brace+1,braceEnd);
                    String elseBlock=null;
                    int after=skipWs(code,braceEnd+1);
                    if(code.startsWith("else",after)
                            &&(after+4>=n||!Character.isJavaIdentifierPart(code.charAt(after+4)))){
                        int b2=skipWs(code,after+4);
                        if(b2<n&&code.charAt(b2)=='{'){
                            int e2=matchBrace(code,b2);
                            if(e2>=0){elseBlock=code.substring(b2+1,e2);after=e2+1;}
                        }else if(code.startsWith("if",b2)){
                            // else if (...){...} [else ...]: capture the
                            // whole nested if as the else block.
                            int e2=ifStatementEnd(code,b2);
                            if(e2>b2){elseBlock=code.substring(b2,e2);after=e2;}
                        }
                    }
                    count++;
                    if(evalCond(cond))exec(thenBlock,depth+1);
                    else if(elseBlock!=null)exec(elseBlock,depth+1);
                    i=after;
                }else{
                    Matcher callM=CALL.matcher(rest);
                    Matcher anyM=Pattern.compile("^([A-Za-z_][A-Za-z0-9_]*)\\s*\\(").matcher(rest);
                    if(callM.lookingAt()){
                        count++;
                        apply(callM.group(1),parseArgs(callM.group(2)));
                        i+=callM.end();
                    }else if(anyM.find()){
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
        /** End index (exclusive) of an if/else-if/else statement at start, or -1. */
        int ifStatementEnd(String code,int start){
            Matcher m=Pattern.compile("^if\\s*\\(").matcher(code.substring(start));
            if(!m.find())return -1;
            int condEnd=matchParen(code,start+m.end()-1);
            if(condEnd<0)return -1;
            int brace=skipWs(code,condEnd+1);
            if(brace>=code.length()||code.charAt(brace)!='{')return -1;
            int braceEnd=matchBrace(code,brace);
            if(braceEnd<0)return -1;
            int after=skipWs(code,braceEnd+1);
            if(code.startsWith("else",after)
                    &&(after+4>=code.length()
                        ||!Character.isJavaIdentifierPart(code.charAt(after+4)))){
                int b2=skipWs(code,after+4);
                if(b2<code.length()&&code.charAt(b2)=='{'){
                    int e2=matchBrace(code,b2);
                    if(e2>=0)return e2+1;
                }else if(code.startsWith("if",b2)){
                    int e2=ifStatementEnd(code,b2);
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
                    case "redirect": if(isRequest&&args.size()>=1)r.redirect=args.get(0); break;
                    case "console.log":
                    case "console.qr":
                    case "log": {
                        if(fn.equals("console.qr")&&!args.isEmpty()) args.set(0,"[QR] "+args.get(0));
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
            for(String[] h:r.headers)tot+=h[0].length()+h[1].length();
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
            // expr == "x" | != | contains | startsWith ; bare expr = non-empty
            String[] ops={"==","!=","contains","startsWith"};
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
                    }
                }
            }
            String v=evalExpr(cond);
            return !v.isEmpty()&&!v.equals("false")&&!v.equals("0");
        }
        int indexOfOp(String cond,String op){
            // find operator outside quotes
            char q=0;
            for(int i=0;i+op.length()<=cond.length();i++){
                char c=cond.charAt(i);
                if(q!=0){if(c=='\\')i++;else if(c==q)q=0;continue;}
                if(c=='"'||c=='\''){q=c;continue;}
                if(cond.startsWith(op,i)){
                    if(op.equals("contains")||op.equals("startsWith")){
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
                            if(h[0].equalsIgnoreCase(args.get(0)))return h.length>1?h[1]:"";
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
            Matcher m=Pattern.compile("\\.([A-Za-z0-9_]+)|\\[(\\d+)]").matcher(p);
            while(m.find()){
                if(m.group(1)!=null)cur=Json.obj(cur).get(m.group(1));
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
                sb.append(e=='n'?'\n':e=='t'?'\t':e=='r'?'\r':e);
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
        // Quoted args returned literal (escapes decoded); unquoted args
        // prefixed \u0001 so callers evalExpr them (vars / nested calls).
        List<String> out=new ArrayList<>();
        int i=0;
        while(i<s.length()){
            while(i<s.length()&&(Character.isWhitespace(s.charAt(i))||s.charAt(i)==','))i++;
            if(i>=s.length())break;
            char c=s.charAt(i);
            if(c=='"'||c=='\''){
                StringBuilder sb=new StringBuilder();i++;
                while(i<s.length()&&s.charAt(i)!=c){
                    if(s.charAt(i)=='\\'&&i+1<s.length()){
                        char e=s.charAt(i+1);i+=2;
                        sb.append(e=='n'?'\n':e=='t'?'\t':e=='r'?'\r':e);
                    }else sb.append(s.charAt(i++));
                }
                i++;out.add(sb.toString());
            }else{
                int start=i,depth=0;char q=0;
                while(i<s.length()){
                    char ch=s.charAt(i);
                    if(q!=0){if(ch=='\\')i++;else if(ch==q)q=0;}
                    else if(ch=='"'||ch=='\'')q=ch;
                    else if(ch=='(')depth++;
                    else if(ch==')')depth--;
                    else if(ch==','&&depth==0)break;
                    i++;
                }
                out.add("\u0001"+s.substring(start,i).trim());
            }
        }
        return out;
    }
}
