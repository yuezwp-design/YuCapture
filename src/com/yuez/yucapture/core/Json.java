
package com.yuez.yucapture.core;
import java.util.*;
/** Minimal JSON parser -> Map/List/String/Double/Boolean/null. */
public final class Json {
    // Compiled once: String.matches() recompiled this per number token,
    // which dominated parsing number-heavy HAR/Postman/MCP payloads.
    private static final java.util.regex.Pattern NUM_RE=
        java.util.regex.Pattern.compile("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");
    private final String s; private int i; private int depth;
    private Json(String s){this.s=s;}
    public static Object parse(String s){
        if(s==null)throw new IllegalArgumentException("null json");
        if(s.startsWith("\uFEFF"))s=s.substring(1); // BOM HAR/Postman/MCP files
        Json j=new Json(s); j.ws();
        Object v=j.value(); j.ws();
        if(j.i<s.length())throw new IllegalArgumentException("trailing data at "+j.i);
        return v;
    }
    void ws(){
        // JSON whitespace is only space/tab/CR/LF; Character.isWhitespace
        // also ate VT/FF, accepting documents other parsers reject.
        while(i<s.length()){
            char c=s.charAt(i);
            if(c==' '||c=='\t'||c=='\n'||c=='\r')i++;else break;
        }
    }
    Object value(){
        if(++depth>256)throw new IllegalArgumentException("json too deep");
        try{return value0();}finally{depth--;}
    }
    Object value0(){
        if(i>=s.length())throw new IllegalArgumentException("unexpected end of json");
        char c=s.charAt(i);
        if(c=='{'){
            i++; Map<String,Object> m=new LinkedHashMap<>(); ws();
            if(i<s.length()&&s.charAt(i)=='}'){i++;return m;}
            while(true){
                ws(); String k=string(); ws();
                if(i>=s.length()||s.charAt(i)!=':')
                    throw new IllegalArgumentException("expected ':' at "+i);
                i++; ws(); m.put(k,value()); ws();
                if(i<s.length()&&s.charAt(i)==','){i++;continue;}
                if(i<s.length()&&s.charAt(i)=='}'){i++;return m;}
                throw new IllegalArgumentException("expected ',' or '}' at "+i);
            }
        }
        if(c=='['){
            i++; List<Object> l=new ArrayList<>(); ws();
            if(i<s.length()&&s.charAt(i)==']'){i++;return l;}
            while(true){
                ws(); l.add(value()); ws();
                if(i<s.length()&&s.charAt(i)==','){i++;continue;}
                if(i<s.length()&&s.charAt(i)==']'){i++;return l;}
                throw new IllegalArgumentException("expected ',' or ']' at "+i);
            }
        }
        if(c=='"')return string();
        if(s.startsWith("true",i)){i+=4;return Boolean.TRUE;}
        if(s.startsWith("false",i)){i+=5;return Boolean.FALSE;}
        if(s.startsWith("null",i)){i+=4;return null;}
        int start=i;
        while(i<s.length()&&"-+0123456789.eE".indexOf(s.charAt(i))>=0)i++;
        if(start==i)throw new IllegalArgumentException("bad json value at "+i);
        String num=s.substring(start,i);
        // Strict JSON number: Double.parseDouble also accepted +1, 01,
        // 1. and friends that are not JSON.
        if(!NUM_RE.matcher(num).matches())
            throw new IllegalArgumentException("bad number at "+start);
        double d=Double.parseDouble(num);
        if(Double.isInfinite(d)||Double.isNaN(d))
            throw new IllegalArgumentException("number out of range at "+start);
        return d;
    }
    String string(){
        if(i>=s.length()||s.charAt(i)!='"')
            throw new IllegalArgumentException("expected string at "+i);
        i++;
        StringBuilder sb=new StringBuilder();
        while(i<s.length()){
            char c=s.charAt(i++);
            if(c=='"')return sb.toString();
            if(c=='\\'){
                if(i>=s.length())break;
                char e=s.charAt(i++);
                switch(e){
                    case 'n':sb.append('\n');break;
                    case 't':sb.append('\t');break;
                    case 'r':sb.append('\r');break;
                    case 'b':sb.append('\b');break;
                    case 'f':sb.append('\f');break;
                    case 'u':
                        if(i+4>s.length())throw new IllegalArgumentException("bad unicode escape");
                        try{sb.append((char)Integer.parseInt(s.substring(i,i+4),16));}
                        catch(Exception ex){throw new IllegalArgumentException("bad unicode escape");}
                        i+=4;break;
                    case '"':case '\\':case '/':sb.append(e);break;
                    default:throw new IllegalArgumentException("bad escape at "+(i-1));
                }
            }else{
                if(c<0x20)throw new IllegalArgumentException("control char in string at "+(i-1));
                sb.append(c);
            }
        }
        throw new IllegalArgumentException("unterminated string");
    }
    @SuppressWarnings("unchecked")
    public static Map<String,Object> obj(Object o){return o instanceof Map?(Map<String,Object>)o:Collections.emptyMap();}
    @SuppressWarnings("unchecked")
    public static List<Object> arr(Object o){return o instanceof List?(List<Object>)o:Collections.emptyList();}
    public static String str(Object o){
        if(o==null)return "";
        if(o instanceof Number){
            double d=((Number)o).doubleValue();
            // Integral JSON numbers arrive as Double: "418.0" broke
            // status-code rule import, Postman ports and HAR text fields.
            if(d==Math.floor(d)&&!Double.isInfinite(d)
                    &&Math.abs(d)<=9007199254740991.0)
                return String.valueOf((long)d);
        }
        return String.valueOf(o);
    }
    public static int num(Object o){return o instanceof Number?((Number)o).intValue():0;}
    public static long numLong(Object o){
        return o instanceof Number?((Number)o).longValue():0;
    }

    public static String stringify(Object o){return stringify(o,0);}
    private static String stringify(Object o,int depth){
        if(depth>256)return "null"; // programmatically built cycles/deep nests
        if(o==null)return "null";
        if(o instanceof Number){
            double d=((Number)o).doubleValue();
            // Infinity/NaN are not JSON; emitting them made exports
            // unparseable by strict readers.
            if(Double.isInfinite(d)||Double.isNaN(d))return "null";
            return String.valueOf(o);
        }
        if(o instanceof Boolean)return String.valueOf(o);
        if(o instanceof Map){StringBuilder sb=new StringBuilder("{");boolean f=true;
            for(Map.Entry<?,?> e:((Map<?,?>)o).entrySet()){if(!f)sb.append(',');f=false;
                sb.append(stringify(String.valueOf(e.getKey()),depth+1)).append(':').append(stringify(e.getValue(),depth+1));}
            return sb.append('}').toString();}
        if(o instanceof List){StringBuilder sb=new StringBuilder("[");boolean f=true;
            for(Object v:(List<?>)o){if(!f)sb.append(',');f=false;sb.append(stringify(v,depth+1));}
            return sb.append(']').toString();}
        String t=String.valueOf(o);StringBuilder sb=new StringBuilder("\"");
        for(int i=0;i<t.length();i++){char c=t.charAt(i);switch(c){case '"':sb.append("\\\"");break;case '\\':sb.append("\\\\");break;
            case '\n':sb.append("\\n");break;case '\r':sb.append("\\r");break;case '\t':sb.append("\\t");break;
            default:{
                boolean lone=(Character.isHighSurrogate(c)
                        &&(i+1>=t.length()||!Character.isLowSurrogate(t.charAt(i+1))))
                    ||(Character.isLowSurrogate(c)
                        &&(i==0||!Character.isHighSurrogate(t.charAt(i-1))));
                if(c<0x20||lone)sb.append(String.format("\\u%04x",(int)c));else sb.append(c);}}}
        return sb.append('"').toString();
    }
}
