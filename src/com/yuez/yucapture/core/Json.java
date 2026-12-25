
package com.yuez.yucapture.core;
import java.util.*;
/** Minimal JSON parser -> Map/List/String/Double/Boolean/null. */
public final class Json {
    private final String s; private int i; private int depth;
    private Json(String s){this.s=s;}
    public static Object parse(String s){
        Json j=new Json(s); j.ws();
        Object v=j.value(); j.ws();
        if(j.i<s.length())throw new IllegalArgumentException("trailing data at "+j.i);
        return v;
    }
    void ws(){while(i<s.length()&&Character.isWhitespace(s.charAt(i)))i++;}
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
        try{return Double.parseDouble(s.substring(start,i));}
        catch(Exception e){throw new IllegalArgumentException("bad number at "+start);}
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
            }else sb.append(c);
        }
        throw new IllegalArgumentException("unterminated string");
    }
    @SuppressWarnings("unchecked")
    public static Map<String,Object> obj(Object o){return o instanceof Map?(Map<String,Object>)o:Collections.emptyMap();}
    @SuppressWarnings("unchecked")
    public static List<Object> arr(Object o){return o instanceof List?(List<Object>)o:Collections.emptyList();}
    public static String str(Object o){return o==null?"":String.valueOf(o);}
    public static int num(Object o){return o instanceof Number?((Number)o).intValue():0;}

    public static String stringify(Object o){
        if(o==null)return "null";
        if(o instanceof Number||o instanceof Boolean)return String.valueOf(o);
        if(o instanceof Map){StringBuilder sb=new StringBuilder("{");boolean f=true;
            for(Map.Entry<?,?> e:((Map<?,?>)o).entrySet()){if(!f)sb.append(',');f=false;
                sb.append(stringify(String.valueOf(e.getKey()))).append(':').append(stringify(e.getValue()));}
            return sb.append('}').toString();}
        if(o instanceof List){StringBuilder sb=new StringBuilder("[");boolean f=true;
            for(Object v:(List<?>)o){if(!f)sb.append(',');f=false;sb.append(stringify(v));}
            return sb.append(']').toString();}
        String t=String.valueOf(o);StringBuilder sb=new StringBuilder("\"");
        for(char c:t.toCharArray()){switch(c){case '"':sb.append("\\\"");break;case '\\':sb.append("\\\\");break;
            case '\n':sb.append("\\n");break;case '\r':sb.append("\\r");break;case '\t':sb.append("\\t");break;
            default:if(c<0x20)sb.append(String.format("\\u%04x",(int)c));else sb.append(c);}}
        return sb.append('"').toString();
    }
}
