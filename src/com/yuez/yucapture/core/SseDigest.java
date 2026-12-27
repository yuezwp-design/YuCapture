package com.yuez.yucapture.core;
import java.util.*;
/**
 * SSE readable digest: merges streamed delta events into one readable
 * document (reasoning / content / tool calls separated), the way a
 * human reads a chat completion stream instead of N raw JSON chunks.
 * Raw events stay available in the detail page (事件 / Raw chips);
 * this only produces the 整理 view text. Returns null when the body
 * is not SSE or carries no data events.
 */
public final class SseDigest {
    private SseDigest(){}

    static final class Ev {
        String event="", data="", id=""; boolean dataSeen=false;
    }

    static List<Ev> parse(String s){
        List<Ev> out=new ArrayList<>();
        if(s==null) return out;
        String norm=s.replace("\r\n","\n").replace('\r','\n');
        if(norm.startsWith("\ufeff")) norm=norm.substring(1); // BOM killed first field
        Ev cur=null;
        for(String line: norm.split("\n",-1)){
            if(line.isEmpty()){
                if(cur!=null && (!cur.data.isEmpty() || !cur.event.isEmpty())) out.add(cur);
                cur=null; continue;
            }
            if(line.startsWith(":")) continue; // heartbeat comment
            if(cur==null) cur=new Ev();
            int c=line.indexOf(':');
            String field=c>=0?line.substring(0,c):line;
            String val=c>=0?line.substring(c+1):"";
            if(val.startsWith(" ")) val=val.substring(1);
            switch(field){
                case "data": cur.data=cur.dataSeen?cur.data+"\n"+val:val; cur.dataSeen=true; break;
                case "event": cur.event=val; break;
                case "id": cur.id=val; break;
                default: break; // retry etc: not shown in digest
            }
        }
        if(cur!=null && (!cur.data.isEmpty() || !cur.event.isEmpty())) out.add(cur);
        return out;
    }

    @SuppressWarnings("unchecked")
    static Map<String,Object> asMap(Object o){ return o instanceof Map?(Map<String,Object>)o:null; }
    @SuppressWarnings("unchecked")
    static List<Object> asList(Object o){ return o instanceof List?(List<Object>)o:null; }
    static String str(Object o){ return o instanceof String?(String)o:null; }
    static String num(Object o){
        if(o instanceof Number){
            double d=((Number)o).doubleValue();
            if(d==Math.floor(d) && !Double.isInfinite(d)) return String.valueOf((long)d);
            return String.valueOf(d);
        }
        return o==null?null:String.valueOf(o);
    }

    /** One semantic bubble for the Chat view: thinking / content /
     *  one tool call / one other event, already merged. */
    public static final class Block {
        public static final int THINKING=1, CONTENT=2, TOOL=3, OTHER=4;
        public final int kind; public final String title; public final String text;
        Block(int kind,String title,String text){
            this.kind=kind; this.title=title; this.text=text;
        }
    }
    /** Structured digest: header line (identical to digest()'s first
     *  line) + ordered blocks （思考→正文→工具逐个→其他逐条）.
     *  Remaining fields are the digest-format internals, kept so
     *  digest() output stays byte-identical to the pre-Chat version. */
    public static final class Result {
        public final String header; public final List<Block> blocks;
        final String reasoning, content;
        final List<String> toolLines, otherData;
        final LinkedHashMap<String,Integer> otherEvents;
        Result(String header,List<Block> blocks,String reasoning,String content,
               List<String> toolLines,LinkedHashMap<String,Integer> otherEvents,
               List<String> otherData){
            this.header=header; this.blocks=blocks;
            this.reasoning=reasoning; this.content=content;
            this.toolLines=toolLines; this.otherEvents=otherEvents;
            this.otherData=otherData;
        }
    }

    /** Merged readable text, or null if not digestible SSE. */
    public static String digest(String s){
        Result r=analyze(s);
        return r==null?null:format(r);
    }

    /** Same merge as digest(), structured for Chat bubbles.
     *  Null conditions are identical to digest(). */
    public static Result blocks(String s){ return analyze(s); }

    private static String format(Result r){
        StringBuilder out=new StringBuilder();
        out.append(r.header).append("\n");
        if(r.reasoning.length()>0)
            out.append("\n【思考】\n").append(r.reasoning.trim()).append("\n");
        if(r.content.length()>0)
            out.append("\n【正文】\n").append(r.content.trim()).append("\n");
        if(!r.toolLines.isEmpty()){
            out.append("\n【工具调用】\n");
            for(String line: r.toolLines) out.append(line).append("\n");
        }
        if(!r.otherEvents.isEmpty()){
            out.append("\n【其他事件】\n");
            for(Map.Entry<String,Integer> e: r.otherEvents.entrySet())
                out.append(e.getKey()).append(" × ").append(e.getValue()).append("\n");
            for(String d: r.otherData) out.append(d).append("\n");
        }
        return out.toString().trim();
    }

    private static Result analyze(String s){
        if(s==null || s.length()>2*1024*1024) return null;
        if(!s.contains("data:") && !s.contains("event:")) return null;
        List<Ev> evs=parse(s);
        if(evs.isEmpty()) return null;
        StringBuilder reasoning=new StringBuilder(), content=new StringBuilder();
        LinkedHashMap<String,StringBuilder> toolArgs=new LinkedHashMap<>();
        LinkedHashMap<String,String> toolNames=new LinkedHashMap<>();
        String model=null, finish=null, usage=null, role=null;
        int chatChunks=0, done=0;
        LinkedHashMap<String,Integer> otherEvents=new LinkedHashMap<>();
        List<String> otherData=new ArrayList<>();
        List<Block> otherBlocks=new ArrayList<>();
        for(Ev ev: evs){
            String data=ev.data.trim();
            if("[DONE]".equals(data)){ done++; continue; }
            Object parsed=null;
            if(data.startsWith("{")||data.startsWith("[")){
                try{ parsed=Json.parse(data); }catch(Exception ignored){}
            }
            Map<String,Object> m=asMap(parsed);
            boolean handled=false;
            if(m!=null){
                if(model==null) model=str(m.get("model"));
                // OpenAI-compatible chat.completion.chunk
                List<Object> choices=asList(m.get("choices"));
                if(choices!=null){
                    handled=true; chatChunks++;
                    for(Object co: choices){
                        Map<String,Object> ch=asMap(co); if(ch==null) continue;
                        if(finish==null) finish=str(ch.get("finish_reason"));
                        Map<String,Object> delta=asMap(ch.get("delta"));
                        if(delta==null) delta=asMap(ch.get("message"));
                        if(delta==null) continue;
                        if(role==null) role=str(delta.get("role"));
                        appendText(reasoning, str(delta.get("reasoning_content")));
                        appendText(reasoning, str(delta.get("reasoning")));
                        appendText(content, str(delta.get("content")));
                        appendText(content, str(delta.get("refusal")));
                        Map<String,Object> audio=asMap(delta.get("audio"));
                        if(audio!=null) appendText(content, str(audio.get("transcript")));
                        // content as parts array [{type:text,text:...}]
                        List<Object> parts=asList(delta.get("content"));
                        if(parts!=null) for(Object p: parts){
                            Map<String,Object> pm=asMap(p);
                            if(pm!=null) appendText(content, str(pm.get("text")));
                        }
                        List<Object> calls=asList(delta.get("tool_calls"));
                        if(calls!=null) for(Object tc: calls){
                            Map<String,Object> t=asMap(tc); if(t==null) continue;
                            String idx=num(t.get("index")); if(idx==null) idx="0";
                            Map<String,Object> fn=asMap(t.get("function"));
                            if(fn!=null){
                                String name=str(fn.get("name"));
                                if(name!=null && !name.isEmpty()) toolNames.put(idx,name);
                                String args=str(fn.get("arguments"));
                                if(args!=null) toolArgs.computeIfAbsent(idx,k->new StringBuilder()).append(args);
                            }
                        }
                        Map<String,Object> fc=asMap(delta.get("function_call"));
                        if(fc!=null){
                            String name=str(fc.get("name"));
                            if(name!=null && !name.isEmpty()) toolNames.put("fc",name);
                            String args=str(fc.get("arguments"));
                            if(args!=null) toolArgs.computeIfAbsent("fc",k->new StringBuilder()).append(args);
                        }
                    }
                    Map<String,Object> u=asMap(m.get("usage"));
                    if(u!=null) usage=usageText(u);
                }
                // Anthropic Messages streaming
                String type=str(m.get("type"));
                if(type!=null && (type.startsWith("message_")||type.startsWith("content_block_")||"ping".equals(type)||"error".equals(type))){
                    handled=true; chatChunks++;
                    String idx=num(m.get("index")); if(idx==null) idx="0";
                    Map<String,Object> block=asMap(m.get("content_block"));
                    if(block!=null){
                        String bt=str(block.get("type"));
                        if("tool_use".equals(bt)){
                            String name=str(block.get("name"));
                            if(name!=null&&!name.isEmpty()) toolNames.put("a"+idx,name);
                            Object input=block.get("input");
                            if(input instanceof Map&&!((Map<?,?>)input).isEmpty())
                                toolArgs.computeIfAbsent("a"+idx,k->new StringBuilder()).append(Json.stringify(input));
                        }else if("thinking".equals(bt)) appendText(reasoning,str(block.get("thinking")));
                        else if("text".equals(bt)) appendText(content,str(block.get("text")));
                    }
                    Map<String,Object> delta=asMap(m.get("delta"));
                    if(delta!=null){
                        appendText(reasoning, str(delta.get("thinking")));
                        appendText(content, str(delta.get("text")));
                        String pj=str(delta.get("partial_json"));
                        if(pj!=null) toolArgs.computeIfAbsent("a"+idx,k->new StringBuilder()).append(pj);
                        if(finish==null) finish=str(delta.get("stop_reason"));
                    }
                    Map<String,Object> err=asMap(m.get("error"));
                    if(err!=null) appendText(content,"[错误] "+str(err.get("message")));
                    Map<String,Object> msg=asMap(m.get("message"));
                    if(msg!=null){
                        if(model==null) model=str(msg.get("model"));
                        if(role==null) role=str(msg.get("role"));
                        Map<String,Object> u=asMap(msg.get("usage"));
                        if(u!=null) usage=usageText(u);
                    }
                    Map<String,Object> u2=asMap(m.get("usage"));
                    if(u2!=null) usage=usageText(u2);
                }
                // Gemini streamGenerateContent SSE
                List<Object> cands=asList(m.get("candidates"));
                if(cands!=null){
                    handled=true; chatChunks++;
                    if(model==null) model=str(m.get("modelVersion"));
                    for(Object co: cands){
                        Map<String,Object> cand=asMap(co); if(cand==null) continue;
                        if(finish==null) finish=str(cand.get("finishReason"));
                        Map<String,Object> cont=asMap(cand.get("content"));
                        List<Object> parts=cont==null?null:asList(cont.get("parts"));
                        if(parts!=null) for(Object po: parts){
                            Map<String,Object> part=asMap(po); if(part==null) continue;
                            String txt=str(part.get("text"));
                            if(txt!=null){
                                if(Boolean.TRUE.equals(part.get("thought"))) appendText(reasoning,txt);
                                else appendText(content,txt);
                            }
                            Map<String,Object> fcall=asMap(part.get("functionCall"));
                            if(fcall!=null){
                                String name=str(fcall.get("name"));
                                String key="g"+toolNames.size();
                                if(name!=null&&!name.isEmpty()) toolNames.put(key,name);
                                Object args=fcall.get("args");
                                if(args!=null) toolArgs.computeIfAbsent(key,k->new StringBuilder()).append(Json.stringify(args));
                            }
                        }
                    }
                    Map<String,Object> um=asMap(m.get("usageMetadata"));
                    if(um!=null){
                        Map<String,Object> u=new HashMap<>();
                        u.put("prompt_tokens",um.get("promptTokenCount"));
                        u.put("completion_tokens",um.get("candidatesTokenCount"));
                        u.put("total_tokens",um.get("totalTokenCount"));
                        usage=usageText(u);
                    }
                }
                // generic delta/text fields
                if(!handled){
                    String t=str(m.get("delta"));
                    if(t==null) t=str(m.get("text"));
                    if(t==null) t=str(m.get("content"));
                    if(t!=null && (ev.event.isEmpty()||ev.event.contains("delta")||ev.event.contains("message"))){
                        // OpenAI Responses API: reasoning_summary_text
                        // deltas are thinking, output_text deltas are
                        // the answer; counting the chunk lets a stream
                        // of only these digest at all (it returned null).
                        String ty=str(m.get("type"));
                        if(ev.event.contains("reasoning")||(ty!=null&&ty.contains("reasoning")))
                            appendText(reasoning,t);
                        else appendText(content,t);
                        handled=true; chatChunks++;
                    }
                }
            }
            if(!handled){
                String name=ev.event.isEmpty()?"message":ev.event;
                otherEvents.merge(name,1,Integer::sum);
                if(!data.isEmpty() && otherData.size()<50){
                    otherData.add((ev.event.isEmpty()?"":"["+ev.event+"] ")+truncate(data,300));
                    // Chat bubble: title/text split, no "[event] " prefix.
                    otherBlocks.add(new Block(Block.OTHER,name,truncate(data,300)));
                }
            }
        }
        boolean hasChat=chatChunks>0 && (reasoning.length()>0||content.length()>0||!toolArgs.isEmpty()||finish!=null);
        if(!hasChat && otherData.isEmpty() && otherEvents.isEmpty()) return null;
        // header summary line (digest first line == Result.header)
        List<String> head=new ArrayList<>();
        if(model!=null) head.add("模型 "+model);
        head.add("事件 "+evs.size()+" 条");
        if(done>0) head.add("[DONE]");
        if(finish!=null) head.add("结束 "+finish);
        if(usage!=null) head.add(usage);
        String header=String.join(" · ",head);
        List<Block> blocks=new ArrayList<>();
        String reasoningText=reasoning.toString().trim();
        if(!reasoningText.isEmpty())
            blocks.add(new Block(Block.THINKING,"思考",reasoningText));
        String contentText=content.toString().trim();
        if(!contentText.isEmpty())
            blocks.add(new Block(Block.CONTENT,"正文",contentText));
        List<String> toolLines=new ArrayList<>();
        if(!toolArgs.isEmpty()||!toolNames.isEmpty()){
            LinkedHashSet<String> keys=new LinkedHashSet<>();
            keys.addAll(toolNames.keySet()); keys.addAll(toolArgs.keySet());
            for(String k: keys){
                String name=toolNames.get(k);
                StringBuilder args=toolArgs.get(k);
                StringBuilder line=new StringBuilder(name==null?"(未命名)":name);
                if(args!=null && args.length()>0) line.append("  ").append(prettyArgs(args.toString()));
                toolLines.add(line.toString());
                blocks.add(new Block(Block.TOOL,name==null?"(未命名)":name,
                    args==null||args.length()==0?"":prettyArgs(args.toString()).trim()));
            }
        }
        blocks.addAll(otherBlocks);
        return new Result(header,blocks,reasoning.toString(),content.toString(),
            toolLines,otherEvents,otherData);
    }

    static void appendText(StringBuilder sb,String t){ if(t!=null) sb.append(t); }
    static String truncate(String s,int max){
        return s.length()<=max?s:s.substring(0,max)+"…";
    }
    static String usageText(Map<String,Object> u){
        List<String> parts=new ArrayList<>();
        String in=num(u.get("prompt_tokens")); if(in==null) in=num(u.get("input_tokens"));
        String out=num(u.get("completion_tokens")); if(out==null) out=num(u.get("output_tokens"));
        String total=num(u.get("total_tokens"));
        if(in!=null) parts.add("输入 "+in);
        if(out!=null) parts.add("输出 "+out);
        if(total!=null) parts.add("共 "+total+" tokens");
        else if(!parts.isEmpty()) parts.add("tokens");
        return parts.isEmpty()?null:String.join(" / ",parts);
    }
    static String prettyArgs(String args){
        String t=args.trim();
        if(t.startsWith("{")){
            try{
                Object v=Json.parse(t);
                String p=Query.prettyJson(t);
                if(p!=null) return "\n"+p;
            }catch(Exception ignored){}
        }
        return t;
    }
}
