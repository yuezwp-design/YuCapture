
package com.yuez.yucapture.core;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** WebSocket frame parsing for capture display. */
public final class Ws {
    private Ws(){}
    static final int MAX_PAYLOAD = 16 * 1024 * 1024;
    /** Cap for the display text of one frame; forwarding always uses the
     *  full payload, only the recorded/printed form is truncated. */
    static final int MAX_TEXT_CHARS = 8192;
    public static final class Frame{
        public boolean fin; public int rsv; public int opcode; public boolean masked;
        public byte[] payload=new byte[0]; public long totalLen=-1;
        public String opcodeName(){
            switch(opcode){
                case 0:return "continuation";case 1:return "text";case 2:return "binary";
                case 8:return "close";case 9:return "ping";case 10:return "pong";
                default:return "op"+opcode;
            }
        }
        public String text(){
            if(totalLen>MAX_PAYLOAD)return "["+opcodeName()+" 大帧 "+totalLen+" B 已流式转发，记录截断]";
            if(opcode!=1)return "["+opcodeName()+" "+payload.length+" B]";
            if(payload.length<=MAX_TEXT_CHARS)
                return new String(payload,StandardCharsets.UTF_8);
            // Truncate on a byte budget; a split multi-byte tail decodes
            // as replacement chars, acceptable for a display truncation.
            return new String(payload,0,MAX_TEXT_CHARS,StandardCharsets.UTF_8)
                +"…[截断，共 "+payload.length+" B]";
        }
    }
    /** Parse one frame; returns null only on clean EOF before the first
     *  byte. Truncation anywhere after that (header, extended length,
     *  mask, payload) throws EOFException instead of returning a
     *  zero-padded/corrupt frame that would be forwarded as if valid.
     *  Handles masking; fin/rsv are preserved for faithful re-framing. */
    public static Frame readFrame(InputStream in) throws IOException {
        int b0=in.read(); if(b0==-1)return null;
        int b1=in.read(); if(b1==-1)throw new EOFException("ws frame truncated (header)");
        Frame f=new Frame();
        f.fin=(b0&0x80)!=0; f.rsv=(b0>>4)&0x07; f.opcode=b0&0x0f;
        f.masked=(b1&0x80)!=0;
        long len=b1&0x7f;
        if(len==126){
            int hi=readByte(in,"extended length"), lo=readByte(in,"extended length");
            len=(hi<<8)|lo;
        }else if(len==127){
            len=0;
            for(int i=0;i<8;i++)len=(len<<8)|readByte(in,"extended length");
            // RFC 6455: the most significant bit must be 0; a set bit makes
            // the signed length negative — reject before any allocation.
            if(len<0)throw new IOException("ws frame invalid length (high bit set)");
        }
        if(len>MAX_PAYLOAD)throw new IOException("ws frame too large: "+len);
        byte[] mask=new byte[4];
        if(f.masked)readFully(in,mask,0,4,"mask");
        f.payload=new byte[(int)len];
        readFully(in,f.payload,0,(int)len,"payload");
        if(f.masked)for(int i=0;i<f.payload.length;i++)f.payload[i]^=mask[i%4];
        return f;
    }
    /** Forward one frame; payloads over MAX_PAYLOAD stream through in
     *  64KB chunks (raw header+masked payload passthrough) instead of
     *  killing the connection. Returns meta frame (payload empty for
     *  streamed frames, totalLen set), null on clean EOF. */
    public static Frame forwardOne(InputStream in, OutputStream out,
            boolean maskOut) throws IOException {
        int b0=in.read(); if(b0==-1)return null;
        int b1=in.read(); if(b1==-1)throw new EOFException("ws frame truncated (header)");
        Frame f=new Frame();
        f.fin=(b0&0x80)!=0; f.rsv=(b0>>4)&0x07; f.opcode=b0&0x0f;
        f.masked=(b1&0x80)!=0;
        long len=b1&0x7f;
        ByteArrayOutputStream head=new ByteArrayOutputStream();
        head.write(b0); head.write(b1);
        if(len==126){
            int hi=readByte(in,"extended length"),lo=readByte(in,"extended length");
            head.write(hi);head.write(lo);len=(hi<<8)|lo;
        }else if(len==127){
            len=0;
            for(int i=0;i<8;i++){int x=readByte(in,"extended length");head.write(x);len=(len<<8)|x;}
            if(len<0)throw new IOException("ws frame invalid length (high bit set)");
        }
        byte[] mask=new byte[4];
        if(f.masked){readFully(in,mask,0,4,"mask");head.write(mask,0,4);}
        f.totalLen=len;
        if(len<=MAX_PAYLOAD){
            f.payload=new byte[(int)len];
            readFully(in,f.payload,0,(int)len,"payload");
            if(f.masked)for(int i=0;i<f.payload.length;i++)f.payload[i]^=mask[i%4];
            out.write(buildFrame(f.fin,f.rsv,f.opcode,f.payload,maskOut));
            out.flush();
            return f;
        }
        // Large frame: raw passthrough keeps mask/framing intact.
        out.write(head.toByteArray());
        byte[] buf=new byte[65536];
        long left=len;
        while(left>0){
            int r=in.read(buf,0,(int)Math.min(buf.length,left));
            if(r==-1)throw new EOFException("ws large frame truncated");
            out.write(buf,0,r); left-=r;
        }
        out.flush();
        return f;
    }
    private static int readByte(InputStream in,String what) throws IOException {
        int b=in.read();
        if(b==-1)throw new EOFException("ws frame truncated ("+what+")");
        return b;
    }
    private static void readFully(InputStream in,byte[] buf,int off,int len,String what)
            throws IOException {
        int got=0;
        while(got<len){
            int r=in.read(buf,off+got,len-got);
            if(r==-1)throw new EOFException("ws frame truncated ("+what+": "
                    +got+"/"+len+")");
            got+=r;
        }
    }
    public static byte[] buildFrame(int opcode,byte[] payload,boolean mask){
        return buildFrame(true,0,opcode,payload,mask);
    }
    /** Re-frame preserving fin/rsv so fragmented messages and extension
     *  bits (e.g. permessage-deflate RSV1) survive the proxy hop instead
     *  of being silently rewritten to a single final frame. */
    public static byte[] buildFrame(boolean fin,int rsv,int opcode,byte[] payload,boolean mask){
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        o.write((fin?0x80:0)|((rsv&0x07)<<4)|(opcode&0x0f));
        int maskBit=mask?0x80:0;
        if(payload.length<126)o.write(maskBit|payload.length);
        else if(payload.length<65536){o.write(maskBit|126);o.write(payload.length>>8);o.write(payload.length);}
        else{o.write(maskBit|127);long plen=payload.length;for(int i=7;i>=0;i--)o.write((int)(plen>>(8*i))&0xff);}
        if(mask){
            byte[] m=new byte[4];new java.security.SecureRandom().nextBytes(m);
            o.write(m,0,4);
            for(int i=0;i<payload.length;i++)o.write(payload[i]^m[i%4]);
        }else o.write(payload,0,payload.length);
        return o.toByteArray();
    }
}
