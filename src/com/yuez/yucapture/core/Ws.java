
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
        validate(f,len);
        if((b1&0x7f)==126&&len<126)throw new IOException("ws non-minimal length encoding");
        if((b1&0x7f)==127&&len<65536)throw new IOException("ws non-minimal length encoding");
        if(len>MAX_PAYLOAD)throw new IOException("ws frame too large: "+len);
        byte[] mask=new byte[4];
        if(f.masked)readFully(in,mask,0,4,"mask");
        f.payload=new byte[(int)len];
        readFully(in,f.payload,0,(int)len,"payload");
        if(f.masked)for(int i=0;i<f.payload.length;i++)f.payload[i]^=mask[i%4];
        validateClose(f);validateText(f);
        return f;
    }
    /** Close status codes: 1000-1014 except reserved 1004/1005/1006,
     *  plus application 3000-4999; reason must be valid UTF-8. */
    static void validateClose(Frame f) throws IOException {
        if(f.opcode!=8||f.payload.length<2)return;
        int code=((f.payload[0]&0xff)<<8)|(f.payload[1]&0xff);
        boolean ok=(code>=1000&&code<=1014&&code!=1004&&code!=1005&&code!=1006)
            ||(code>=3000&&code<=4999);
        if(!ok)throw new IOException("ws reserved close code "+code);
        try{
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(f.payload,2,f.payload.length-2));
        }catch(Exception e){throw new IOException("ws close reason not UTF-8");}
    }
    /** An unfragmented, uncompressed text frame must be valid UTF-8
     *  (RFC 6455 5.6/8.1); forwarding 0xff 0xfe as "text" made the far
     *  peer kill the connection with no record of why. Fragmented
     *  messages may split a code point across frames and RSV1 payloads
     *  are compressed, so those are not checked per-frame. */
    static void validateText(Frame f) throws IOException {
        if(f.opcode!=1||!f.fin||(f.rsv&0x04)!=0)return;
        try{
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(f.payload));
        }catch(Exception e){throw new IOException("ws text frame not UTF-8");}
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
        validate(f,len);
        if((b1&0x7f)==126&&len<126)throw new IOException("ws non-minimal length encoding");
        if((b1&0x7f)==127&&len<65536)throw new IOException("ws non-minimal length encoding");
        byte[] mask=new byte[4];
        if(f.masked){readFully(in,mask,0,4,"mask");head.write(mask,0,4);}
        f.totalLen=len;
        if(len<=MAX_PAYLOAD){
            f.payload=new byte[(int)len];
            readFully(in,f.payload,0,(int)len,"payload");
            if(f.masked)for(int i=0;i<f.payload.length;i++)f.payload[i]^=mask[i%4];
            validateClose(f);validateText(f);
            out.write(buildFrame(f.fin,f.rsv,f.opcode,f.payload,maskOut));
            out.flush();
            return f;
        }
        // Large frame: stream through, but REWRITE the mask for the
        // outgoing hop. Raw passthrough forwarded a client-masked frame
        // to the client (or an unmasked frame to the server) whenever the
        // peer violated masking or sizes crossed hops; strict peers drop
        // the connection. XOR in/out masks chunk-wise, O(1) memory.
        byte[] outMask=new byte[4];
        if(maskOut)new java.security.SecureRandom().nextBytes(outMask);
        ByteArrayOutputStream nh=new ByteArrayOutputStream();
        nh.write((f.fin?0x80:0)|((f.rsv&0x07)<<4)|(f.opcode&0x0f));
        int mb=maskOut?0x80:0;
        if(len<126)nh.write(mb|(int)len);
        else if(len<65536){nh.write(mb|126);nh.write((int)(len>>8));nh.write((int)len);}
        else{nh.write(mb|127);for(int i=7;i>=0;i--)nh.write((int)(len>>(8*i))&0xff);}
        if(maskOut)nh.write(outMask,0,4);
        out.write(nh.toByteArray());
        byte[] buf=new byte[65536];
        long left=len,seen=0;
        while(left>0){
            int r=in.read(buf,0,(int)Math.min(buf.length,left));
            if(r==-1)throw new EOFException("ws large frame truncated");
            if(f.masked||maskOut)for(int i=0;i<r;i++){
                int v=buf[i]&0xff;
                if(f.masked)v^=mask[(int)((seen+i)&3)]&0xff;
                if(maskOut)v^=outMask[(int)((seen+i)&3)]&0xff;
                buf[i]=(byte)v;
            }
            out.write(buf,0,r); left-=r; seen+=r;
        }
        out.flush();
        return f;
    }
    /** RFC 6455 5.2/5.5: reserved opcodes and RSV2/RSV3 are protocol
     *  errors; control frames must not be fragmented and carry <=125 B.
     *  RSV1 is allowed (permessage-deflate). Forwarding such frames made
     *  the far peer kill the socket with no record of why. */
    static void validate(Frame f,long len) throws IOException {
        int op=f.opcode;
        if(!((op>=0&&op<=2)||(op>=8&&op<=10)))
            throw new IOException("ws reserved opcode "+op);
        if((f.rsv&0x03)!=0)throw new IOException("ws reserved RSV bits "+f.rsv);
        if(op>=8&&(!f.fin||len>125))
            throw new IOException("ws bad control frame op="+op+" fin="+f.fin+" len="+len);
        if(op==8&&len==1) // close body is empty or >=2 (status code)
            throw new IOException("ws close frame payload length 1");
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
        if(payload==null)payload=new byte[0];
        int headLen=2+(payload.length<126?0:payload.length<65536?2:8)+(mask?4:0);
        byte[] out=new byte[headLen+payload.length];
        int p=0;
        out[p++]=(byte)((fin?0x80:0)|((rsv&0x07)<<4)|(opcode&0x0f));
        int maskBit=mask?0x80:0;
        if(payload.length<126)out[p++]=(byte)(maskBit|payload.length);
        else if(payload.length<65536){
            out[p++]=(byte)(maskBit|126);
            out[p++]=(byte)(payload.length>>8);out[p++]=(byte)payload.length;
        }else{
            out[p++]=(byte)(maskBit|127);
            long plen=payload.length;
            for(int i=7;i>=0;i--)out[p++]=(byte)(plen>>(8*i));
        }
        if(mask){
            byte[] m=new byte[4];
            java.security.SecureRandom sr=new java.security.SecureRandom();
            do{sr.nextBytes(m);}while(m[0]==0&&m[1]==0&&m[2]==0&&m[3]==0);
            System.arraycopy(m,0,out,p,4);p+=4;
            // Bulk XOR into the output array: the old per-byte
            // ByteArrayOutputStream.write(int) was synchronized per
            // byte on multi-MB frames.
            for(int i=0;i<payload.length;i++)
                out[p+i]=(byte)(payload[i]^m[i&3]);
        }else System.arraycopy(payload,0,out,p,payload.length);
        return out;
    }
}
