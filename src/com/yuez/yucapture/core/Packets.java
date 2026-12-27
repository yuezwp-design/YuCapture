
package com.yuez.yucapture.core;
import java.util.*;
/** IPv4/IPv6 TCP/UDP packet build+parse for the user-space TUN engine. Pure logic. */
public final class Packets {
    private Packets(){}
    public static final class Pkt{
        public int version,protocol,srcPort,dstPort,tcpFlags,headerLen;
        public byte[] src,dst,payload=new byte[0];
        public long seq,ack; public int window; public int wscale=-1; public int mss=0;
        public String srcIp(){return ipStr(src);} public String dstIp(){return ipStr(dst);}
    }
    public static String ipStr(byte[] a){
        if(a==null)return "?";
        if(a.length==4)return (a[0]&0xff)+"."+(a[1]&0xff)+"."+(a[2]&0xff)+"."+(a[3]&0xff);
        try{return java.net.InetAddress.getByAddress(a).getHostAddress();}catch(Exception e){return "?";}
    }
    public static Pkt parse(byte[] d,int len){
        if(d==null||len<20)return null;
        if(len>d.length)len=d.length;
        Pkt p=new Pkt(); p.version=(d[0]>>4)&0xf;
        int l4off;
        if(p.version==4){
            int ihl=(d[0]&0xf)*4; if(ihl<20||len<ihl)return null;
            int frag=u16(d,6);
            if((frag&0x2000)!=0||(frag&0x1fff)!=0)return null; // IPv4 fragment: drop, don't misparse
            int total=u16(d,2);
            if(total<ihl)return null; // malformed: total length inside header
            if(total>len)total=len;
            p.protocol=d[9]&0xff;
            p.src=Arrays.copyOfRange(d,12,16); p.dst=Arrays.copyOfRange(d,16,20);
            l4off=ihl; p.payload=Arrays.copyOfRange(d,l4off,total);
        }else if(p.version==6){
            if(len<40)return null;
            int plen=u16(d,4); p.protocol=d[6]&0xff;
            p.src=Arrays.copyOfRange(d,8,24); p.dst=Arrays.copyOfRange(d,24,40);
            l4off=40; int end=Math.min(len,40+plen);
            // walk simple extension headers
            while(p.protocol==0||p.protocol==43||p.protocol==60){
                if(l4off+2>end)return null;
                int nxt=d[l4off]&0xff; int hl=(d[l4off+1]&0xff)*8+8;
                p.protocol=nxt; l4off+=hl;
            }
            if(p.protocol==44)return null; // fragment: drop
            if(l4off>end)return null; // extension headers ran past packet end
            p.payload=Arrays.copyOfRange(d,l4off,end);
        }else return null;
        byte[] t=p.payload;
        if(p.protocol==6){ // TCP
            if(t.length<20)return null;
            p.srcPort=u16(t,0); p.dstPort=u16(t,2);
            p.seq=u32(t,4); p.ack=u32(t,8);
            p.headerLen=((t[12]>>4)&0xf)*4; if(p.headerLen<20||p.headerLen>t.length)return null;
            // Full flag byte: masking 0x3f dropped ECE/CWR, breaking
            // ECN negotiation through the TUN engine.
            p.tcpFlags=t[13]&0xff; p.window=u16(t,14);
            // TCP options: find window scale (kind 3, len 3)
            for(int o=20;o+1<p.headerLen;){
                int kind=t[o]&0xff;
                if(kind==0)break;
                if(kind==1){o++;continue;}
                int olen=t[o+1]&0xff;
                if(olen<2||o+olen>p.headerLen)break;
                if(kind==3&&olen==3)p.wscale=Math.min(14,t[o+2]&0xff);
                if(kind==2&&olen==4)p.mss=u16(t,o+2);
                o+=olen;
            }
            p.payload=Arrays.copyOfRange(t,p.headerLen,t.length);
        }else if(p.protocol==17){ // UDP
            if(t.length<8)return null;
            p.srcPort=u16(t,0); p.dstPort=u16(t,2);
            int ulen=u16(t,4);
            if(ulen<8||ulen>t.length)return null; // length inside header / past IP payload: malformed
            int end=Math.min(t.length,ulen);
            p.payload=Arrays.copyOfRange(t,8,end);
        }
        return p;
    }
    public static byte[] buildTcp(byte[] src,int srcPort,byte[] dst,int dstPort,long seq,long ack,int flags,byte[] payload){
        return buildTcpWindow(src,srcPort,dst,dstPort,seq,ack,flags,payload,65535);
    }
    public static byte[] buildTcpWindow(byte[] src,int srcPort,byte[] dst,int dstPort,long seq,long ack,int flags,byte[] payload,int windowField){
        int plen=payload==null?0:payload.length;
        byte[] seg=new byte[20+plen];
        put16(seg,0,srcPort); put16(seg,2,dstPort); put32(seg,4,seq); put32(seg,8,ack);
        seg[12]=(byte)(5<<4); seg[13]=(byte)flags; put16(seg,14,Math.max(0,Math.min(65535,windowField)));
        if(plen>0)System.arraycopy(payload,0,seg,20,plen);
        put16(seg,16,checksum(src,dst,6,seg));
        return wrapIp(src,dst,6,seg);
    }
    /** SYN-ACK with window-scale option (shift 7 = 8MB window) so the
     *  peer may scale its advertised window beyond 64KB. */
    public static byte[] buildTcpSynAck(byte[] src,int srcPort,byte[] dst,int dstPort,long seq,long ack){
        byte[] seg=new byte[28];
        put16(seg,0,srcPort); put16(seg,2,dstPort); put32(seg,4,seq); put32(seg,8,ack);
        seg[12]=(byte)(7<<4); seg[13]=(byte)0x12; put16(seg,14,65535);
        seg[20]=3; seg[21]=3; seg[22]=7; seg[23]=1; // wscale 7 + NOP pad
        seg[24]=2; seg[25]=4; put16(seg,26,1400); // MSS
        put16(seg,16,checksum(src,dst,6,seg));
        return wrapIp(src,dst,6,seg);
    }
    public static byte[] buildUdp(byte[] src,int srcPort,byte[] dst,int dstPort,byte[] payload){
        if(payload==null)payload=new byte[0];
        if(payload.length>65507)throw new IllegalArgumentException("UDP payload too large");
        byte[] seg=new byte[8+payload.length];
        put16(seg,0,srcPort); put16(seg,2,dstPort); put16(seg,4,seg.length);
        System.arraycopy(payload,0,seg,8,payload.length);
        int c=checksum(src,dst,17,seg); put16(seg,6,c==0?0xffff:c);
        return wrapIp(src,dst,17,seg);
    }
    public static byte[] wrapIp(byte[] src,byte[] dst,int proto,byte[] l4){
        if(src==null||dst==null||l4==null||src.length!=dst.length
                ||(src.length!=4&&src.length!=16))
            throw new IllegalArgumentException("bad IP addresses");
        if(l4.length>65515)throw new IllegalArgumentException("L4 too large for IP length field");
        if(src.length==4){
            byte[] p=new byte[20+l4.length];
            p[0]=0x45; put16(p,2,p.length); put16(p,4,(int)(System.nanoTime()&0xffff));
            p[6]=0x40; p[8]=64; p[9]=(byte)proto;
            System.arraycopy(src,0,p,12,4); System.arraycopy(dst,0,p,16,4);
            put16(p,10,checksumRaw(p,0,20));
            System.arraycopy(l4,0,p,20,l4.length);
            return p;
        }else{
            byte[] p=new byte[40+l4.length];
            p[0]=0x60; put16(p,4,l4.length); p[6]=(byte)proto; p[7]=64;
            System.arraycopy(src,0,p,8,16); System.arraycopy(dst,0,p,24,16);
            System.arraycopy(l4,0,p,40,l4.length);
            return p;
        }
    }
    static int checksum(byte[] src,byte[] dst,int proto,byte[] seg){
        long sum=0;
        sum+=sumWords(src); sum+=sumWords(dst);
        sum+=proto+seg.length;
        sum+=sumWords(seg);
        while((sum>>16)!=0)sum=(sum&0xffff)+(sum>>16);
        return (int)(~sum&0xffff);
    }
    static int checksumRaw(byte[] d,int off,int len){
        long sum=0;
        for(int i=off;i<off+len;i+=2)sum+=((d[i]&0xff)<<8)|(i+1<off+len?d[i+1]&0xff:0);
        while((sum>>16)!=0)sum=(sum&0xffff)+(sum>>16);
        return (int)(~sum&0xffff);
    }
    static long sumWords(byte[] d){
        long sum=0;
        for(int i=0;i<d.length;i+=2)sum+=((d[i]&0xff)<<8)|(i+1<d.length?d[i+1]&0xff:0);
        return sum;
    }
    public static int u16(byte[] d,int o){return ((d[o]&0xff)<<8)|(d[o+1]&0xff);}
    public static long u32(byte[] d,int o){return ((long)(d[o]&0xff)<<24)|((d[o+1]&0xff)<<16)|((d[o+2]&0xff)<<8)|(d[o+3]&0xff);}
    static void put16(byte[] d,int o,int v){d[o]=(byte)(v>>8);d[o+1]=(byte)v;}
    static void put32(byte[] d,int o,long v){d[o]=(byte)(v>>24);d[o+1]=(byte)(v>>16);d[o+2]=(byte)(v>>8);d[o+3]=(byte)v;}
}
