package com.yuez.yucapture.core;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** MQTT control-packet framing/display parsing (independent implementation,
 *  behaviour reference: ProxyPin MQTT_CAPTURE.md, Apache-2.0). Relay is
 *  untouched; this only frames complete packets for display. */
public final class Mqtt {
    private Mqtt(){}
    public static final String[] TYPES={"","CONNECT","CONNACK","PUBLISH","PUBACK","PUBREC",
        "PUBREL","PUBCOMP","SUBSCRIBE","SUBACK","UNSUBSCRIBE","UNSUBACK","PINGREQ","PINGRESP","DISCONNECT","AUTH"};
    public static final class Packet{
        public int type; public String typeName=""; public int flags;
        public int totalLength; public String topic=""; public int packetId=-1;
        public int connackCode=-1; public String protocol="";
    }
    /** True when bytes start with an MQTT CONNECT (protocol MQTT/MQIsdp). */
    public static boolean isConnect(byte[] b,int off,int len){
        if(len<12||(b[off]&0xff)!=0x10)return false;
        int[] rl=remainingLength(b,off+1,len-1);
        if(rl==null)return false;
        int p=off+1+rl[1];
        if(p+2>off+len)return false;
        int nl=((b[p]&0xff)<<8)|(b[p+1]&0xff);
        if(nl<=0||nl>16||p+2+nl>off+len)return false;
        String name=new String(b,p+2,nl,StandardCharsets.UTF_8);
        return name.equals("MQTT")||name.equals("MQIsdp");
    }
    /** {value, bytesUsed} or null if incomplete/malformed. */
    static int[] remainingLength(byte[] b,int off,int len){
        int value=0,mult=1;
        for(int i=0;i<4;i++){
            if(i>=len)return null;
            int digit=b[off+i]&0xff;
            value+=(digit&0x7f)*mult;
            if((digit&0x80)==0)return new int[]{value,i+1};
            mult*=128;
        }
        return null;
    }
    /** Parse one packet at off; null when incomplete (wait for more bytes)
     *  or malformed. Caller advances by packet.totalLength. */
    public static Packet parse(byte[] b,int off,int len){
        if(len<2)return null;
        int type=(b[off]>>4)&0xf;
        if(type<=0||type>=TYPES.length)return null;
        int[] rl=remainingLength(b,off+1,len-1);
        if(rl==null)return null;
        int total=1+rl[1]+rl[0];
        if(total>4*1024*1024)return null;
        if(len<total)return null;
        Packet p=new Packet();p.type=type;p.typeName=TYPES[type];
        p.flags=b[off]&0xf;p.totalLength=total;
        int q=off+1+rl[1],end=off+total;
        try{
            if(type==1){ // CONNECT: protocol name
                int nl=u16(b,q);p.protocol=new String(b,q+2,nl,StandardCharsets.UTF_8);
            }else if(type==2&&end-q>=2){ // CONNACK return code
                p.connackCode=b[q+1]&0xff;
            }else if(type==3){ // PUBLISH topic [+ packet id if QoS>0]
                int tl=u16(b,q);p.topic=new String(b,q+2,tl,StandardCharsets.UTF_8);
                int qos=(p.flags>>1)&3;
                if(qos>0&&q+2+tl+2<=end)p.packetId=u16(b,q+2+tl);
            }else if(type==8||type==10){ // SUBSCRIBE/UNSUBSCRIBE: id + first topic
                if(q+2<=end)p.packetId=u16(b,q);
                if(q+4<=end){int tl=u16(b,q+2);
                    if(q+4+tl<=end)p.topic=new String(b,q+4,tl,StandardCharsets.UTF_8);}
            }else if(type>=4&&type<=7||type==9||type==11){
                if(q+2<=end)p.packetId=u16(b,q);
            }
        }catch(Exception ignored){}
        return p;
    }
    static int u16(byte[] b,int off){return ((b[off]&0xff)<<8)|(b[off+1]&0xff);}
    /** Frame a byte stream into complete packets; returns consumed bytes. */
    public static int frame(byte[] b,int off,int len,List<Packet> out){
        int consumed=0;
        while(consumed<len){
            Packet p=parse(b,off+consumed,len-consumed);
            if(p==null)break;
            out.add(p);consumed+=p.totalLength;
        }
        return consumed;
    }
}
