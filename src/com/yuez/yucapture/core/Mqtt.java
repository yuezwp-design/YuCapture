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
            if((digit&0x80)==0){
                // Minimal encoding required: 80 00 for 0 is malformed.
                int min=value<128?1:value<16384?2:value<2097152?3:4;
                if(i+1!=min)return null;
                return new int[]{value,i+1};
            }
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
        // Reserved fixed-header flags: PUBREL/SUBSCRIBE/UNSUBSCRIBE=0010,
        // others except PUBLISH=0000; PUBLISH DUP must be 0 at QoS 0.
        if(type==6||type==8||type==10){ if(p.flags!=2)return null; }
        else if(type!=3){ if(p.flags!=0)return null; }
        else if(((p.flags>>1)&3)==0&&(p.flags&8)!=0)return null;
        if((type==12||type==13)&&rl[0]!=0)return null; // PING empty
        int q=off+1+rl[1],end=off+total;
        // Strict inner bounds: a packet whose declared topic/id runs past
        // its own remaining-length is malformed, not a packet with an
        // empty topic (old code swallowed the bounds exception and the
        // log showed a plausible-looking empty-topic PUBLISH).
        if(type==1){ // CONNECT: protocol name
            if(q+2>end)return null;
            int nl=u16(b,q);
            if(nl<=0||q+2+nl>end)return null;
            p.protocol=new String(b,q+2,nl,StandardCharsets.UTF_8);
            if(!p.protocol.equals("MQTT")&&!p.protocol.equals("MQIsdp"))
                return null;
        }else if(type==2){ // CONNACK return code
            if(end-q<2)return null;
            // Acknowledge flags byte: only bit0 (session present) may
            // be set; 0x02+ is reserved in both v3.1.1 and v5.
            if((b[q]&0xfe)!=0)return null;
            p.connackCode=b[q+1]&0xff;
            if(p.connackCode>5&&p.connackCode<128)return null; // v3 0-5 / v5 >=128
        }else if(type==3){ // PUBLISH topic [+ packet id if QoS>0]
            int qos=(p.flags>>1)&3;
            if(qos==3)return null; // reserved QoS
            if(q+2>end)return null;
            int tl=u16(b,q);
            if(tl<=0||q+2+tl>end)return null;
            p.topic=utf8(b,q+2,tl);
            if(p.topic==null)return null;
            if(p.topic.indexOf('+')>=0||p.topic.indexOf('#')>=0
                    ||p.topic.indexOf(0)>=0)return null; // topic name, not filter
            if(qos>0){
                if(q+2+tl+2>end)return null;
                p.packetId=u16(b,q+2+tl);
                if(p.packetId==0)return null;
            }
        }else if(type==8||type==10){ // SUBSCRIBE/UNSUBSCRIBE: id + first topic
            if(q+2>end)return null;
            p.packetId=u16(b,q);
            if(p.packetId==0)return null;
            // Payload must carry at least one topic filter.
            if(q+4>end)return null;
            {int tl=u16(b,q+2);
                if(tl<=0||q+4+tl>end)return null;
                p.topic=utf8(b,q+4,tl);
                if(p.topic==null||p.topic.indexOf(0)>=0)return null;}
        }else if(type>=4&&type<=7||type==9||type==11){
            if(q+2>end)return null;
            p.packetId=u16(b,q);
            if(p.packetId==0)return null;
            if(type==9){ // SUBACK return codes: 0/1/2 granted QoS, >=0x80 failure
                if(end-q<3)return null;
                for(int i=q+2;i<end;i++){int rc=b[i]&0xff;
                    if(rc>2&&rc<0x80)return null;}
            }
        }
        return p;
    }
    /** Strict UTF-8 (MQTT strings must be valid UTF-8, no U+0000 is
     *  checked by callers); replacement-char decoding displayed a
     *  plausible topic for a malformed packet. Null when invalid. */
    static String utf8(byte[] b,int off,int len){
        try{return StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            .decode(java.nio.ByteBuffer.wrap(b,off,len)).toString();}
        catch(Exception e){return null;}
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
