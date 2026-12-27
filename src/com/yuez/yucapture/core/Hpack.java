
package com.yuez.yucapture.core;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** HPACK (RFC 7541) decoder/encoder with Huffman support. */
public final class Hpack {
    // RFC 7541 Appendix B Huffman code table (code,length) symbols 0..256
    static final int[] HC={0x1ff8,0x7fffd8,0xfffffe2,0xfffffe3,0xfffffe4,0xfffffe5,0xfffffe6,0xfffffe7,0xfffffe8,0xffffea,0x3ffffffc,0xfffffe9,0xfffffea,0x3ffffffd,0xfffffeb,0xfffffec,0xfffffed,0xfffffee,0xfffffef,0xffffff0,0xffffff1,0xffffff2,0x3ffffffe,0xffffff3,0xffffff4,0xffffff5,0xffffff6,0xffffff7,0xffffff8,0xffffff9,0xffffffa,0xffffffb,0x14,0x3f8,0x3f9,0xffa,0x1ff9,0x15,0xf8,0x7fa,0x3fa,0x3fb,0xf9,0x7fb,0xfa,0x16,0x17,0x18,0x0,0x1,0x2,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x5c,0xfb,0x7ffc,0x20,0xffb,0x3fc,0x1ffa,0x21,0x5d,0x5e,0x5f,0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x70,0x71,0x72,0xfc,0x73,0xfd,0x1ffb,0x7fff0,0x1ffc,0x3ffc,0x22,0x7ffd,0x3,0x23,0x4,0x24,0x5,0x25,0x26,0x27,0x6,0x74,0x75,0x28,0x29,0x2a,0x7,0x2b,0x76,0x2c,0x8,0x9,0x2d,0x77,0x78,0x79,0x7a,0x7b,0x7ffe,0x7fc,0x3ffd,0x1ffd,0xffffffc,0xfffe6,0x3fffd2,0xfffe7,0xfffe8,0x3fffd3,0x3fffd4,0x3fffd5,0x7fffd9,0x3fffd6,0x7fffda,0x7fffdb,0x7fffdc,0x7fffdd,0x7fffde,0xffffeb,0x7fffdf,0xffffec,0xffffed,0x3fffd7,0x7fffe0,0xffffee,0x7fffe1,0x7fffe2,0x7fffe3,0x7fffe4,0x1fffdc,0x3fffd8,0x7fffe5,0x3fffd9,0x7fffe6,0x7fffe7,0xffffef,0x3fffda,0x1fffdd,0xfffe9,0x3fffdb,0x3fffdc,0x7fffe8,0x7fffe9,0x1fffde,0x7fffea,0x3fffdd,0x3fffde,0xfffff0,0x1fffdf,0x3fffdf,0x7fffeb,0x7fffec,0x1fffe0,0x1fffe1,0x3fffe0,0x1fffe2,0x7fffed,0x3fffe1,0x7fffee,0x7fffef,0xffffea,0x3fffe2,0x3fffe3,0x3fffe4,0x7ffff0,0x3fffe5,0x3fffe6,0x7ffff1,0x3ffffe0,0x3ffffe1,0xfffeb,0x7fff1,0x3fffe7,0x7ffff2,0x3fffe8,0x1ffffec,0x3ffffe2,0x3ffffe3,0x3ffffe4,0x7ffffde,0x7ffffdf,0x3ffffe5,0xfffff1,0x1ffffed,0x7fff2,0x1fffe3,0x3ffffe6,0x7ffffe0,0x7ffffe1,0x3ffffe7,0x7ffffe2,0xfffff2,0x1fffe4,0x1fffe5,0x3ffffe8,0x3ffffe9,0xfffffffd,0x7ffffe3,0x7ffffe4,0x7ffffe5,0xfffec,0xfffff3,0xfffed,0x1fffe6,0x3fffe9,0x1fffe7,0x1fffe8,0x7ffff3,0x3fffea,0x3fffeb,0x1ffffee,0x1ffffef,0xfffff4,0xfffff5,0x3ffffea,0x7ffff4,0x3ffffeb,0x7ffffe6,0x3ffffec,0x3ffffed,0x7ffffe7,0x7ffffe8,0x7ffffe9,0x7ffffea,0x7ffffeb,0xffffffe,0x7ffffec,0x7ffffed,0x7ffffee,0x7ffffef,0x7fffff0,0x3ffffee,0x3fffffff};
    static final int[] HL={13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,6,10,10,12,13,6,8,11,10,10,8,11,8,6,6,6,5,5,5,6,6,6,6,6,6,6,7,8,15,6,12,10,13,6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,8,7,8,13,19,13,14,6,15,5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,6,7,6,5,5,6,7,7,7,7,7,15,11,14,13,28,20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,30};
    static final String[][] STATIC={
        {":authority",""},{":method","GET"},{":method","POST"},{":path","/"},{":path","/index.html"},
        {":scheme","http"},{":scheme","https"},{":status","200"},{":status","204"},{":status","206"},
        {":status","304"},{":status","400"},{":status","404"},{":status","500"},{"accept-charset",""},
        {"accept-encoding","gzip, deflate"},{"accept-language",""},{"accept-ranges",""},{"accept",""},
        {"access-control-allow-origin",""},{"age",""},{"allow",""},{"authorization",""},{"cache-control",""},
        {"content-disposition",""},{"content-encoding",""},{"content-language",""},{"content-length",""},
        {"content-location",""},{"content-range",""},{"content-type",""},{"cookie",""},{"date",""},
        {"etag",""},{"expect",""},{"expires",""},{"from",""},{"host",""},{"if-match",""},
        {"if-modified-since",""},{"if-none-match",""},{"if-range",""},{"if-unmodified-since",""},
        {"last-modified",""},{"link",""},{"location",""},{"max-forwards",""},{"proxy-authenticate",""},
        {"proxy-authorization",""},{"range",""},{"referer",""},{"refresh",""},{"retry-after",""},
        {"server",""},{"set-cookie",""},{"strict-transport-security",""},{"transfer-encoding",""},
        {"user-agent",""},{"vary",""},{"via",""},{"www-authenticate",""}
    };
    private final List<String[]> dynamic=new ArrayList<>();
    private int dynamicSize=0;
    private int maxDynamic=4096;
    static int entrySize(String[] e){return e[0].getBytes(StandardCharsets.UTF_8).length
            +e[1].getBytes(StandardCharsets.UTF_8).length+32;}
    String[] entry(int index){
        if(index<=0)return null;
        if(index<=STATIC.length)return STATIC[index-1];
        int di=index-STATIC.length-1;
        return di<dynamic.size()?dynamic.get(di):null;
    }
    void addDynamic(String name,String value){
        String[] e={name,value};
        dynamic.add(0,e);dynamicSize+=entrySize(e);
        while(dynamicSize>maxDynamic&&!dynamic.isEmpty()){
            dynamicSize-=entrySize(dynamic.remove(dynamic.size()-1));
        }
    }
    public List<String[]> decode(byte[] block) throws IOException {
        List<String[]> out=new ArrayList<>();
        int[] pos={0};
        while(pos[0]<block.length){
            int b=block[pos[0]]&0xff;
            if((b&0x80)!=0){
                int idx=readInt(block,pos,7);
                String[] e=entry(idx);
                if(e==null)throw new IOException("bad hpack indexed "+idx);
                out.add(new String[]{e[0],e[1]});
            }else if((b&0xc0)==0x40){
                int idx=readInt(block,pos,6);
                String[] en=idx==0?null:entry(idx); if(idx!=0&&en==null)throw new IOException("bad hpack index "+idx);
                String name=idx==0?readString(block,pos):en[0];
                String value=readString(block,pos);
                checkName(name);
                out.add(new String[]{name,value});
                addDynamic(name,value);
            }else if((b&0xe0)==0x20){
                if(!out.isEmpty())throw new IOException("hpack table size update not at block start");
                int nd=readInt(block,pos,5);
                if(nd>4096)throw new IOException("hpack table size exceeds SETTINGS 4096: "+nd);
                maxDynamic=nd;
                while(dynamicSize>maxDynamic&&!dynamic.isEmpty())
                    dynamicSize-=entrySize(dynamic.remove(dynamic.size()-1));
            }else{
                int prefix=(b&0xf0)==0x10?4:4;
                int idx=readInt(block,pos,prefix);
                String[] en=idx==0?null:entry(idx); if(idx!=0&&en==null)throw new IOException("bad hpack index "+idx);
                String name=idx==0?readString(block,pos):en[0];
                String value=readString(block,pos);
                checkName(name);
                out.add(new String[]{name,value});
            }
        }
        return out;
    }
    /** Empty names, whitespace/CTL, or a colon anywhere but the
     *  pseudo-header prefix are malformed field names; an empty name
     *  used to decode fine and only vanish later at the HTTP/1.1 hop. */
    static void checkName(String name) throws IOException {
        if(name==null||name.isEmpty())throw new IOException("hpack empty header name");
        for(int i=0;i<name.length();i++){char c=name.charAt(i);
            if(c<=0x20||c==0x7f||(c==':'&&i!=0))
                throw new IOException("hpack bad header name "+name);}
        if(name.length()==1&&name.charAt(0)==':')
            throw new IOException("hpack bad header name :");
    }
    static int readInt(byte[] d,int[] pos,int prefixBits) throws IOException {
        if(pos[0]>=d.length)throw new IOException("hpack int overflow");
        int mask=(1<<prefixBits)-1;
        int value=d[pos[0]++]&mask;
        if(value<mask)return value;
        int shift=0;
        while(true){
            if(pos[0]>=d.length)throw new IOException("hpack int truncated");
            int b=d[pos[0]++]&0xff;
            if(shift>28)throw new IOException("hpack int too large");
            long nv=(long)value+((long)(b&0x7f)<<shift);
            if(nv>Integer.MAX_VALUE)throw new IOException("hpack int overflow");
            value=(int)nv;
            shift+=7;
            if((b&0x80)==0)break;
        }
        return value;
    }
    static String readString(byte[] d,int[] pos) throws IOException {
        if(pos[0]>=d.length)throw new IOException("hpack string overflow");
        boolean huffman=(d[pos[0]]&0x80)!=0;
        int len=readInt(d,pos,7);
        // pos+len overflows int for len near 2^31 and bypassed the check,
        // throwing IllegalArgumentException past IOException callers.
        if(len<0||len>d.length-pos[0])throw new IOException("hpack string overflow");
        byte[] raw=Arrays.copyOfRange(d,pos[0],pos[0]+len);
        pos[0]+=len;
        byte[] decoded=huffman?huffmanDecode(raw):raw;
        String s=new String(decoded,StandardCharsets.UTF_8);
        // CR/LF/NUL in a decoded name/value becomes header injection when
        // re-emitted on the HTTP/1.1 hop.
        for(int i=0;i<s.length();i++){char c=s.charAt(i);
            if((c<0x20&&c!='\t')||c==0x7f)
                throw new IOException("hpack control char in string");}
        return s;
    }
    // Huffman decode via code tree walk
    static final class Node{Node[] child=new Node[2];int sym=-1;}
    static Node tree;
    static synchronized Node tree(){
        if(tree!=null)return tree;
        tree=new Node();
        for(int sym=0;sym<257;sym++){
            Node n=tree;
            for(int i=HL[sym]-1;i>=0;i--){
                int bit=(HC[sym]>>i)&1;
                if(n.child[bit]==null)n.child[bit]=new Node();
                n=n.child[bit];
            }
            n.sym=sym;
        }
        return tree;
    }
    public static byte[] huffmanDecode(byte[] data) throws IOException {
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        Node root=tree();Node n=root;
        int pendingBits=0;boolean pendingAllOnes=true;
        for(byte bb:data){
            for(int i=7;i>=0;i--){
                int bit=(bb>>i)&1;
                n=n.child[bit];
                if(n==null)throw new IOException("bad huffman code");
                pendingBits++;if(bit==0)pendingAllOnes=false;
                if(n.sym>=0){
                    if(n.sym==256)throw new IOException("EOS in huffman string");
                    out.write(n.sym);
                    n=root;pendingBits=0;pendingAllOnes=true;
                }
            }
        }
        // RFC 7541 5.2: padding is the most-significant bits of EOS (all
        // ones), strictly fewer than 8 bits. Anything else is a truncated
        // symbol that the old code silently dropped.
        if(n!=root&&(!pendingAllOnes||pendingBits>=8))
            throw new IOException("bad huffman padding/truncated symbol");
        return out.toByteArray();
    }
    public static byte[] huffmanEncode(byte[] data){
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        long acc=0;int nbits=0;
        for(byte bb:data){
            int sym=bb&0xff;
            acc=(acc<<HL[sym])|HC[sym];
            nbits+=HL[sym];
            while(nbits>=8){
                nbits-=8;
                out.write((int)(acc>>nbits)&0xff);
            }
        }
        if(nbits>0){
            int pad=8-nbits;
            out.write((int)((acc<<pad)|((1<<pad)-1))&0xff);
        }
        return out.toByteArray();
    }
    /** Encode headers as literal-without-indexing, plain strings. */
    public static byte[] encode(List<String[]> headers){
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        if(headers==null)return new byte[0];
        for(String[] h:headers){
            if(h==null||h.length<2)continue;
            out.write(0x00);
            writeString(out,h[0]==null?"":h[0]);
            writeString(out,h[1]==null?"":h[1]);
        }
        return out.toByteArray();
    }
    static void writeString(ByteArrayOutputStream out,String s){
        byte[] b=s.getBytes(StandardCharsets.UTF_8);
        writeInt(out,0,7,b.length);
        out.write(b,0,b.length);
    }
    static void writeInt(ByteArrayOutputStream out,int prefixValue,int prefixBits,int value){
        int mask=(1<<prefixBits)-1;
        if(value<mask){out.write(prefixValue|value);return;}
        out.write(prefixValue|mask);
        value-=mask;
        while(value>=128){
            out.write((value&0x7f)|0x80);
            value>>=7;
        }
        out.write(value);
    }
}
