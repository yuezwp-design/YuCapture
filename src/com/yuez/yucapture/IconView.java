
package com.yuez.yucapture;
import android.content.Context;
import android.graphics.*;
import android.view.View;
import java.util.*;
/** Draws Lucide-style stroke icons from the embedded path table (24 grid). */
public final class IconView extends View {
    // vc829: parsed paths cached process-wide; onDraw used to
    // re-tokenize and re-parse the SVG path on every frame.
    private static final Map<String,Path> PATH_CACHE=new java.util.concurrent.ConcurrentHashMap<>();
    private String name; private int color; private final float strokeDp;
    public IconView(Context c,String name,int color,float sizeDp){
        super(c);this.name=name;this.color=color;this.strokeDp=2.35f; // bold-stroke glyphs
        int s=(int)(sizeDp*c.getResources().getDisplayMetrics().density);
        setLayoutParams(new android.widget.LinearLayout.LayoutParams(s,s));
    }
    public void setColor(int c){color=c;invalidate();}
    public void setName(String n){if(!n.equals(name)){name=n;invalidate();}}
    @Override protected void onDraw(Canvas cv){
        super.onDraw(cv);
        String[] parts=Icons.MAP.get(name);
        if(parts==null)parts=Icons.MAP.get("alert"); // unknown name must look wrong, not silently become globe
        float scale=Math.min(getWidth(),getHeight())/24f;
        Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
        p.setStyle(name.endsWith("-fill")?Paint.Style.FILL:Paint.Style.STROKE);p.setColor(color);
        p.setStrokeWidth(strokeDp); // canvas already scaled to 24-grid
        p.setStrokeCap(Paint.Cap.ROUND);p.setStrokeJoin(Paint.Join.ROUND);
        cv.save();cv.scale(scale,scale);
        for(String part:parts){
            if(part.startsWith("P:"))cv.drawPath(PATH_CACHE.computeIfAbsent(part.substring(2),IconView::parsePath),p);
            else if(part.startsWith("C:")){
                String[] v=part.substring(2).split(",");
                cv.drawCircle(f(v[0]),f(v[1]),f(v[2]),p);
            }else if(part.startsWith("L:")){
                String[] v=part.substring(2).split(",");
                cv.drawLine(f(v[0]),f(v[1]),f(v[2]),f(v[3]),p);
            }else if(part.startsWith("R:")){
                String[] v=part.substring(2).split(",");
                RectF r=new RectF(f(v[0]),f(v[1]),f(v[0])+f(v[2]),f(v[1])+f(v[3]));
                cv.drawRoundRect(r,f(v[4]),f(v[4]),p);
            }
        }
        cv.restore();
    }
    static float f(String s){return Float.parseFloat(s);}
    /** Minimal SVG path parser: M m L l H h V v C c A a Z. */
    static Path parsePath(String d){
        Path path=new Path();
        List<Object> tok=tokenize(d);
        float cx=0,cy=0,sx=0,sy=0; char cmd=0; int i=0;
        while(i<tok.size()){
            Object t=tok.get(i);
            if(t instanceof Character){cmd=(Character)t;i++;}
            boolean rel=Character.isLowerCase(cmd);
            char c=Character.toUpperCase(cmd);
            switch(c){
                case 'M':{
                    float x=num(tok,i++),y=num(tok,i++);
                    if(rel){x+=cx;y+=cy;}
                    path.moveTo(x,y);cx=sx=x;cy=sy=y;cmd=rel?'l':'L';break;}
                case 'L':{
                    float x=num(tok,i++),y=num(tok,i++);
                    if(rel){x+=cx;y+=cy;}
                    path.lineTo(x,y);cx=x;cy=y;break;}
                case 'H':{float x=num(tok,i++);if(rel)x+=cx;path.lineTo(x,cy);cx=x;break;}
                case 'V':{float y=num(tok,i++);if(rel)y+=cy;path.lineTo(cx,y);cy=y;break;}
                case 'C':{
                    float x1=num(tok,i++),y1=num(tok,i++),x2=num(tok,i++),y2=num(tok,i++),x=num(tok,i++),y=num(tok,i++);
                    if(rel){x1+=cx;y1+=cy;x2+=cx;y2+=cy;x+=cx;y+=cy;}
                    path.cubicTo(x1,y1,x2,y2,x,y);cx=x;cy=y;break;}
                case 'A':{
                    float rx=num(tok,i++),ry=num(tok,i++);num(tok,i++); // rotation ignored
                    float large=num(tok,i++),sweep=num(tok,i++);
                    float x=num(tok,i++),y=num(tok,i++);
                    if(rel){x+=cx;y+=cy;}
                    arcTo(path,cx,cy,rx,ry,large!=0,sweep!=0,x,y);
                    cx=x;cy=y;break;}
                case 'Z':path.close();cx=sx;cy=sy;i++;break;
                default:i++;
            }
            if(c=='Z'){cmd=0;}
        }
        return path;
    }
    static float num(List<Object> tok,int i){return i<tok.size()&&tok.get(i) instanceof Float?(Float)tok.get(i):0f;}
    static List<Object> tokenize(String d){
        List<Object> out=new ArrayList<>();
        int i=0;
        while(i<d.length()){
            char c=d.charAt(i);
            if(Character.isLetter(c)){out.add(c);i++;}
            else if(c=='-'||c=='.'||Character.isDigit(c)){
                int j=i+1;boolean dot=c=='.';
                while(j<d.length()){
                    char e=d.charAt(j);
                    if(Character.isDigit(e))j++;
                    else if(e=='.'&&!dot){dot=true;j++;}
                    else break;
                }
                try{out.add(Float.parseFloat(d.substring(i,j)));}catch(Exception e){out.add(0f);}
                i=j;
            }else i++;
        }
        return out;
    }
    static void arcTo(Path path,float x1,float y1,float rx,float ry,boolean large,boolean sweep,float x2,float y2){
        if(rx==0||ry==0){path.lineTo(x2,y2);return;}
        rx=Math.abs(rx);ry=Math.abs(ry);
        float dx=(x1-x2)/2,dy=(y1-y2)/2;
        float lambda=(dx*dx)/(rx*rx)+(dy*dy)/(ry*ry);
        if(lambda>1){float s=(float)Math.sqrt(lambda);rx*=s;ry*=s;}
        float num=rx*rx*ry*ry-rx*rx*dy*dy-ry*ry*dx*dx;
        float den=rx*rx*dy*dy+ry*ry*dx*dx;
        float co=(float)Math.sqrt(Math.max(0,num/Math.max(den,1e-6)));
        if(large==sweep)co=-co;
        float cxp=co*rx*dy/ry,cyp=-co*ry*dx/rx;
        float cx=cxp+(x1+x2)/2,cy=cyp+(y1+y2)/2;
        double start=Math.atan2((y1-cy)/ry,(x1-cx)/rx);
        double end=Math.atan2((y2-cy)/ry,(x2-cx)/rx);
        double sweepA=end-start;
        if(sweep&&sweepA<0)sweepA+=2*Math.PI;
        if(!sweep&&sweepA>0)sweepA-=2*Math.PI;
        int steps=Math.max(4,(int)(Math.abs(sweepA)/(Math.PI/12)));
        for(int s=1;s<=steps;s++){
            double a=start+sweepA*s/steps;
            path.lineTo((float)(cx+rx*Math.cos(a)),(float)(cy+ry*Math.sin(a)));
        }
    }
}
