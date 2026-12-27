
package com.yuez.yucapture;
import android.content.Context;
import android.content.res.Configuration;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.view.*;
import android.widget.*;
/** Theme + small view factories. Blue-grey system, flat lists, hairlines. */
public final class Ui {
    public boolean dark;
    public static float scale=1.0f;
    public static String accentName="橙色";
    public static final String[] ACCENT_NAMES={"橙色","黄绿色","绿色","橄榄色","青色","蓝色","靛蓝色","黄色","橙红色","珊瑚色","棕色","紫色","粉色","红色","灰色","蓝灰"};
    static int[] accentPair(String name,boolean dark){
        if(name!=null&&name.startsWith("#")&&name.length()==7){
            try{int c=Integer.parseInt(name.substring(1),16)|0xFF000000;
                return new int[]{c,(c&0x00FFFFFF)|0x33000000};}catch(Exception ignored){}
        }
        // {accent, accentSoft}
        switch(name==null?"":name){
            case "蓝色": return dark?new int[]{0xFF4D9FFF,0xFF2C3E55}:new int[]{0xFF2563EB,0xFFDBEAFE};
            case "绿色": return dark?new int[]{0xFF4CAF50,0xFF2E4030}:new int[]{0xFF2E7D32,0xFFE0F0E2};
            case "青色": return dark?new int[]{0xFF00BCD4,0xFF27444A}:new int[]{0xFF00838F,0xFFD9F2F5};
            case "紫色": return dark?new int[]{0xFF9C6BFF,0xFF3A3152}:new int[]{0xFF6A4FB5,0xFFE9E2F7};
            case "橙色": return dark?new int[]{0xFFFCB334,0xFF4A3826}:new int[]{0xFFEF6C00,0xFFFFE8D2};
            case "红色": return dark?new int[]{0xFFF44336,0xFF4A2E2E}:new int[]{0xFFC62828,0xFFF9DEDE};
            case "粉色": return dark?new int[]{0xFFFF5C8A,0xFF4A3040}:new int[]{0xFFC2185B,0xFFFADCE8};
            case "黄绿色": return dark?new int[]{0xFF8BC34A,0xFF35402A}:new int[]{0xFF689F38,0xFFE6F2DC};
            case "橄榄色": return dark?new int[]{0xFFAFB42B,0xFF3A3D24}:new int[]{0xFF827717,0xFFF0F2DC};
            case "靛蓝色": return dark?new int[]{0xFF5C6BC0,0xFF2E3350}:new int[]{0xFF3949AB,0xFFE2E5F7};
            case "黄色": return dark?new int[]{0xFFFFD54F,0xFF4A4026}:new int[]{0xFFF9A825,0xFFFFF3D2};
            case "橙红色": return dark?new int[]{0xFFFF5722,0xFF4A322A}:new int[]{0xFFE64A19,0xFFFFE3D8};
            case "珊瑚色": return dark?new int[]{0xFFFF7A59,0xFF4A362E}:new int[]{0xFFFF7043,0xFFFFE8E0};
            case "棕色": return dark?new int[]{0xFFA1887F,0xFF3E3532}:new int[]{0xFF6D4C41,0xFFEEE4E0};
            case "灰色": return dark?new int[]{0xFFBDBDBD,0xFF383838}:new int[]{0xFF616161,0xFFE8E8E8};
            default: return dark?new int[]{0xFF6FA8D8,0xFF33414F}:new int[]{0xFF4A6FA5,0xFFE3EBF4};
        }
    }
    public int bg,surface,bar,text,sub,line,accent,accentSoft,good,bad,warn,chip;
    public int warnText,accentText,onAccent,readGrey;
    public Ui(Context c,String mode){
        boolean sysDark=(c.getResources().getConfiguration().uiMode&Configuration.UI_MODE_NIGHT_MASK)
                ==Configuration.UI_MODE_NIGHT_YES;
        dark="深色".equals(mode)||("跟随系统".equals(mode)&&sysDark);
        if(dark){
            bg=0xFF161A1D;surface=0xFF20262B;bar=0xFF161A1D;text=0xFFF0F2F0;sub=0xFFA7B0B5;
            line=0xFF2E363C;accent=0xFFFCB334;accentSoft=0xFF3D3220;good=0xFF7BC47F;bad=0xFFFF8A80;
            warn=0xFF8A6220;chip=0xFF262E34;
        }else{
            bg=0xFFF2F4F3;surface=0xFFFFFFFF;bar=0xFFF2F4F3;text=0xFF1C2428;sub=0xFF5B686E;
            line=0xFFDDE3E0;accent=0xFFEF6C00;accentSoft=0xFFFFE8D2;good=0xFF2E7D32;bad=0xFFC62828;
            warn=0xFFEF6C00;chip=0xFFE7ECE9;
        }
        int[] ap=accentPair(accentName,dark);accent=ap[0];accentSoft=ap[1];
        // warn/accent as background vs as text need different values:
        // banner brown as small text is unreadable, white on bright
        // accent button is unreadable.
        warnText=dark?0xFFF2C14E:0xFFB45309;
        readGrey=dark?0xFF8A949A:0xFF64716A; // vc827: read rows were ~2.3-3.2:1, keep >=4.5:1
        // vc836: fixed darken(0.78)/raw-accent text failed WCAG for
        // several accents (light yellow 2.9:1, dark indigo 3.6:1,
        // chip text on accentSoft down to 2.5:1) and the simple-
        // luminance onAccent threshold picked the worse side for
        // blue/purple/grey (2.6-3.1:1 where white gives 5+:1).
        // Derive both from real contrast instead.
        accentText=readableOn(accent,dark,
            new int[]{bg,surface,composite(accentSoft,bg)});
        onAccent=contrast(0xFF000000,accent)>=contrast(0xFFFFFFFF,accent)
            ?0xFF000000:0xFFFFFFFF;
    }
    /** WCAG relative luminance. */
    static double luminance(int c){
        return 0.2126*lin((c>>16)&0xff)+0.7152*lin((c>>8)&0xff)
            +0.0722*lin(c&0xff);
    }
    private static double lin(int v){
        double x=v/255.0;
        return x<=0.04045?x/12.92:Math.pow((x+0.055)/1.055,2.4);
    }
    static double contrast(int a,int b){
        double x=luminance(a),y=luminance(b);
        return (Math.max(x,y)+0.05)/(Math.min(x,y)+0.05);
    }
    /** Alpha-composite fg over opaque bg (custom accentSoft is 20% alpha). */
    static int composite(int fg,int bg){
        int a=(fg>>>24)&0xff;
        if(a==0xff)return fg;
        int r=(((fg>>16)&0xff)*a+((bg>>16)&0xff)*(255-a))/255;
        int g=(((fg>>8)&0xff)*a+((bg>>8)&0xff)*(255-a))/255;
        int b=((fg&0xff)*a+(bg&0xff)*(255-a))/255;
        return 0xFF000000|(r<<16)|(g<<8)|b;
    }
    /** Blend accent toward white (dark theme) or black (light) until
     *  it reads >=4.5:1 on every background it is drawn on. */
    static int readableOn(int accent,boolean dark,int[] bgs){
        int c=accent;
        for(int i=0;i<40;i++){
            boolean ok=true;
            for(int bg:bgs)if(contrast(c,bg)<4.5){ok=false;break;}
            if(ok)return c;
            c=blend(c,dark?0xFFFFFFFF:0xFF000000,0.08f);
        }
        return c;
    }
    static int blend(int c,int to,float f){
        int r=(int)(((c>>16)&0xff)+(((to>>16)&0xff)-((c>>16)&0xff))*f);
        int g=(int)(((c>>8)&0xff)+(((to>>8)&0xff)-((c>>8)&0xff))*f);
        int b=(int)((c&0xff)+((to&0xff)-(c&0xff))*f);
        return 0xFF000000|(r<<16)|(g<<8)|b;
    }
    static int darken(int c,float f){
        int r=(int)(((c>>16)&0xff)*f),g=(int)(((c>>8)&0xff)*f),b=(int)((c&0xff)*f);
        return 0xFF000000|(r<<16)|(g<<8)|b;
    }
    public int dp(Context c,float v){return (int)(v*c.getResources().getDisplayMetrics().density+0.5f);}
    public TextView tv(Context c,String s,float sp,int color,boolean bold){
        TextView t=new TextView(c);t.setText(s);t.setTextSize(sp*scale);t.setTextColor(color);
        if(bold)t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setLineSpacing(0,1.15f);
        return t;
    }
    public LinearLayout row(Context c){
        LinearLayout l=new LinearLayout(c);l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);return l;
    }
    public LinearLayout col(Context c){
        LinearLayout l=new LinearLayout(c);l.setOrientation(LinearLayout.VERTICAL);return l;
    }
    public View hairline(Context c){
        View v=new View(c);v.setBackgroundColor(line);
        v.setLayoutParams(new LinearLayout.LayoutParams(-1,Math.max(1,dp(c,0.6f))));
        return v;
    }
    public GradientDrawable round(Context c,int fill,int stroke,float radiusDp){
        GradientDrawable g=new GradientDrawable();
        g.setColor(fill);g.setCornerRadius(dp(c,radiusDp));
        if(stroke!=0)g.setStroke(Math.max(1,dp(c,0.8f)),stroke);
        return g;
    }
    /** List row: icon tile + title + value pill + chevron. */
    public View menuRow(Context c,String icon,String title,String value,Runnable click){
        LinearLayout r=row(c);
        r.setPadding(dp(c,14),dp(c,7),dp(c,10),dp(c,7));
        r.setMinimumHeight(dp(c,46));
        if(icon!=null){
            r.addView(new IconView(c,icon,text,20));
            Space sp=new Space(c);sp.setLayoutParams(new LinearLayout.LayoutParams(dp(c,14),1));r.addView(sp);}
        TextView t=tv(c,title,15f,text,false);
        t.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));
        t.setMaxLines(2);t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        r.addView(t);
        if(value!=null&&!value.isEmpty()){
            TextView v=tv(c,value,13f,sub,false);
            v.setSingleLine(true);v.setEllipsize(android.text.TextUtils.TruncateAt.END);
            v.setMaxWidth(dp(c,190));r.addView(v);
            Space sp2=new Space(c);sp2.setLayoutParams(new LinearLayout.LayoutParams(dp(c,4),1));r.addView(sp2);}
        if(click!=null){
            r.addView(new IconView(c,"chev-right",sub,15));
            r.setOnClickListener(v->click.run());r.setClickable(true);
            android.util.TypedValue out=new android.util.TypedValue();
            c.getTheme().resolveAttribute(android.R.attr.selectableItemBackground,out,true);
            r.setBackgroundResource(out.resourceId);}
        return r;
    }
    /** Two-line row: icon tile + title + grey subtitle (long text wraps, never truncated pill). */
    public View menuRowSub(Context c,String icon,String title,String subText,Runnable click){
        LinearLayout r=row(c);r.setPadding(dp(c,14),dp(c,7),dp(c,10),dp(c,7));r.setMinimumHeight(dp(c,46));
        if(icon!=null){r.addView(new IconView(c,icon,text,20));
            Space sp=new Space(c);sp.setLayoutParams(new LinearLayout.LayoutParams(dp(c,14),1));r.addView(sp);}
        LinearLayout col=col(c);col.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));
        col.addView(tv(c,title,15f,text,false));
        if(subText!=null&&!subText.isEmpty()){TextView st=tv(c,subText,12.5f,sub,false);st.setPadding(0,dp(c,2),0,0);col.addView(st);}
        r.addView(col);
        if(click!=null){r.addView(new IconView(c,"chev-right",sub,15));r.setOnClickListener(v->click.run());r.setClickable(true);
            android.util.TypedValue out=new android.util.TypedValue();
            c.getTheme().resolveAttribute(android.R.attr.selectableItemBackground,out,true);r.setBackgroundResource(out.resourceId);}
        return r;
    }
    /** Action row (long-press window): no chevron, delete in red. */
    public View menuRowAction(Context c,String icon,String title,Runnable click){
        LinearLayout r=row(c);r.setPadding(dp(c,16),dp(c,7),dp(c,12),dp(c,7));r.setMinimumHeight(dp(c,44));
        boolean danger=title.contains("删除")||title.contains("清空");
        if(icon!=null){r.addView(new IconView(c,icon,danger?bad:text,20));
            Space sp=new Space(c);sp.setLayoutParams(new LinearLayout.LayoutParams(dp(c,14),1));r.addView(sp);}
        TextView t=tv(c,title,15f,danger?bad:text,false);
        t.setSingleLine(true);t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        t.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));r.addView(t);
        if(click!=null){r.setOnClickListener(v->click.run());r.setClickable(true);
            android.util.TypedValue out=new android.util.TypedValue();
            c.getTheme().resolveAttribute(android.R.attr.selectableItemBackground,out,true);
            r.setBackgroundResource(out.resourceId);}
        return r;
    }
    /** Overflow-menu row: value inline after title like (9000), optional disabled grey. */
    public View menuRowInline(Context c,String icon,String title,String inlineValue,boolean enabled,Runnable click){
        LinearLayout r=row(c);
        r.setPadding(dp(c,16),dp(c,8),dp(c,12),dp(c,8));
        r.setMinimumHeight(dp(c,42));
        int tc=enabled?(title.contains("删除")||title.contains("清空")?bad:text):readGrey;
        if(icon!=null){IconView iv=new IconView(c,icon,enabled?(title.contains("删除")||title.contains("清空")?bad:text):readGrey,20);r.addView(iv);
            Space sp=new Space(c);sp.setLayoutParams(new LinearLayout.LayoutParams(dp(c,14),1));r.addView(sp);}
        TextView t=tv(c,title,15.5f,tc,false);
        t.setSingleLine(true);t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        r.addView(t);
        if(inlineValue!=null&&!inlineValue.isEmpty()){
            TextView v=tv(c," ("+inlineValue+")",16,enabled?accentText:readGrey,false);
            v.setSingleLine(true);v.setEllipsize(android.text.TextUtils.TruncateAt.END);
            v.setMaxWidth(dp(c,220));r.addView(v);
        }
        Space sp2=new Space(c);sp2.setLayoutParams(new LinearLayout.LayoutParams(0,1,1));r.addView(sp2);
        if(enabled&&click!=null){r.setOnClickListener(v->click.run());r.setClickable(true);
            android.util.TypedValue out=new android.util.TypedValue();
            c.getTheme().resolveAttribute(android.R.attr.selectableItemBackground,out,true);
            r.setBackgroundResource(out.resourceId);}
        return r;
    }
    /**  two-line row without icon: title + grey description. */
    public View certRow(Context c,String title,String subText,Runnable click){
        LinearLayout col=col(c);
        col.setPadding(dp(c,16),dp(c,10),dp(c,16),dp(c,10));
        col.addView(tv(c,title,15f,text,true));
        if(subText!=null&&!subText.isEmpty()){
            TextView st=tv(c,subText,13f,sub,false);
            st.setPadding(0,dp(c,4),0,0);col.addView(st);
        }
        if(click!=null){col.setOnClickListener(v->click.run());col.setClickable(true);
            android.util.TypedValue out=new android.util.TypedValue();
            c.getTheme().resolveAttribute(android.R.attr.selectableItemBackground,out,true);
            col.setBackgroundResource(out.resourceId);}
        return col;
    }
    public View sectionTitle(Context c,String s){
        LinearLayout r=row(c);
        r.setPadding(dp(c,16),dp(c,16),dp(c,16),dp(c,4));
        r.addView(tv(c,s,13f,sub,true));
        return r;
    }
    public Button button(Context c,String s,boolean primary){
        Button b=new Button(c);b.setText(s);b.setTextSize(14*scale);b.setAllCaps(false);
        b.setTextColor(primary?onAccent:text);
        b.setBackground(round(c,primary?accent:chip,primary?0:line,10));
        b.setPadding(dp(c,16),dp(c,6),dp(c,16),dp(c,6));
        b.setMinHeight(dp(c,40));
        // Material theme buttons carry 2dp elevation + press animator:
        // full-app no-shadow rule, kill both (background alone is not enough).
        b.setElevation(0f);b.setStateListAnimator(null);
        return b;
    }
    public EditText input(Context c,String hint,String value){
        EditText e=new EditText(c);e.setHint(hint);e.setText(value==null?"":value);
        e.setTextSize(14*scale);e.setTextColor(text);e.setHintTextColor(sub);
        e.setBackground(round(c,surface,line,10));
        e.setHighlightColor(accentSoft);
        try{GradientDrawable cur=new GradientDrawable();cur.setColor(accentText);cur.setSize(Math.max(2,dp(c,2)),dp(c,18));e.setTextCursorDrawable(cur);}catch(Exception ignored){}
        e.setPadding(dp(c,12),dp(c,9),dp(c,12),dp(c,9));
        return e;
    }
    public Switch switchView(Context c,boolean on){
        Switch s=new Switch(c);s.setChecked(on);s.setShowText(false);
        s.setSwitchMinWidth(dp(c,44));s.setThumbTextPadding(0);
        android.graphics.drawable.StateListDrawable thumb=new android.graphics.drawable.StateListDrawable();
        thumb.addState(new int[]{android.R.attr.state_checked},oval(c,0xFFFFFFFF,20));
        thumb.addState(new int[]{},oval(c,dark?0xFFB9C2C7:0xFFFFFFFF,20));
        s.setThumbDrawable(thumb);
        android.graphics.drawable.StateListDrawable track=new android.graphics.drawable.StateListDrawable();
        track.addState(new int[]{android.R.attr.state_checked},pill(c,accent,0));
        track.addState(new int[]{},pill(c,dark?0xFF394249:0xFFC7D0CB,dark?0:0xFFB4BEB8));
        s.setTrackDrawable(track);
        s.setPadding(dp(c,6),dp(c,4),dp(c,0),dp(c,4));
        return s;
    }
    android.graphics.drawable.GradientDrawable oval(Context c,int fill,float sizeDp){
        android.graphics.drawable.GradientDrawable g=new android.graphics.drawable.GradientDrawable();
        g.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        g.setColor(fill);g.setSize(dp(c,sizeDp),dp(c,sizeDp));
        if(!dark)g.setStroke(Math.max(1,dp(c,0.8f)),0xFFB4BEB8);
        return g;
    }
    android.graphics.drawable.GradientDrawable pill(Context c,int fill,int stroke){
        android.graphics.drawable.GradientDrawable g=new android.graphics.drawable.GradientDrawable();
        g.setShape(android.graphics.drawable.GradientDrawable.RECTANGLE);
        g.setColor(fill);g.setCornerRadius(dp(c,12));
        g.setSize(dp(c,44),dp(c,24));
        if(stroke!=0)g.setStroke(Math.max(1,dp(c,0.8f)),stroke);
        return g;
    }
    /** Square slight-round selectable chip. */
    public void chipSelected(Context c,TextView t,boolean selected){
        t.setTextColor(selected?accentText:sub);
        t.setTypeface(Typeface.DEFAULT,selected?Typeface.BOLD:Typeface.NORMAL);
        t.setBackground(round(c,selected?accentSoft:0x00000000,selected?accent:line,4));
    }
    public TextView chipView(Context c,String s,boolean selected){
        TextView t=tv(c,s,13,selected?accentText:sub,selected);
        t.setBackground(round(c,selected?accentSoft:0x00000000,selected?accent:line,4));
        t.setPadding(dp(c,10),dp(c,7),dp(c,10),dp(c,7));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,-2);
        lp.setMargins(0,dp(c,2),dp(c,6),dp(c,6));t.setLayoutParams(lp);
        t.setClickable(true);
        return t;
    }
}
