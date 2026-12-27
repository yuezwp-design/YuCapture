package com.yuez.yucapture;
import android.app.*;
import android.content.*;
import android.net.Uri;
import android.os.*;
import android.provider.Settings;
import com.yuez.yucapture.core.McpKeepAlive;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.List;
/** Persistent MCP diagnostic log + keep-alive status/guidance glue.
 *  vc857: background failures used to be swallowed everywhere, so a
 *  real device that "cannot connect" left no evidence at all. Every
 *  revival path now appends one line to filesDir/mcp-diag.log
 *  (ring, newest 200 lines); the MCP page can view/copy it.
 *  Logging must never break the caller: all failures here are
 *  contained, but the *caller's* failure is what gets recorded. */
public final class McpDiag {
    private McpDiag(){}
    public static final String FILE_NAME="mcp-diag.log";
    private static final Object LOCK=new Object();

    public static void log(Context ctx,String tag,String msg){
        if(ctx==null)return;
        synchronized(LOCK){
            try{
                File f=new File(ctx.getFilesDir(),FILE_NAME);
                String old="";
                if(f.exists()&&f.length()<=256*1024){
                    try(FileInputStream in=new FileInputStream(f)){
                        ByteArrayOutputStream o=new ByteArrayOutputStream();
                        byte[] b=new byte[8192];int n;
                        while((n=in.read(b))!=-1)o.write(b,0,n);
                        old=new String(o.toByteArray(),StandardCharsets.UTF_8);
                    }
                }
                String next=McpKeepAlive.appendRing(old,
                    McpKeepAlive.diagLine(System.currentTimeMillis(),tag,msg),
                    McpKeepAlive.DIAG_MAX_LINES);
                File tmp=new File(ctx.getFilesDir(),FILE_NAME+".tmp");
                try(FileOutputStream out=new FileOutputStream(tmp)){
                    out.write(next.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                }
                if(!tmp.renameTo(f)){
                    try(FileOutputStream out=new FileOutputStream(f)){
                        out.write(next.getBytes(StandardCharsets.UTF_8));
                    }
                    tmp.delete();
                }
            }catch(Exception ignored){
                // Diagnostics must never take down MCP itself.
            }
        }
    }
    public static String read(Context ctx){
        synchronized(LOCK){
            try{
                File f=new File(ctx.getFilesDir(),FILE_NAME);
                if(!f.exists())return "";
                try(FileInputStream in=new FileInputStream(f)){
                    ByteArrayOutputStream o=new ByteArrayOutputStream();
                    byte[] b=new byte[8192];int n;
                    while((n=in.read(b))!=-1&&o.size()<=256*1024)o.write(b,0,n);
                    return new String(o.toByteArray(),StandardCharsets.UTF_8);
                }
            }catch(Exception e){
                return "(诊断日志读取失败: "+err(e)+")";
            }
        }
    }
    public static void clear(Context ctx){
        synchronized(LOCK){
            try{new File(ctx.getFilesDir(),FILE_NAME).delete();}
            catch(Exception ignored){}
        }
        log(ctx,"diag","日志已清空");
    }
    public static int lineCount(Context ctx){
        return McpKeepAlive.countLines(read(ctx));
    }
    public static String err(Throwable e){
        if(e==null)return "unknown";
        String m=e.getMessage();
        return e.getClass().getSimpleName()+(m==null||m.isEmpty()?"":": "+m);
    }

    // ---- verifiable keep-alive status ----
    public static boolean notifOn(Context ctx){
        try{
            if(Build.VERSION.SDK_INT>=33
                    &&ctx.checkSelfPermission(
                        "android.permission.POST_NOTIFICATIONS")!=0)
                return false;
            NotificationManager nm=(NotificationManager)
                ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            return nm==null||nm.areNotificationsEnabled();
        }catch(Exception e){return false;}
    }
    public static boolean battFree(Context ctx){
        try{
            PowerManager pm=(PowerManager)
                ctx.getSystemService(Context.POWER_SERVICE);
            return pm!=null&&pm.isIgnoringBatteryOptimizations(
                ctx.getPackageName());
        }catch(Exception e){return false;}
    }
    public static boolean exactAlarm(Context ctx){
        try{
            if(Build.VERSION.SDK_INT<31)return true;
            AlarmManager am=(AlarmManager)
                ctx.getSystemService(Context.ALARM_SERVICE);
            return am!=null&&am.canScheduleExactAlarms();
        }catch(Exception e){return false;}
    }
    public static String subtitle(Context ctx){
        return McpKeepAlive.keepAliveSubtitle(
            notifOn(ctx),battFree(ctx),exactAlarm(ctx));
    }
    public static List<String> missing(Context ctx){
        return McpKeepAlive.missingItems(
            notifOn(ctx),battFree(ctx),exactAlarm(ctx));
    }
    public static String statusSnapshot(Context ctx){
        return "notif="+(notifOn(ctx)?1:0)
            +" battFree="+(battFree(ctx)?1:0)
            +" exact="+(exactAlarm(ctx)?1:0)
            +" standby="+standbyBucket(ctx)
            +" mfr="+Build.MANUFACTURER+"/"+Build.BRAND
            +" sdk="+Build.VERSION.SDK_INT;
    }

    /** App standby bucket: 10=active 20=working 30=frequent
     *  40=rare 45=restricted. Restricted/rare + battFree=0 is the
     *  Xiaomi freeze signature seen in the 2026-12-27 device log. */
    public static int standbyBucket(Context ctx){
        try{
            android.app.usage.UsageStatsManager u=
                (android.app.usage.UsageStatsManager)
                ctx.getSystemService(Context.USAGE_STATS_SERVICE);
            return u==null?-1:u.getAppStandbyBucket();
        }catch(Exception e){return -1;}
    }
    // ---- settings jumps (each logs where it actually landed) ----
    public static boolean openNotifSettings(Activity a){
        try{
            Intent i=new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS);
            i.putExtra(Settings.EXTRA_APP_PACKAGE,a.getPackageName());
            a.startActivity(i);
            log(a,"guide","打开通知设置");
            return true;
        }catch(Exception e){
            log(a,"guide","通知设置跳转失败 "+err(e)+"，落应用详情");
            return openAppDetails(a);
        }
    }
    public static boolean openBatterySettings(Activity a){
        try{
            if(battFree(a)){
                log(a,"guide","电池优化已忽略，无需跳转");
                return true;
            }
            Intent i=new Intent(
                Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
            i.setData(Uri.parse("package:"+a.getPackageName()));
            a.startActivity(i);
            log(a,"guide","打开忽略电池优化请求");
            return true;
        }catch(Exception e){
            log(a,"guide","电池优化跳转失败 "+err(e)+"，落应用详情");
            return openAppDetails(a);
        }
    }
    public static boolean openExactAlarmSettings(Activity a){
        try{
            if(Build.VERSION.SDK_INT>=31){
                Intent i=new Intent(
                    Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM);
                i.setData(Uri.parse("package:"+a.getPackageName()));
                a.startActivity(i);
                log(a,"guide","打开精确闹钟设置");
            }
            return true;
        }catch(Exception e){
            log(a,"guide","精确闹钟跳转失败 "+err(e)+"，落应用详情");
            return openAppDetails(a);
        }
    }
    /** OEM autostart/background page chain; last resort is the
     *  system app-details page (battery/autostart entries live
     *  there on most ROMs). Returns a human description of where
     *  the user landed, for the notice + diagnostic log. */
    public static String openOemAutostart(Activity a){
        List<String[]> cands=McpKeepAlive.oemAutostartComponents(
            Build.MANUFACTURER,Build.BRAND);
        for(String[] c:cands){
            try{
                Intent i=new Intent();
                i.setComponent(new ComponentName(c[0],c[1]));
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                a.startActivity(i);
                String where=McpKeepAlive.oemDisplayName(
                    Build.MANUFACTURER,Build.BRAND)
                    +"自启动/后台管理页（"+c[0]+"）";
                log(a,"guide","OEM跳转成功 "+where);
                return where;
            }catch(Exception e){
                log(a,"guide","OEM跳转失败 "+c[0]+"/"+c[1]+" "+err(e));
            }
        }
        boolean ok=openAppDetails(a);
        String where=ok?"应用详情页（本机没有可直达的自启动页，"
            +"请在详情里找自启动/电池/后台活动）":"跳转失败，请手动到系统设置-应用-YuCapture";
        log(a,"guide","OEM链全部失败，落"+where);
        return where;
    }
    public static boolean openAppDetails(Activity a){
        try{
            Intent i=new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
            i.setData(Uri.parse("package:"+a.getPackageName()));
            a.startActivity(i);
            log(a,"guide","打开应用详情");
            return true;
        }catch(Exception e){
            log(a,"guide","应用详情跳转失败 "+err(e));
            return false;
        }
    }
}
