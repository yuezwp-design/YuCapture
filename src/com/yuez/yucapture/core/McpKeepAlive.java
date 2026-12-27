package com.yuez.yucapture.core;
import java.util.*;
/** Pure (no-Android) logic for MCP background keep-alive, vc857.
 *  Kept Android-free so CoreTest can cover it offline: diagnostic
 *  ring log, real three-item keep-alive status text, OEM autostart
 *  component chain, LAN-off address labelling, revival decisions.
 *  Android glue (files, intents, JobScheduler) lives in McpDiag /
 *  McpJobService / McpService / McpBootReceiver. */
public final class McpKeepAlive {
    private McpKeepAlive(){}
    public static final int DIAG_MAX_LINES=200;
    public static final int DIAG_MAX_LINE_CHARS=320;
    /** JobScheduler second revival chain: platform minimum period. */
    public static final long JOB_PERIOD_MS=15L*60L*1000L;
    public static final long JOB_FLEX_MS=5L*60L*1000L;
    /** WakeLock is now only a short bridge while (re)starting the
     *  server/probing; the foreground service + watchdog + job carry
     *  long-term liveness. A near-permanent lock (20min renewed every
     *  2min tick) is exactly what OEM battery managers flag/kill. */
    public static final long WAKELOCK_CAP_MS=60L*1000L;

    // ---- diagnostic ring log ----
    /** One physical line, secrets redacted, length capped. */
    public static String sanitizeDiag(String msg){
        if(msg==null)return "";
        String s=msg.replace('\n',' ').replace('\r',' ').replace('\t',' ');
        // Never persist credentials in a user-copyable log.
        s=s.replaceAll("(?i)Bearer\\s+[A-Za-z0-9._\\-+/=]+","Bearer <redacted>");
        s=s.replaceAll("(?i)(token|password|passwd|secret)\\s*[:=]\\s*\\S+","$1=<redacted>");
        s=s.trim();
        if(s.length()>DIAG_MAX_LINE_CHARS)s=s.substring(0,DIAG_MAX_LINE_CHARS)+"…";
        return s;
    }
    public static String diagLine(long epochMs,String tag,String msg){
        String t=new java.text.SimpleDateFormat("MM-dd HH:mm:ss.SSS",Locale.ROOT)
            .format(new java.util.Date(epochMs));
        String tg=(tag==null||tag.trim().isEmpty())?"mcp":tag.trim();
        return t+" ["+tg+"] "+sanitizeDiag(msg);
    }
    /** Append one line to existing ring content, keeping only the
     *  newest maxLines lines. Existing blank lines are dropped. */
    public static String appendRing(String existing,String line,int maxLines){
        int max=Math.max(1,maxLines);
        ArrayList<String> lines=new ArrayList<>();
        if(existing!=null){
            for(String l:existing.split("\n")){
                String v=l.trim();
                if(!v.isEmpty())lines.add(v);
            }
        }
        String nl=sanitizeDiag(line);
        if(!nl.isEmpty())lines.add(nl);
        while(lines.size()>max)lines.remove(0);
        StringBuilder sb=new StringBuilder();
        for(String l:lines)sb.append(l).append('\n');
        return sb.toString();
    }
    public static int countLines(String content){
        if(content==null||content.trim().isEmpty())return 0;
        int n=0;
        for(String l:content.split("\n"))if(!l.trim().isEmpty())n++;
        return n;
    }

    // ---- real three-item status (no hard-coded "already on") ----
    /** Items the app can actually verify. OEM autostart/background
     *  activity cannot be read back on most ROMs, so it is guided
     *  separately and never claimed here. */
    public static String keepAliveSubtitle(boolean notifOn,boolean battFree,
            boolean exactAlarm){
        // vc858: any missing item = keep-alive NOT in effect
        // (Xiaomi freezes the FGS silently, battFree=0 device log).
        return (notifOn&&battFree&&exactAlarm?"":"保活未生效 · ")
            +"通知"+(notifOn?"✓":"✗未放行")
            +" · 电池优化"+(battFree?"已忽略✓":"未忽略✗")
            +" · 精确闹钟"+(exactAlarm?"✓":"✗未放行")
            +(notifOn&&battFree&&exactAlarm
                ?" · 点此查自启动/后台活动"
                :" · 点此逐项放行");
    }
    /** Human names of the verifiable items still not granted. */
    public static List<String> missingItems(boolean notifOn,boolean battFree,
            boolean exactAlarm){
        ArrayList<String> out=new ArrayList<>();
        if(!notifOn)out.add("通知权限（常驻通知被关时前台服务易被系统回收）");
        if(!battFree)out.add("忽略电池优化（不忽略则后台会被 Doze/省电冻结）");
        if(!exactAlarm)out.add("精确闹钟（不开则被杀后看门狗拉不回来）");
        return out;
    }
    public static String missingSummary(boolean notifOn,boolean battFree,
            boolean exactAlarm){
        List<String> m=missingItems(notifOn,battFree,exactAlarm);
        if(m.isEmpty())return "";
        StringBuilder sb=new StringBuilder();
        for(int i=0;i<m.size();i++){
            if(i>0)sb.append("；");
            sb.append(m.get(i));
        }
        return sb.toString();
    }
    /** Guidance that must be shown verbatim: the three things OEM
     *  ROMs gate separately and the app cannot read back. */
    public static final String OEM_GUIDE_TEXT=
        "国产手机还会单独管三件事，缺一不可，请在系统设置里对 YuCapture 全部放行：\n"
        +"1. 自启动：允许开机/后台自启动；\n"
        +"2. 后台活动：允许后台运行（电池设为无限制/不优化，关掉智能省电限制）；\n"
        +"3. 最近任务锁定：在最近任务里把 YuCapture 卡片下拉/长按锁定，别一键清理掉。\n"
        +"这三项系统不给 App 读回状态，所以这里只能带你去设置页，不能替你确认已开。";

    // ---- OEM autostart component chain ----
    /** Ordered {package,class} candidates for the ROM's autostart /
     *  background-management page. Caller tries each, falls back to
     *  the system app-details page. Unknown ROM -> empty list. */
    public static List<String[]> oemAutostartComponents(String manufacturer,
            String brand){
        String m=((manufacturer==null?"":manufacturer)+" "
            +(brand==null?"":brand)).toLowerCase(Locale.ROOT);
        ArrayList<String[]> out=new ArrayList<>();
        if(containsAny(m,"xiaomi","redmi","poco")){
            out.add(new String[]{"com.miui.securitycenter",
                "com.miui.permcenter.autostart.AutoStartManagementActivity"});
            out.add(new String[]{"com.miui.securitycenter",
                "com.miui.powercenter.PowerSettings"});
        }else if(containsAny(m,"honor")){
            out.add(new String[]{"com.hihonor.systemmanager",
                "com.hihonor.systemmanager.startupmgr.ui.StartupNormalAppListActivity"});
            out.add(new String[]{"com.hihonor.systemmanager",
                "com.hihonor.systemmanager.appcontrol.activity.StartupAppControlActivity"});
            out.add(new String[]{"com.huawei.systemmanager",
                "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"});
        }else if(containsAny(m,"huawei")){
            out.add(new String[]{"com.huawei.systemmanager",
                "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"});
            out.add(new String[]{"com.huawei.systemmanager",
                "com.huawei.systemmanager.appcontrol.activity.StartupAppControlActivity"});
            out.add(new String[]{"com.huawei.systemmanager",
                "com.huawei.systemmanager.optimize.process.ProtectActivity"});
        }else if(containsAny(m,"oppo","realme","oneplus")){
            out.add(new String[]{"com.coloros.safecenter",
                "com.coloros.safecenter.permission.startup.StartupAppListActivity"});
            out.add(new String[]{"com.coloros.safecenter",
                "com.coloros.safecenter.startupapp.StartupAppListActivity"});
            out.add(new String[]{"com.oppo.safe",
                "com.oppo.safe.permission.startup.StartupAppListActivity"});
            out.add(new String[]{"com.oneplus.security",
                "com.oneplus.security.chainlaunch.view.ChainLaunchAppListActivity"});
        }else if(containsAny(m,"vivo","iqoo")){
            out.add(new String[]{"com.vivo.permissionmanager",
                "com.vivo.permissionmanager.activity.BgStartUpManagerActivity"});
            out.add(new String[]{"com.iqoo.secure",
                "com.iqoo.secure.ui.phoneoptimize.BgStartUpManager"});
            out.add(new String[]{"com.vivo.permissionmanager",
                "com.vivo.permissionmanager.activity.PurviewTabActivity"});
        }else if(containsAny(m,"samsung")){
            out.add(new String[]{"com.samsung.android.lool",
                "com.samsung.android.sm.ui.battery.BatteryActivity"});
            out.add(new String[]{"com.samsung.android.sm",
                "com.samsung.android.sm.ui.battery.BatteryActivity"});
        }else if(containsAny(m,"meizu")){
            out.add(new String[]{"com.meizu.safe",
                "com.meizu.safe.permission.SmartBGActivity"});
            out.add(new String[]{"com.meizu.safe",
                "com.meizu.safe.security.HomeActivity"});
        }else if(containsAny(m,"asus")){
            out.add(new String[]{"com.asus.mobilemanager",
                "com.asus.mobilemanager.autostart.AutoStartActivity"});
            out.add(new String[]{"com.asus.mobilemanager",
                "com.asus.mobilemanager.entry.FunctionActivity"});
        }else if(containsAny(m,"letv","lemobile")){
            out.add(new String[]{"com.letv.android.letvsafe",
                "com.letv.android.letvsafe.AutobootManageActivity"});
        }else if(containsAny(m,"zte","nubia")){
            out.add(new String[]{"com.zte.heartyservice",
                "com.zte.heartyservice.autorun.AppAutoRunManager"});
        }
        return out;
    }
    private static boolean containsAny(String s,String... keys){
        for(String k:keys)if(s.contains(k))return true;
        return false;
    }
    public static String oemDisplayName(String manufacturer,String brand){
        String m=((manufacturer==null?"":manufacturer)+" "
            +(brand==null?"":brand)).toLowerCase(Locale.ROOT);
        if(containsAny(m,"xiaomi","redmi","poco"))return "小米/红米";
        if(containsAny(m,"honor"))return "荣耀";
        if(containsAny(m,"huawei"))return "华为";
        if(containsAny(m,"oppo"))return "OPPO";
        if(containsAny(m,"realme"))return "realme";
        if(containsAny(m,"oneplus"))return "一加";
        if(containsAny(m,"vivo","iqoo"))return "vivo/iQOO";
        if(containsAny(m,"samsung"))return "三星";
        if(containsAny(m,"meizu"))return "魅族";
        if(containsAny(m,"asus"))return "华硕";
        if(containsAny(m,"letv","lemobile"))return "乐视";
        if(containsAny(m,"zte","nubia"))return "中兴/努比亚";
        String raw=((manufacturer==null?"":manufacturer.trim())
            +" "+(brand==null?"":brand.trim())).trim();
        return raw.isEmpty()?"本机":raw;
    }

    // ---- LAN address labelling (default switch unchanged) ----
    public static String lanAddressText(String address,boolean lanOn){
        if(address==null)address="";
        return lanOn?address
            :address+"（局域网监听已关，连不上）";
    }
    public static String lanAddressLabel(boolean lanOn){
        return lanOn?"局域网地址："
            :"局域网地址（监听已关，这个地址连不上；要连先打开下方「局域网监听」）：";
    }

    // ---- revival decision shared by watchdog/job/boot/UI ----
    /** @return "off" user left MCP off, "healthy" leave it,
     *  "start" (re)start service+server, "restart" wedged listener. */
    public static String reviveAction(boolean mcpOn,boolean running,
            boolean healthy){
        if(!mcpOn)return "off";
        if(!running)return "start";
        return healthy?"healthy":"restart";
    }
}
