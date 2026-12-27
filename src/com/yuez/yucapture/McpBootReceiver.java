package com.yuez.yucapture;
import android.app.*;
import android.content.*;
import android.os.*;
/** Revives MCP without opening the UI:
 *  - BOOT_COMPLETED / QUICKBOOT_POWERON / MY_PACKAGE_REPLACED (update)
 *  - watchdog exact alarm every 2 min (exact-alarm delivery is an
 *    exemption to background foreground-service start restrictions)
 *  - vc857: scheduleWatchdog ALSO arms the persisted 15min
 *    JobScheduler chain (McpJobService), so one dropped alarm no
 *    longer means MCP stays dead forever; cancelWatchdog cancels
 *    both chains. Every path writes the diagnostic ring log.
 *  Only acts while the user left MCP switched on (pref mcpOn). */
public final class McpBootReceiver extends BroadcastReceiver {
    public static final String ACTION_WATCHDOG="com.yuez.yucapture.MCP_WATCHDOG";
    // 2 min: some ROMs block MY_PACKAGE_REPLACED delivery entirely
    // ("blocked by mumu" verified 2026-12-26), so after an update
    // the watchdog tick is the only fast revival path and bounds
    // the MCP outage. The 15min job is the slow safety net.
    public static final long WATCHDOG_MS=2L*60L*1000L;
    @Override public void onReceive(Context ctx,Intent intent){
        String a=intent==null?"":intent.getAction();
        try{
            // Explicit intents bypass the manifest filter: only system
            // boot/update actions may revive MCP here. The watchdog no
            // longer arrives as a broadcast (see pending()).
            if(!Intent.ACTION_BOOT_COMPLETED.equals(a)
                    &&!"android.intent.action.QUICKBOOT_POWERON".equals(a)
                    &&!Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)){
                McpDiag.log(ctx,"boot","忽略非系统广播 action="+a);
                return;
            }
            boolean on=ctx.getSharedPreferences("yucapture",Context.MODE_PRIVATE)
                .getBoolean("mcpOn",false);
            McpDiag.log(ctx,"boot","收到 "+a+" mcpOn="+on
                +" "+McpDiag.statusSnapshot(ctx));
            if(!on){cancelWatchdog(ctx);return;}
            // Arm the job chain first: even if the FGS start below is
            // denied by an OEM freezer, the persisted job remains.
            McpJobService.schedule(ctx);
            // Only arm the long watchdog when the start was accepted;
            // on failure start() already armed a 3s retry and arming
            // the long one here would overwrite it (same PendingIntent).
            boolean accepted=McpService.start(ctx);
            McpDiag.log(ctx,"boot","补拉 McpService accepted="+accepted);
            if(accepted)scheduleWatchdog(ctx);
        }catch(Exception e){
            McpDiag.log(ctx,"boot","onReceive 异常 action="+a
                +" "+McpDiag.err(e));
        }
    }
    private static PendingIntent pending(Context ctx){
        // Watchdog fires the (non-exported) foreground service directly.
        // The old broadcast PendingIntent targeted an exported receiver,
        // so any other app could explicit-broadcast the watchdog action
        // and force-start MCP/FGS at will. getForegroundService (API26+,
        // minSdk 29) keeps the exact-alarm FGS-start exemption.
        Intent i=new Intent(ctx,McpService.class).setAction(McpService.ACTION_START);
        return PendingIntent.getForegroundService(ctx,21,i,
            PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
    }
    public static void scheduleWatchdog(Context ctx){scheduleWatchdog(ctx,WATCHDOG_MS);}
    public static void scheduleWatchdog(Context ctx,long delayMs){
        // Second chain first, independent try: a JobScheduler failure
        // must not block the alarm, and vice versa.
        try{McpJobService.schedule(ctx);}catch(Exception e){
            McpDiag.log(ctx,"watchdog","job 链排程异常 "+McpDiag.err(e));
        }
        try{
            AlarmManager am=(AlarmManager)ctx.getSystemService(Context.ALARM_SERVICE);
            if(am==null){
                McpDiag.log(ctx,"watchdog","AlarmManager 不可用 delayMs="+delayMs);
                return;
            }
            long at=SystemClock.elapsedRealtime()+Math.max(1000L,delayMs);
            boolean exact=Build.VERSION.SDK_INT>=31&&am.canScheduleExactAlarms();
            if(exact){
                am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,at,pending(ctx));
            }else if(Build.VERSION.SDK_INT>=23){
                am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,at,pending(ctx));
            }else{
                am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP,at,pending(ctx));
            }
            // Routine 2min re-arm stays out of the 200-line ring (it
            // would evict the boot/kill evidence); non-routine delays
            // and inexact fallback are exactly what diagnosis needs.
            if(delayMs!=WATCHDOG_MS||!exact&&Build.VERSION.SDK_INT>=31)
                McpDiag.log(ctx,"watchdog","已排 delayMs="+delayMs
                    +" exact="+exact);
        }catch(Exception e){
            McpDiag.log(ctx,"watchdog","排程失败 delayMs="+delayMs
                +" "+McpDiag.err(e));
        }
    }
    /** Cancels BOTH revival chains (alarm + periodic job). Only call
     *  when the user turned MCP off / reset / mcpOn is false. */
    public static void cancelWatchdog(Context ctx){
        try{
            AlarmManager am=(AlarmManager)ctx.getSystemService(Context.ALARM_SERVICE);
            if(am!=null)am.cancel(pending(ctx));
        }catch(Exception e){
            McpDiag.log(ctx,"watchdog","取消闹钟失败 "+McpDiag.err(e));
        }
        try{McpJobService.cancel(ctx);}catch(Exception e){
            McpDiag.log(ctx,"watchdog","取消 job 失败 "+McpDiag.err(e));
        }
    }
}
