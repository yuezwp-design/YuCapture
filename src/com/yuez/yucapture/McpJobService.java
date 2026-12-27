package com.yuez.yucapture;
import android.app.job.*;
import android.content.*;
import com.yuez.yucapture.core.McpKeepAlive;
/** Second, independent MCP revival chain (vc857).
 *  The exact-alarm watchdog is a single chain: one dropped/blocked
 *  alarm (OEM freezer, exact-alarm revoked, alarm batching) and MCP
 *  stays dead forever. This persisted periodic job (15min, the
 *  platform minimum) re-arms watchdog + foreground service even if
 *  every alarm was lost, and survives reboot via setPersisted(true)
 *  (RECEIVE_BOOT_COMPLETED is already declared).
 *  It is a safety net, not the fast path: the 2min watchdog still
 *  bounds normal revival, the job bounds worst-case outage. */
public final class McpJobService extends JobService {
    public static final int JOB_ID=2101;
    @Override public boolean onStartJob(JobParameters params){
        try{
            boolean on=getSharedPreferences("yucapture",MODE_PRIVATE)
                .getBoolean("mcpOn",false);
            McpDiag.log(this,"job","周期任务触发 mcpOn="+on
                +" "+McpDiag.statusSnapshot(this));
            if(!on){
                cancel(this);
                return false;
            }
            // Re-arm both chains: watchdog first (fast revival),
            // then the FGS itself. scheduleWatchdog also re-checks
            // this job, but schedule() below is a no-op while a
            // pending job exists, so the period never resets.
            McpBootReceiver.scheduleWatchdog(this);
            boolean accepted=McpService.start(this);
            McpDiag.log(this,"job","补拉 McpService accepted="+accepted);
        }catch(Exception e){
            McpDiag.log(this,"job","周期任务异常 "+McpDiag.err(e));
        }
        return false; // work done synchronously
    }
    @Override public boolean onStopJob(JobParameters params){
        boolean on=false;
        try{on=getSharedPreferences("yucapture",MODE_PRIVATE)
            .getBoolean("mcpOn",false);}catch(Exception ignored){}
        McpDiag.log(this,"job","onStopJob mcpOn="+on+" reschedule="+on);
        return on; // ask system to retry later while MCP stays on
    }
    /** Arm the periodic job if not already pending. Re-scheduling an
     *  existing periodic job resets its 15min window, and the 2min
     *  watchdog would then starve it forever - so check first. */
    public static boolean schedule(Context ctx){
        try{
            JobScheduler js=(JobScheduler)
                ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if(js==null){
                McpDiag.log(ctx,"job","JobScheduler 不可用");
                return false;
            }
            if(js.getPendingJob(JOB_ID)!=null)return true; // already armed
            JobInfo info=new JobInfo.Builder(JOB_ID,
                    new ComponentName(ctx,McpJobService.class))
                .setPeriodic(McpKeepAlive.JOB_PERIOD_MS,
                    McpKeepAlive.JOB_FLEX_MS)
                .setPersisted(true)
                .setRequiresCharging(false)
                .setRequiresDeviceIdle(false)
                .build();
            int r=js.schedule(info);
            boolean ok=r==JobScheduler.RESULT_SUCCESS;
            McpDiag.log(ctx,"job","周期任务已排 period=15min persisted=true result="
                +r+" ok="+ok);
            return ok;
        }catch(Exception e){
            McpDiag.log(ctx,"job","周期任务排程失败 "+McpDiag.err(e));
            return false;
        }
    }
    public static void cancel(Context ctx){
        try{
            JobScheduler js=(JobScheduler)
                ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if(js!=null&&js.getPendingJob(JOB_ID)!=null){
                js.cancel(JOB_ID);
                McpDiag.log(ctx,"job","周期任务已取消");
            }
        }catch(Exception e){
            McpDiag.log(ctx,"job","周期任务取消失败 "+McpDiag.err(e));
        }
    }
    public static boolean isScheduled(Context ctx){
        try{
            JobScheduler js=(JobScheduler)
                ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            return js!=null&&js.getPendingJob(JOB_ID)!=null;
        }catch(Exception e){return false;}
    }
}
