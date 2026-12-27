package com.yuez.yucapture;
import android.app.*;
import android.content.*;
import android.os.*;
import android.content.pm.ServiceInfo;
import com.yuez.yucapture.core.McpKeepAlive;
/** MCP keep-alive foreground service.
 *  This service OWNS the MCP server lifecycle: whenever it runs it
 *  (re)starts the server, so boot/watchdog/swipe-kill revival does not
 *  need the UI opened. START_STICKY + stopWithTask=false + watchdog
 *  alarm + persisted periodic job (see McpBootReceiver/McpJobService)
 *  bring it back after process death.
 *  vc857: WakeLock is short-held only while (re)starting/probing
 *  (was 20min renewed every 2min tick = permanent, an OEM battery
 *  manager kill trigger), and every lifecycle outcome is written to
 *  the diagnostic ring log instead of being swallowed.
 *  Force-stop by the user still stops everything until next manual
 *  launch - that is an Android platform rule, not fixable in-app. */
public final class McpService extends Service {
    public static final String ACTION_START="com.yuez.yucapture.MCP_START";
    public static final String ACTION_STOP="com.yuez.yucapture.MCP_STOP";
    private PowerManager.WakeLock wakeLock;
    /** Short bridge only: cap 60s, released explicitly as soon as
     *  the start/probe work is done. Never held between ticks. */
    private void acquireWakeLock(){
        try{
            if(wakeLock==null){
                PowerManager pm=(PowerManager)getSystemService(POWER_SERVICE);
                wakeLock=pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,"YuCapture:MCP");
                wakeLock.setReferenceCounted(false);
            }
            wakeLock.acquire(McpKeepAlive.WAKELOCK_CAP_MS);
        }catch(Exception e){
            McpDiag.log(this,"service","WakeLock 获取失败 "+McpDiag.err(e));
        }
    }
    private void releaseWakeLock(){
        try{if(wakeLock!=null&&wakeLock.isHeld())wakeLock.release();}
        catch(Exception e){
            McpDiag.log(this,"service","WakeLock 释放失败 "+McpDiag.err(e));
        }
    }
    @Override public void onDestroy(){
        releaseWakeLock();
        boolean on=false;
        try{on=getSharedPreferences("yucapture",MODE_PRIVATE)
            .getBoolean("mcpOn",false);}catch(Exception ignored){}
        McpDiag.log(this,"service","onDestroy mcpOn="+on
            +" "+McpDiag.statusSnapshot(this));
        // System destroyed the FGS but process/socket may live on
        // without foreground protection: pull revival forward to 60s
        // instead of waiting out the watchdog (only if user
        // left MCP on; toggle-off/reset clear mcpOn first).
        try{
            if(on)McpBootReceiver.scheduleWatchdog(this,60000L);
        }catch(Exception e){
            McpDiag.log(this,"service","onDestroy 排复活失败 "+McpDiag.err(e));
        }
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent i){return null;}
    /** Android 15 FGS timeout callback (dataSync/mediaProcessing
     *  6h cap; specialUse is exempt, but log+revive if any ROM
     *  applies a cap anyway instead of dying silently). */
    @Override public void onTimeout(int startId,int fgsType){
        McpDiag.log(this,"service","onTimeout startId="+startId
            +" fgsType="+fgsType+" "+McpDiag.statusSnapshot(this));
        try{
            if(getSharedPreferences("yucapture",MODE_PRIVATE)
                .getBoolean("mcpOn",false))
                McpBootReceiver.scheduleWatchdog(this,3000L);
        }catch(Exception e){
            McpDiag.log(this,"service","onTimeout 排复活失败 "+McpDiag.err(e));
        }
        stopSelf(startId);
    }
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        String action=intent==null?"(null)":String.valueOf(intent.getAction());
        if(intent!=null&&ACTION_STOP.equals(intent.getAction())){
            McpDiag.log(this,"service","收到 ACTION_STOP（通知停止/关开关）");
            try{
                AppState st=AppState.get(this);
                st.prefs().edit().putBoolean("mcpOn",false).commit();
                McpBootReceiver.cancelWatchdog(this);
                st.mcpServer.stop();
            }catch(Exception e){
                McpDiag.log(this,"service","ACTION_STOP 处理异常 "+McpDiag.err(e));
            }
            releaseWakeLock();
            stopForeground(true);stopSelf();return START_NOT_STICKY;
        }
        if(!getSharedPreferences("yucapture",MODE_PRIVATE).getBoolean("mcpOn",false)){
            McpDiag.log(this,"service","onStartCommand 但 mcpOn=false，取消双链并停 action="+action);
            McpBootReceiver.cancelWatchdog(this);stopSelf();return START_NOT_STICKY;
        }
        // Foreground first (5s rule). API34+ target35 REQUIRES the type
        // argument when manifest declares foregroundServiceType, else
        // MissingForegroundServiceTypeException -> never foreground ->
        // process killed in background (vc802 bug, was swallowed).
        try{
            if(Build.VERSION.SDK_INT>=29)
                startForeground(2,notification(),ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            else startForeground(2,notification());
        }catch(Exception e){
            // FGS start denied (OEM/background rule): don't crash-loop,
            // watchdog exact alarm retries from an exempt context.
            McpDiag.log(this,"service","startForeground 被拒 action="+action
                +" "+McpDiag.err(e)+" "+McpDiag.statusSnapshot(this));
            McpBootReceiver.scheduleWatchdog(this,60000L);
            stopSelf();return START_NOT_STICKY;
        }
        acquireWakeLock();
        boolean up;
        try{
            up=ensureServer();
        }finally{
            // Short hold: FGS + watchdog + job carry liveness now.
            releaseWakeLock();
        }
        McpDiag.log(this,"service","onStartCommand action="+action
            +" flags="+flags+" serverUp="+up
            +" "+McpDiag.statusSnapshot(this));
        // Port still held by dying process etc: retry in 30s.
        McpBootReceiver.scheduleWatchdog(this,up?McpBootReceiver.WATCHDOG_MS:30000L);
        return START_STICKY;
    }
    private boolean ensureServer(){
        try{
            AppState st=AppState.get(this); // ctor auto-starts if mcpOn
            if(!st.mcpServer.running){
                st.mcpServer.start(18765);
                McpDiag.log(this,"service","ensureServer 已拉起 running="
                    +st.mcpServer.running+" port="+st.mcpServer.port);
                return st.mcpServer.running;
            }
            // Running flag + notification are not proof: probe on a
            // side thread (network on main thread is banned) and
            // restart a wedged listener so background clients stop
            // hanging at "connecting".
            Thread t=new Thread(()->{
                acquireWakeLock();
                try{
                    boolean healthy=st.mcpServer.probeHealthy();
                    boolean on=getSharedPreferences("yucapture",MODE_PRIVATE)
                        .getBoolean("mcpOn",false);
                    if(!healthy&&on){
                        McpDiag.log(this,"service","探活失败（监听假活），重启 MCP");
                        try{
                            st.mcpServer.restart(18765);
                            McpDiag.log(this,"service","探活重启完成 running="
                                +st.mcpServer.running);
                        }catch(Exception e){
                            McpDiag.log(this,"service","探活重启失败 "
                                +McpDiag.err(e)+"，30s 后看门狗重试");
                            McpBootReceiver.scheduleWatchdog(this,30000L);
                        }
                    }
                }catch(Exception e){
                    McpDiag.log(this,"service","探活异常 "+McpDiag.err(e));
                }finally{
                    releaseWakeLock();
                }
            },"yc-mcp-probe");t.setDaemon(true);t.start();
            return true;
        }catch(Exception e){
            McpDiag.log(this,"service","ensureServer 失败 "+McpDiag.err(e)
                +"，30s 后看门狗重试");
            return false; // watchdog retries in 30s (see onStartCommand)
        }
    }
    @Override public void onTaskRemoved(Intent rootIntent){
        // User swiped the app away: keep MCP alive / revive shortly.
        try{
            boolean on=getSharedPreferences("yucapture",MODE_PRIVATE)
                .getBoolean("mcpOn",false);
            McpDiag.log(this,"service","onTaskRemoved（划掉最近任务）mcpOn="+on);
            if(on){
                McpBootReceiver.scheduleWatchdog(this,3000L);
                boolean accepted=start(this);
                McpDiag.log(this,"service","划掉后补拉 accepted="+accepted);
            }
        }catch(Exception e){
            McpDiag.log(this,"service","onTaskRemoved 异常 "+McpDiag.err(e));
        }
        super.onTaskRemoved(rootIntent);
    }
    private Notification notification(){
        String ch="mcp";
        NotificationManager nm=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=26&&nm!=null){
            // vc858: IMPORTANCE_LOW channels are hidden/demoted by
            // HyperOS and the FGS gets frozen with battFree=0 (real
            // device log 2026-12-27: serverUp=true in foreground,
            // silent death in background, no onDestroy). DEFAULT
            // importance, silent, keeps the FGS visibly foreground.
            NotificationChannel nc=new NotificationChannel(ch,"MCP状态",NotificationManager.IMPORTANCE_DEFAULT);
            nc.setSound(null,null);nc.enableVibration(false);
            nc.setShowBadge(false);
            nm.createNotificationChannel(nc);
        }
        PendingIntent open=PendingIntent.getActivity(this,10,
            new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop=PendingIntent.getService(this,11,
            new Intent(this,McpService.class).setAction(ACTION_STOP),PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b=Build.VERSION.SDK_INT>=26
            ?new Notification.Builder(this,ch):new Notification.Builder(this);
        return b.setContentTitle("YuCapture MCP 运行中")
            .setContentText("端口 18765 · 开机自启+前台保活，点开管理")
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentIntent(open)
            .addAction(new Notification.Action.Builder(null,"停止MCP",stop).build())
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PUBLIC).build();
    }
    /** @return true if the start request was accepted by the system. */
    public static boolean start(Context ctx){
        try{
            Intent i=new Intent(ctx,McpService.class).setAction(ACTION_START);
            if(Build.VERSION.SDK_INT>=26)ctx.startForegroundService(i);else ctx.startService(i);
            return true;
        }catch(Exception e){
            // Background FGS start may be denied on some OEM builds;
            // watchdog exact alarm is the exempt fallback path.
            McpDiag.log(ctx,"service","startForegroundService 被拒 "
                +McpDiag.err(e)+"，3s 后看门狗重试 "
                +McpDiag.statusSnapshot(ctx));
            try{McpBootReceiver.scheduleWatchdog(ctx,3000L);}
            catch(Exception e2){
                McpDiag.log(ctx,"service","被拒后排看门狗也失败 "
                    +McpDiag.err(e2));
            }
            return false;
        }
    }
    public static void stop(Context ctx){
        try{ctx.stopService(new Intent(ctx,McpService.class));}
        catch(Exception e){
            McpDiag.log(ctx,"service","stopService 异常 "+McpDiag.err(e));
        }
    }
}
