package com.yuez.yucapture;
import android.app.*;
import android.content.Intent;
import android.os.*;
/** MCP keep-alive foreground service: status notification visible,
 *  stop action stops MCP. Started/stopped with McpServer. */
public final class McpService extends Service {
    public static final String ACTION_START="com.yuez.yucapture.MCP_START";
    public static final String ACTION_STOP="com.yuez.yucapture.MCP_STOP";
    @Override public IBinder onBind(Intent i){return null;}
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        if(intent!=null&&ACTION_STOP.equals(intent.getAction())){
            try{
                AppState st=AppState.get(this);
                st.prefs().edit().putBoolean("mcpOn",false).apply();
                st.mcpServer.stop();
            }catch(Exception ignored){}
            stopForeground(true);stopSelf();return START_NOT_STICKY;
        }
        startForeground(2,notification());
        return START_STICKY;
    }
    private Notification notification(){
        String ch="mcp";
        NotificationManager nm=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=26&&nm!=null){
            nm.createNotificationChannel(new NotificationChannel(ch,"MCP状态",NotificationManager.IMPORTANCE_LOW));
        }
        PendingIntent open=PendingIntent.getActivity(this,10,
            new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop=PendingIntent.getService(this,11,
            new Intent(this,McpService.class).setAction(ACTION_STOP),PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b=Build.VERSION.SDK_INT>=26
            ?new Notification.Builder(this,ch):new Notification.Builder(this);
        return b.setContentTitle("YuCapture MCP 运行中")
            .setContentText("端口 18765 · 前台保活中，点开管理")
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentIntent(open)
            .addAction(new Notification.Action.Builder(null,"停止MCP",stop).build())
            .setOngoing(true).build();
    }
    public static void start(android.content.Context ctx){
        try{
            Intent i=new Intent(ctx,McpService.class).setAction(ACTION_START);
            if(Build.VERSION.SDK_INT>=26)ctx.startForegroundService(i);else ctx.startService(i);
        }catch(Exception ignored){}
    }
    public static void stop(android.content.Context ctx){
        try{ctx.stopService(new Intent(ctx,McpService.class));}catch(Exception ignored){}
    }
}
