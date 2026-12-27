
package com.yuez.yucapture;
import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.net.*;
import android.os.*;
import com.yuez.yucapture.core.*;
import java.net.*;
import java.util.*;
/** Foreground service: VPN capture (TUN+engine) or LAN proxy-only mode. */
public final class CaptureService extends VpnService {
    public static final String ACTION_START="com.yuez.yucapture.START";
    public static final String ACTION_STOP="com.yuez.yucapture.STOP";
    public static final String ACTION_REFRESH="com.yuez.yucapture.REFRESH";
    private ParcelFileDescriptor tun;
    private final java.util.concurrent.ConcurrentHashMap<Integer,String[]> uidAppCache=
        new java.util.concurrent.ConcurrentHashMap<>();
    private TunEngine engine;
    private AppState state;

    @Override public void onCreate(){
        super.onCreate();
        state=AppState.get(this);
        state.ensureCa();
        state.proxy.setProtector(sock->{protect(sock);return true;}); // self is excluded from VPN in every Builder config; protect() returns false then, socket already bypasses TUN
        state.proxy.setProtectorUdp(sock->{protect(sock);return true;});
        state.vpnProtector=sock->{protect(sock);return true;};
    }
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        if(intent!=null&&ACTION_STOP.equals(intent.getAction())){stopCapture();return START_NOT_STICKY;}
        if(intent!=null&&ACTION_REFRESH.equals(intent.getAction())){
            if(state.capturing)updateNotification();
            else stopSelf(); // raced with stop: don't linger non-foreground
            return START_STICKY;
        }
        startCapture();
        return START_STICKY;
    }
    private void startCapture(){
        if(state.capturing)return;
        try{
            if(Build.VERSION.SDK_INT>=29)startForeground(1,notification("正在启动…"),ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);else startForeground(1,notification("正在启动…"));
        }catch(Exception e){
            try{state.store.log("前台服务启动被系统拒绝: "+e);}catch(Exception ignored){}
            stopSelf();return;
        }
        try{
            // LAN bind only in proxy mode; VPN mode stays loopback-only
            // (localOnly setting can still force loopback in proxy mode).
            boolean lanProxy = !"VPN".equals(state.mode)
                    && !state.store.settings.localOnly;
            int wantPort=state.store.settings.proxyPort;
            // Session first: traffic arriving during startup must carry
            // the new session id, not the previous one.
            state.store.beginSession();
            state.proxy.start(wantPort, lanProxy);
            if(state.proxy.boundPort>0&&state.proxy.boundPort!=wantPort){
                // Runtime port only; do not rewrite the user's setting.
                state.store.log("端口 "+wantPort+" 被占用，本次自动切换到 "+state.proxy.boundPort);
            }
            if("VPN".equals(state.mode)){
                Builder b=new Builder();
                b.setSession("YuCapture");
                b.setMtu(1500);
                b.addAddress("10.7.0.2",24);
                b.addRoute("0.0.0.0",0);
                try{b.addAddress("fd07::2",64);b.addRoute("::",0);}catch(Exception ignored){}
                for(String dns:systemDns()){try{b.addDnsServer(dns);}catch(Exception ignored){}}
                Store.Settings s=state.store.settings;
                if(s.appsExcludeMode){
                    try{b.addDisallowedApplication(getPackageName());}catch(Exception ignored){}
                    for(String pkg:new java.util.ArrayList<>(s.selectedApps)){
                        if(!pkg.equals(getPackageName()))try{b.addDisallowedApplication(pkg);}catch(Exception ignored){}
                    }
                }else if(!s.captureAllApps){
                    if(s.selectedApps.isEmpty()){
                        // selected-none means capture nothing (only self, excluded from proxy)
                        try{b.addAllowedApplication(getPackageName());}catch(Exception ignored){}
                    }else{
                        int added=0;
                        for(String pkg:new java.util.ArrayList<>(s.selectedApps)){
                            try{b.addAllowedApplication(pkg);added++;}catch(Exception ignored){}
                        }
                        if(added==0){
                            // All selected apps are gone: Builder default would
                            // capture EVERY app — the opposite of the setting.
                            // Allow only ourselves (captures nothing) instead.
                            try{b.addAllowedApplication(getPackageName());}catch(Exception ignored){}
                            state.store.log("选中的应用均已失效，本次不抓任何应用");
                        }
                    }
                }else{
                    try{b.addDisallowedApplication(getPackageName());}catch(Exception ignored){}
                }
                tun=b.establish();
                if(tun==null)throw new IllegalStateException("VPN 建立失败（可能有其他 VPN 正在运行）");
                engine=new TunEngine(tun,state.proxy,this,this::resolveApp);
                engine.start();
            }
            uidAppCache.clear();
            state.capturing=true;
            state.captureStart=System.currentTimeMillis();
            startPeriodicSave();
            updateNotification();
            state.store.notifyChanged();
        }catch(Exception e){
            state.capturing=false;
            cleanup();
            NotificationManager nm=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
            nm.notify(3,notification("启动失败："+friendlyError(e)));
            state.store.notifyChanged();
            stopSelf();
        }
    }
    static String friendlyError(Exception e){
        String m=e.getMessage()==null?"":e.getMessage();
        if(e instanceof java.net.BindException||m.contains("EADDRINUSE")||m.contains("Address already in use"))
            return "代理端口被占用，请在设置里换一个端口后重试";
        if(m.contains("VPN"))return m;
        if(e instanceof java.net.SocketException)return "网络连接异常，请检查网络后重试";
        return m.isEmpty()?"未知错误，请重试":m;
    }
    private volatile Thread saveThread;
    private volatile long captureGen=0;
    private void startPeriodicSave(){
        final long gen=++captureGen;
        Thread old=saveThread; if(old!=null)old.interrupt();
        Thread t=new Thread(()->{
            while(state.capturing&&captureGen==gen){
                try{Thread.sleep(60000);}catch(InterruptedException e){return;}
                if(state.capturing&&captureGen==gen)
                    state.store.sessionSaver(state.historyDir).run();
            }
        },"yc-periodic-save");
        t.setDaemon(true);saveThread=t;t.start();
    }
    public void stopCapture(){
        boolean was=state.capturing;
        captureGen++; // kill periodic saver of this session
        Thread st=saveThread; if(st!=null)st.interrupt();
        state.capturing=false;
        state.store.recordPaused=false;
        cleanup(); // stop traffic first so in-flight records settle
        if(was){
            // Shallow snapshot only on this (main) thread; deep copy +
            // disk IO in the saver thread.
            Runnable save=state.store.asyncSessionSaver(state.historyDir,
                state.store.currentSessionId,new ArrayList<>(state.store.records));
            new Thread(save,"yc-save").start();
        }
        state.store.notifyChanged();
        stopForeground(true);
        stopSelf();
    }
    private void cleanup(){
        try{if(engine!=null)engine.stop();}catch(Exception ignored){}
        engine=null;
        try{if(tun!=null)tun.close();}catch(Exception ignored){}
        tun=null;
        try{state.proxy.stop();}catch(Exception ignored){}
    }
    @Override public void onRevoke(){stopCapture();}
    @Override public void onDestroy(){
        boolean was=state.capturing;
        captureGen++;
        Thread st=saveThread; if(st!=null)st.interrupt();
        cleanup();state.capturing=false;state.vpnProtector=null;
        if(was){
            new Thread(state.store.asyncSessionSaver(state.historyDir,
                state.store.currentSessionId,new ArrayList<>(state.store.records)),
                "yc-save-destroy").start();
            state.store.notifyChanged();
        }
        // Drop protector closures so a dead service is not retained by Proxy.
        try{state.proxy.setProtector(null);state.proxy.setProtectorUdp(null);}catch(Exception ignored){}
        super.onDestroy();}
    private List<String> systemDns(){
        List<String> out=new ArrayList<>();
        try{
            ConnectivityManager cm=(ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
            Network n=cm.getActiveNetwork();
            if(n!=null){
                LinkProperties lp=cm.getLinkProperties(n);
                if(lp!=null)for(InetAddress a:lp.getDnsServers())out.add(a.getHostAddress());
            }
        }catch(Exception ignored){}
        if(out.isEmpty())out.add("223.5.5.5");
        return out;
    }
    /** Only-capture mode with exactly one selected app: the VPN builder
     *  guarantees every TUN packet belongs to that app, so attribution
     *  is exact even when uid lookup hides it (KernelSU). */
    private String[] singleSelectedApp(){
        try{
            Store.Settings s=state.store.settings;
            if(s.appsExcludeMode||s.captureAllApps||s.selectedApps.size()!=1)return null;
            String pkg=s.selectedApps.iterator().next();
            PackageManager pm=getPackageManager();
            try{
                ApplicationInfo ai=pm.getApplicationInfo(pkg,0);
                return new String[]{String.valueOf(pm.getApplicationLabel(ai)),pkg};
            }catch(Exception ignored){}
            Intent li=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
            for(android.content.pm.ResolveInfo ri:pm.queryIntentActivities(li,0)){
                if(ri.activityInfo!=null&&pkg.equals(ri.activityInfo.packageName)
                        &&ri.activityInfo.applicationInfo!=null)
                    return new String[]{String.valueOf(pm.getApplicationLabel(ri.activityInfo.applicationInfo)),pkg};
            }
            return new String[]{pkg,pkg};
        }catch(Exception e){return null;}
    }
    private volatile long lastResolveLogAt=0;
    private void resolveLog(String msg){
        // Per-connection failures must not flood the debug log.
        long now=System.currentTimeMillis();
        if(now-lastResolveLogAt<10000)return;
        lastResolveLogAt=now;state.store.log(msg);
    }
    private String[] resolveApp(int protocol,String srcIp,int srcPort,String dstIp,int dstPort){
        try{
            ConnectivityManager cm=(ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
            int uid=cm.getConnectionOwnerUid(protocol,
                    new InetSocketAddress(InetAddress.getByName(srcIp),srcPort),
                    new InetSocketAddress(InetAddress.getByName(dstIp),dstPort));
            if(uid>0){
                String[] cached=uidAppCache.get(uid);
                if(cached!=null)return cached;
                PackageManager pm=getPackageManager();
                String[] pkgs=pm.getPackagesForUid(uid);
                if(pkgs!=null&&pkgs.length>0){
                    ApplicationInfo ai=pm.getApplicationInfo(pkgs[0],0);
                    String[] hit=new String[]{String.valueOf(pm.getApplicationLabel(ai)),pkgs[0]};
                    if(uidAppCache.size()>512)uidAppCache.clear();
                    uidAppCache.put(uid,hit);return hit;
                }
                // Hidden-from-query apps (e.g. KernelSU): getPackagesForUid
                // can return null; fall back to launcher-query uid scan,
                // then getNameForUid, so rows never say 未知应用 for a
                // resolvable uid.
                try{
                    Intent li=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
                    for(android.content.pm.ResolveInfo ri:pm.queryIntentActivities(li,0)){
                        if(ri.activityInfo==null||ri.activityInfo.applicationInfo==null)continue;
                        ApplicationInfo ai=ri.activityInfo.applicationInfo;
                        if(ai.uid==uid){
                            String[] hit=new String[]{String.valueOf(pm.getApplicationLabel(ai)),ai.packageName};
                            if(uidAppCache.size()>512)uidAppCache.clear();
                            uidAppCache.put(uid,hit);return hit;
                        }
                    }
                }catch(Exception ignored){}
                try{
                    String n=pm.getNameForUid(uid);
                    if(n!=null&&!n.isEmpty()){
                        String pkg=n.contains(":")?n.substring(0,n.indexOf(':')):n;
                        try{
                            ApplicationInfo ai=pm.getApplicationInfo(pkg,0);
                            return new String[]{String.valueOf(pm.getApplicationLabel(ai)),pkg};
                        }catch(Exception e){return new String[]{pkg,pkg};}
                    }
                }catch(Exception ignored){}
                resolveLog("应用解析 uid="+uid+" pkgs=null 已走兜底");
                String[] one=singleSelectedApp();
                if(one!=null)return one;
                return new String[]{"UID "+uid,""};
            }
            resolveLog("应用解析 uid="+uid+" 无效");
        }catch(Exception e){resolveLog("应用解析异常 "+e);}
        String[] one=singleSelectedApp();
        if(one!=null)return one;
        return new String[]{"",""};
    }
    private Notification notification(String text){
        String ch="capture";
        NotificationManager nm=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=26){
            NotificationChannel c=new NotificationChannel(ch,"抓包状态",NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(c);
        }
        Intent open=new Intent(this,MainActivity.class);
        PendingIntent pi=PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_IMMUTABLE);
        Intent stop=new Intent(this,CaptureService.class).setAction(ACTION_STOP);
        PendingIntent ps=PendingIntent.getService(this,1,stop,PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b=Build.VERSION.SDK_INT>=26
                ?new Notification.Builder(this,ch):new Notification.Builder(this);
        return b.setContentTitle("YuCapture")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload_done)
                .setContentIntent(pi)
                .addAction(new Notification.Action.Builder(null,"停止抓包",ps).build())
                .setOngoing(true)
                .build();
    }
    private void updateNotification(){
        String text=("VPN".equals(state.mode)?"VPN 抓包中":"代理抓包中")
                +" · 端口 "+(state.proxy.boundPort>0?state.proxy.boundPort:state.store.settings.proxyPort)
                +(state.store.recordPaused?" · 已暂停记录（流量直通转发）"
                        :state.store.settings.decrypt?" · HTTPS 解密开":" · HTTPS 解密关");
        NotificationManager nm=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
        nm.notify(1,notification(text));
    }
}
