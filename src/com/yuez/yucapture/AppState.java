
package com.yuez.yucapture;
import android.content.*;
import com.yuez.yucapture.core.*;
import java.io.File;
import java.util.*;
import java.util.concurrent.*;
/** Process-wide state: store, CA, proxy, persisted settings. */
public final class AppState {
    private static AppState inst;
    public final Context ctx;
    public final Store store=new Store();
    public final Ca ca;
    public final Proxy proxy;
    public volatile boolean capturing=false;
    public volatile Sender.Protector vpnProtector=null;
    public volatile String mode="VPN"; // VPN / 代理
    public volatile long captureStart=0;
    public final File historyDir;
    /** Process-wide MCP server: survives page/activity recreation so a
     *  running server can always be seen and stopped from the MCP page. */
    public final McpServer mcpServer;
    public String themeMode="深色";
    public volatile byte[] serverCertP12=null; public volatile char[] serverCertPassword=null; // 跟随系统/浅色/深色

    private AppState(Context c){
        ctx=c.getApplicationContext();
        store.secretCodec=new Store.SecretCodec(){
            public String encrypt(String plain){return encryptSecret(plain);}
            public String decrypt(String stored){return decryptSecretValue(stored);}
        };
        ca=new Ca(new File(ctx.getFilesDir(),"ca"));
        proxy=new Proxy(store,ca);
        historyDir=new File(ctx.getFilesDir(),"history");
        loadSettings();
        // One-time migration (2026-12-27): MCP token used to be
        // auto-generated and mandatory. Default is now no-token direct
        // connect, so clear the old auto token once; a token set after
        // this migration is the user's explicit choice and is kept.
        try{
            if(!prefs().getBoolean("mcpNoTokenDefaultV1",false)){
                store.settings.mcpToken="";
                store.settings.mcpLan=false; // was LAN+old auto token: do not silently expose no-auth MCP on LAN after migration
                prefs().edit().putBoolean("mcpNoTokenDefaultV1",true).apply();
                saveSettings();
            }
        }catch(Exception ignored){}
        store.rules.load(historyDir);
        store.rules.breakpointsOn=prefs().getBoolean("bpOn",true);
        loadSslCerts();
        mcpServer=new McpServer(this);
        // MCP 重启恢复:上次开启且未手动关闭则自动拉起(仍受 API服务/局域网令牌门控)
        try{
            if(prefs().getBoolean("mcpOn",false)){
                mcpServer.start(18765);
                McpDiag.log(ctx,"app","进程创建自动拉起 MCP running="
                    +mcpServer.running+" port="+mcpServer.port);
            }
        }catch(Exception e){
            // vc857: was swallowed; a failed auto-start with no log
            // read as "background MCP just doesn't connect".
            McpDiag.log(ctx,"app","进程创建自动拉起 MCP 失败 "
                +McpDiag.err(e)+"，30s 后看门狗重试");
            try{McpBootReceiver.scheduleWatchdog(ctx,30000L);}
            catch(Exception ignored){}
        }
    }
    public static synchronized AppState get(Context c){
        if(inst==null)inst=new AppState(c);
        return inst;
    }
    /** Capped file read: a corrupt/huge cert file must not OOM startup. */
    static byte[] readFileCapped(java.io.File f,int cap) throws java.io.IOException {
        try(java.io.InputStream in=new java.io.FileInputStream(f)){
            java.io.ByteArrayOutputStream o=new java.io.ByteArrayOutputStream();
            byte[] buf=new byte[8192];int r;
            while((r=in.read(buf))!=-1){
                if(r>cap-o.size())throw new java.io.IOException("file too large: "+f.getName());
                o.write(buf,0,r);
            }
            return o.toByteArray();
        }
    }
    /** SSL证书: client p12 + extra trust CA from app-private files (set via cert page). */
    public void loadSslCerts(){
        // Each cert loads independently: one corrupt file must not
        // cascade-clear the others.
        try{
            java.io.File p12=new java.io.File(ctx.getFilesDir(),"ssl-client.p12");
            if(p12.exists()){
                proxy.clientCertP12=readFileCapped(p12,1024*1024);
                proxy.clientCertPassword=decryptSecret(prefs().getString("sslClientPass","")).toCharArray();
            }else{proxy.clientCertP12=null;proxy.clientCertPassword=null;}
        }catch(Exception e){store.log("客户端证书加载失败");proxy.clientCertP12=null;proxy.clientCertPassword=null;}
        try{
            java.io.File sp12=new java.io.File(ctx.getFilesDir(),"ssl-server.p12");
            if(sp12.exists()){
                serverCertP12=readFileCapped(sp12,1024*1024);
                serverCertPassword=decryptSecretKey(prefs().getString("sslServerPass",""),"sslServerPass").toCharArray();
            }else{serverCertP12=null;serverCertPassword=null;}
        }catch(Exception e){store.log("服务端证书加载失败");serverCertP12=null;serverCertPassword=null;}
        try{
            java.io.File crt=new java.io.File(ctx.getFilesDir(),"ssl-trust.crt");
            if(crt.exists()){
                try(java.io.InputStream in=new java.io.FileInputStream(crt)){
                    proxy.extraTrustCert=(java.security.cert.X509Certificate)
                        java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
                }
            }else proxy.extraTrustCert=null;
        }catch(Exception e){store.log("信任CA加载失败");proxy.extraTrustCert=null;}
        proxy.invalidateUpstreamFactory();
    }
    // Client-cert password at rest: AES-GCM with an AndroidKeyStore key.
    // Legacy plaintext values are read once and re-saved encrypted.
    public String encryptSecret(String plain){
        try{
            javax.crypto.Cipher c=javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            c.init(javax.crypto.Cipher.ENCRYPT_MODE,secretKey());
            byte[] iv=c.getIV();
            byte[] ct=c.doFinal(plain.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return "enc1:"+java.util.Base64.getEncoder().encodeToString(iv)
                +":"+java.util.Base64.getEncoder().encodeToString(ct);
        }catch(Exception e){store.log("密钥加密失败,未保存明文");return null;}
    }
    /** Decrypt an enc1: value without any SharedPreferences migration.
     *  Returns empty on failure so callers never receive ciphertext as a
     *  credential; the on-disk value remains untouched. */
    public String decryptSecretValue(String stored){
        if(stored==null||stored.isEmpty())return "";
        if(!stored.startsWith("enc1:"))return stored;
        try{
            String[] parts=stored.split(":",3);
            if(parts.length!=3)return "";
            javax.crypto.Cipher c=javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            c.init(javax.crypto.Cipher.DECRYPT_MODE,secretKey(),
                new javax.crypto.spec.GCMParameterSpec(128,
                    java.util.Base64.getDecoder().decode(parts[1])));
            return new String(c.doFinal(java.util.Base64.getDecoder().decode(parts[2])),
                java.nio.charset.StandardCharsets.UTF_8);
        }catch(Exception e){store.log("集合授权解密失败,保留原密文");return "";}
    }
    public String decryptSecret(String stored){return decryptSecretKey(stored,"sslClientPass");}
    public String decryptSecretKey(String stored,String prefKey){
        if(stored==null||stored.isEmpty())return "";
        if(!stored.startsWith("enc1:")){
            // migrate legacy plaintext (only if encryption succeeds)
            String enc=encryptSecret(stored);
            if(enc!=null)prefs().edit().putString(prefKey,enc).apply();
            return stored;
        }
        try{
            String[] parts=stored.split(":",3);
            javax.crypto.Cipher c=javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            c.init(javax.crypto.Cipher.DECRYPT_MODE,secretKey(),
                new javax.crypto.spec.GCMParameterSpec(128,
                    java.util.Base64.getDecoder().decode(parts[1])));
            return new String(c.doFinal(java.util.Base64.getDecoder().decode(parts[2])),
                java.nio.charset.StandardCharsets.UTF_8);
        }catch(Exception e){
            // Decrypt failure must not look like "no token set": remember
            // the key so saveSettings keeps the stored ciphertext.
            decryptFailed.add(prefKey);
            store.log("令牌解密失败,保留原密文: "+prefKey);
            return "";
        }
    }
    final java.util.Set<String> decryptFailed=
            java.util.Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<>());
    private javax.crypto.SecretKey secretKey() throws Exception {
        java.security.KeyStore ks=java.security.KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if(ks.containsAlias("yucapture-secret"))
            return ((java.security.KeyStore.SecretKeyEntry)ks.getEntry("yucapture-secret",null)).getSecretKey();
        javax.crypto.KeyGenerator kg=javax.crypto.KeyGenerator.getInstance(
            android.security.keystore.KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        kg.init(new android.security.keystore.KeyGenParameterSpec.Builder(
            "yucapture-secret",
            android.security.keystore.KeyProperties.PURPOSE_ENCRYPT
                |android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
            .build());
        return kg.generateKey();
    }
    public void ensureCa(){
        try{ca.loadOrCreate();}catch(Exception e){throw new RuntimeException(e);}
    }
    public SharedPreferences prefs(){return ctx.getSharedPreferences("yucapture",Context.MODE_PRIVATE);}
    public void loadSettings(){
        SharedPreferences p=prefs();
        Store.Settings s=store.settings;
        s.proxyPort=p.getInt("port",9000);
        s.decrypt=p.getBoolean("decrypt",true);
        s.blockQuic=p.getBoolean("blockQuic",true);
        s.groupByDomain=p.getBoolean("group",false);
        s.sslProfile=p.getString("sslProfile","全部拦截");
        s.sslAllow=new CopyOnWriteArrayList<>();
        for(String x:p.getString("sslAllow","*").split("\n"))if(!x.trim().isEmpty())s.sslAllow.add(x.trim());
        s.sslBypass=new CopyOnWriteArrayList<>();
        String bp=p.getString("sslBypass","");
        if(!bp.isEmpty())s.sslBypass.addAll(Arrays.asList(bp.split("\n")));
        s.neverRecord=new CopyOnWriteArrayList<>();
        String nr=p.getString("neverRecord","");
        if(!nr.isEmpty())s.neverRecord.addAll(Arrays.asList(nr.split("\n")));
        s.captureAllApps=p.getBoolean("allApps",true);s.appsExcludeMode=p.getBoolean("appsExclude",false);
        s.selectedApps=Collections.newSetFromMap(new ConcurrentHashMap<>());
        s.selectedApps.addAll(p.getStringSet("apps",new HashSet<>()));
        s.sortField=p.getString("sortField","ID");
        s.sortReverse=p.getBoolean("sortReverse",true);
        s.highlightOn=p.getBoolean("highlightOn",false);
        for(String c:s.highlight.keySet()){
            String v=p.getString("hl_"+c,"||");
            String[] parts=decodeFields(v,"\\|");
            if(parts!=null&&parts.length==3)s.highlight.put(c,parts);
        }
        s.upstreamOn=p.getBoolean("upOn",false);s.upstreamType=p.getString("upType","SOCKS5");
        s.upstreamHost=p.getString("upHost","");s.upstreamPort=p.getInt("upPort",1080);
        s.upstreamUser=p.getString("upUser","");s.upstreamPass=decryptSecretKey(p.getString("upPass",""),"upPass");
        s.accessOn=p.getBoolean("accOn",false);s.accessToken=decryptSecretKey(p.getString("accToken",""),"accToken");
        s.accessAllow=p.getString("accAllow","");
        s.reportOn=p.getBoolean("repOn",false);s.reportUrl=p.getString("repUrl","");
        s.reverseOn=p.getBoolean("revOn",false);s.reverseRules=p.getString("revRules","");
        s.displayScale=p.getFloat("scale",1.0f);s.autoCapture=p.getBoolean("autoCap",false);
        s.localOnly=p.getBoolean("localOnly",false);s.maskData=p.getBoolean("maskData",true);
        s.previewCompact=p.getBoolean("previewCompact",false);
        s.accentName=p.getString("accentName","橙色");
        s.tableMode=p.getBoolean("tableMode",true);
        s.debugLogOn=p.getBoolean("debugLogOn",false);
        s.swipeDelete=p.getBoolean("swipeDelete",true);s.codeColor=p.getBoolean("codeColor",true);s.urlHint=p.getBoolean("urlHint",true);s.pipOn=p.getBoolean("pipOn",true);if(!p.getBoolean("pipV2",false)){s.pipOn=true;p.edit().putBoolean("pipV2",true).putBoolean("pipOn",true).apply();}s.rawMode=p.getBoolean("rawMode",false);s.hiddenDetailTabs=p.getString("hiddenDetailTabs","");s.maxRecords=p.getInt("maxRecords",5000);
        s.mcpToken=decryptSecretKey(p.getString("mcpToken",""),"mcpToken");s.mcpLan=p.getBoolean("mcpLan",false);
        s.historyCacheDays=p.getInt("histCacheDays",30);s.hostsText=p.getString("hostsText","");s.mcpHttps=p.getBoolean("mcpHttps",false);s.mcpDisabledTools=p.getString("mcpDisabledTools","");
        s.blockOn=p.getBoolean("blkOn",false);s.blockCss=p.getBoolean("blkCss",false);s.blockJs=p.getBoolean("blkJs",false);s.blockImage=p.getBoolean("blkImage",false);s.blockFont=p.getBoolean("blkFont",false);s.blockMedia=p.getBoolean("blkMedia",false);s.blockDomains=p.getString("blkDomains","");s.blockExts=p.getString("blkExts","");s.blockMode=p.getString("blkMode","403");
        s.apiFolders=new CopyOnWriteArrayList<>();String af=p.getString("apiFolders","");
        if(!af.isEmpty())for(String x:af.split("\n")){String t=x.replace("\r","").trim();if(!t.isEmpty())s.apiFolders.add(t);}
        s.sslProfiles.clear();
        String sp=p.getString("sslProfiles","");
        if(!sp.isEmpty())for(String line:sp.split("\n")){
            String[] parts=decodeFields(line,"\t");
            if(parts!=null&&parts.length==3)s.sslProfiles.put(parts[0],new String[]{parts[1],parts[2]});
        }
        themeMode=p.getString("theme","深色");
        mode=p.getString("mode","VPN");
    }
    private final java.util.concurrent.ConcurrentHashMap<String,String> secretCache=
            new java.util.concurrent.ConcurrentHashMap<>();
    /** Reset: drop in-memory plaintext secret keys and decrypt-failure
     *  marks so a reset really forgets credentials. */
    public void clearSecretCache(){ secretCache.clear(); decryptFailed.clear(); }
    public void saveSettings(){
        Store.Settings s=store.settings;
        SharedPreferences.Editor e=prefs().edit();
        e.putInt("port",s.proxyPort).putBoolean("decrypt",s.decrypt).putBoolean("blockQuic",s.blockQuic)
         .putBoolean("group",s.groupByDomain).putString("sslProfile",s.sslProfile)
         .putString("sslAllow",join(s.sslAllow)).putString("sslBypass",join(s.sslBypass))
         .putString("neverRecord",join(s.neverRecord))
         .putBoolean("allApps",s.captureAllApps).putBoolean("appsExclude",s.appsExcludeMode).putStringSet("apps",new HashSet<>(s.selectedApps))
         .putString("sortField",s.sortField).putBoolean("sortReverse",s.sortReverse)
         .putBoolean("highlightOn",s.highlightOn)
         .putBoolean("upOn",s.upstreamOn).putString("upType",s.upstreamType)
         .putString("upHost",s.upstreamHost).putInt("upPort",s.upstreamPort).putString("upUser",s.upstreamUser)
         .putBoolean("accOn",s.accessOn)
         .putString("accAllow",s.accessAllow)
         .putBoolean("repOn",s.reportOn).putString("repUrl",s.reportUrl)
         .putBoolean("revOn",s.reverseOn).putString("revRules",s.reverseRules)
         .putFloat("scale",s.displayScale).putBoolean("autoCap",s.autoCapture)
         .putBoolean("localOnly",s.localOnly).putBoolean("maskData",s.maskData)
         .putBoolean("previewCompact",s.previewCompact).putString("accentName",s.accentName)
         .putBoolean("tableMode",s.tableMode).putBoolean("debugLogOn",s.debugLogOn)
         .putBoolean("swipeDelete",s.swipeDelete).putBoolean("codeColor",s.codeColor).putBoolean("urlHint",s.urlHint).putBoolean("pipOn",s.pipOn).putBoolean("rawMode",s.rawMode).putString("hiddenDetailTabs",s.hiddenDetailTabs).putInt("maxRecords",s.maxRecords)
         .putBoolean("mcpLan",s.mcpLan)
         .putInt("histCacheDays",s.historyCacheDays).putBoolean("mcpHttps",s.mcpHttps).putString("mcpDisabledTools",s.mcpDisabledTools==null?"":s.mcpDisabledTools)
         .putString("apiFolders",join(s.apiFolders))
         .putString("sslProfiles",sslProfilesText(s))
         .putString("theme",themeMode).putString("mode",mode)
         .putString("hostsText",s.hostsText==null?"":s.hostsText)
         .putBoolean("blkOn",s.blockOn).putBoolean("blkCss",s.blockCss).putBoolean("blkJs",s.blockJs).putBoolean("blkImage",s.blockImage).putBoolean("blkFont",s.blockFont).putBoolean("blkMedia",s.blockMedia).putString("blkDomains",s.blockDomains==null?"":s.blockDomains).putString("blkExts",s.blockExts==null?"":s.blockExts).putString("blkMode",s.blockMode==null?"403":s.blockMode);
        // Secrets: encryption failure keeps the previously stored value
        // instead of silently wiping the credential.
        String[][] secrets={{"accToken",s.accessToken},{"mcpToken",s.mcpToken},{"upPass",s.upstreamPass}};
        for(String[] sec:secrets){
            if(sec[1]==null||sec[1].isEmpty()){
                if(!decryptFailed.contains(sec[0]))e.putString(sec[0],"");
            }else{
                decryptFailed.remove(sec[0]);
                // cache: unchanged token reuses ciphertext, no KeyStore
                // AES-GCM on every settings save / keystroke
                if(secretCache.size()>8)secretCache.clear(); // keys hold plaintext
                String enc=secretCache.get(sec[0]+"\0"+sec[1]);
                if(enc==null){
                    enc=encryptSecret(sec[1]);
                    if(enc!=null)secretCache.put(sec[0]+"\0"+sec[1],enc);
                }
                if(enc!=null)e.putString(sec[0],enc);
            }
        }
        for(Map.Entry<String,String[]> en:s.highlight.entrySet())
            e.putString("hl_"+en.getKey(),encodeFields(en.getValue()));
        e.apply();
    }
    static String sslProfilesText(Store.Settings s){
        StringBuilder sb=new StringBuilder();
        List<Map.Entry<String,String[]>> snap;
        synchronized(s.sslProfiles){snap=new ArrayList<>(s.sslProfiles.entrySet());}
        for(Map.Entry<String,String[]> en:snap){
            if(sb.length()>0)sb.append('\n');
            sb.append(encodeFields(new String[]{en.getKey(),en.getValue()[0],en.getValue()[1]}));
        }
        return sb.toString();
    }
    // Fields are base64-encoded so names/values may contain | \t \n safely.
    static String encodeFields(String[] fields){
        StringBuilder sb=new StringBuilder("b64:");
        for(int i=0;i<fields.length;i++){
            if(i>0)sb.append('|');
            sb.append(java.util.Base64.getEncoder().encodeToString(
                (fields[i]==null?"":fields[i]).getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        }
        return sb.toString();
    }
    static String[] decodeFields(String v,String legacySep){
        if(v==null)return null;
        if(v.startsWith("b64:")){
            String[] raw=v.substring(4).split("\\|",-1);
            String[] out=new String[raw.length];
            try{
                for(int i=0;i<raw.length;i++)
                    out[i]=new String(java.util.Base64.getDecoder().decode(raw[i]),
                        java.nio.charset.StandardCharsets.UTF_8);
            }catch(Exception e){return null;}
            return out;
        }
        return v.split(legacySep,-1);
    }
    static String join(List<String> l){
        if(l==null)return "";
        StringBuilder s=new StringBuilder();
        for(String x:new ArrayList<>(l)){
            if(x==null)continue; // never persist the literal "null"
            if(s.length()>0)s.append('\n');
            s.append(x);
        }
        return s.toString();
    }
    public long historyBytes(){
        long n=0;File[] fs=historyDir.listFiles();
        if(fs!=null)for(File f:fs)n+=f.length();
        return n;
    }
}
