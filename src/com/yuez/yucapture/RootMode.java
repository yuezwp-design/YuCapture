
package com.yuez.yucapture;
import android.os.Build;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.*;
/**
 * Root enhanced mode: install our CA into the system trust store so
 * third-party apps (which only trust system CAs) can be decrypted.
 * Android 14+ (APEX conscrypt): copy cacerts to tmpfs and bind-mount over
 * /apex/com.android.conscrypt/cacerts and /system/etc/security/cacerts.
 * Older: remount /system rw and drop the file in.
 * Only ever installs/removes our own CA file (<hash>.0). Pinning still
 * cannot be bypassed. Magisk module export for real devices included.
 */
public final class RootMode {
    private RootMode(){}
    public static boolean kernelSuPresent(){
        return new File("/data/adb/ksud").exists()
            || new File("/data/adb/modules").exists();
    }
    public static boolean moduleInstalled(){
        return new File("/data/adb/modules/yucapture-ca/module.prop").exists();
    }
    /**
     * Real module state via su (app cannot read /data/adb without root).
     * Returns: installed-enabled / installed-disabled / installed-pending-remove /
     * not-installed / no-root:&lt;detail&gt;. Triggers KSU/Magisk grant prompt.
     */
    public static String moduleStateSu(){
        Result r=runSu("echo UID=$(id -u)\n"+"if [ -f /data/adb/modules/yucapture-ca/module.prop ]; then\n"
            +"  if [ -f /data/adb/modules/yucapture-ca/remove ]; then echo STATE_PENDING_REMOVE;\n"
            +"  elif [ -f /data/adb/modules/yucapture-ca/disable ]; then echo STATE_DISABLED;\n"
            +"  else echo STATE_ENABLED; fi\n"
            +"else echo STATE_NOT_INSTALLED; fi");
        String o=r.output==null?"":r.output;
        if(!o.contains("UID=0"))return "no-root:"+o;
        if(o.contains("STATE_ENABLED"))return "installed-enabled";
        if(o.contains("STATE_DISABLED"))return "installed-disabled";
        if(o.contains("STATE_PENDING_REMOVE"))return "installed-pending-remove";
        if(o.contains("STATE_NOT_INSTALLED"))return "not-installed";
        return "no-root:"+o;
    }

    /**
     * Shell snippet: fills $CONFLICTS with ids of OTHER enabled cert modules
     * (overlay cacerts dir, cacerts mount script, or known cert-module id).
     * Disabled / pending-remove modules are ignored. Two cert modules bind-
     * mounting APEX cacerts at once can hang boot at the logo, so install
     * paths block and the boot script yields when a conflict exists.
     */
    public static String conflictScanShell(){
        return "CONFLICTS=\"\"\n"
            +"for base in /data/adb/modules /data/adb/modules_update; do\n"
            +"  [ -d \"$base\" ] || continue\n"
            +"  for d in \"$base\"/*/; do\n"
            +"    [ -d \"$d\" ] || continue\n"
            +"    id=${d%/}; id=${id##*/}\n"
            +"    [ \"$id\" = \"yucapture-ca\" ] && continue\n"
            +"    [ -f \"$d/disable\" ] && continue\n"
            +"    [ -f \"$d/remove\" ] && continue\n"
            +"    hit=\"\"\n"
            +"    ls \"$d\"system/etc/security/cacerts/*.[0-9] >/dev/null 2>&1 && hit=1\n"
            +"    [ -z \"$hit\" ] && grep -qs cacerts \"$d\"post-fs-data.sh \"$d\"service.sh 2>/dev/null && hit=1\n"
            +"    if [ -z \"$hit\" ]; then case \"$id\" in *reqable*|*cacert*|*mitm*|*charles*|*fiddler*|*httpcanary*|*burp*) hit=1;; esac; fi\n"
            +"    [ -n \"$hit\" ] && CONFLICTS=\"$CONFLICTS $id\"\n"
            +"  done\n"
            +"done\n";
    }
    /** Real conflict scan via su. Returns space-separated ids, "none", or "no-root". */
    public static String conflictModulesSu(){
        Result r=runSu("echo UID=$(id -u)\n"+conflictScanShell()+"echo CONFLICTS=$CONFLICTS\n");
        String o=r.output==null?"":r.output;
        if(!o.contains("UID=0"))return "no-root";
        for(String line:o.split("\n")){
            if(line.startsWith("CONFLICTS=")){
                String v=line.substring(10).trim();
                // dedupe modules vs modules_update
                java.util.LinkedHashSet<String> set=new java.util.LinkedHashSet<>();
                for(String t:v.split("\\s+"))if(!t.isEmpty())set.add(t);
                return set.isEmpty()?"none":String.join(" ",set);
            }
        }
        return "no-root";
    }
    /** Write module into /data/adb/modules/yucapture-ca (KSU/Magisk), reboot to apply. */
    public static Result installModule(AppState state){
        try{
            state.ensureCa();
            String name=state.ca.systemCaFileName();
            File tmp=new File(state.ctx.getCacheDir(),name);
            try(FileOutputStream o=new FileOutputStream(tmp)){
                o.write(state.ca.certPem().getBytes(StandardCharsets.UTF_8));
            }
            File scriptF=new File(state.ctx.getCacheDir(),"post-fs-data.sh");
            try(FileOutputStream o=new FileOutputStream(scriptF)){
                o.write(modulePostFsData(name).getBytes(StandardCharsets.UTF_8));
            }
            String mod="/data/adb/modules/yucapture-ca";
            String script="[ \"$(id -u)\" = 0 ] || { echo PREFLIGHT_NO_ROOT; exit 1; }\n"
                +"[ -d /data/adb/modules ] || { echo PREFLIGHT_NO_MODULE_DIR; exit 1; }\n"
                +"SDK=$(getprop ro.build.version.sdk); [ \"$SDK\" -ge 26 ] 2>/dev/null || { echo PREFLIGHT_SDK_TOO_OLD_$SDK; exit 1; }\n"
                +"grep -q 'BEGIN CERTIFICATE' "+tmp.getAbsolutePath()+" || { echo PREFLIGHT_BAD_CERT; exit 1; }\n"
                +"set -e\n"
                +"mkdir -p "+mod+"/system/etc/security/cacerts\n"
                +"cat > "+mod+"/module.prop <<'EOF'\n"
                +"id=yucapture-ca\nname=YuCapture CA\nversion=0.1.0\nversionCode=4\n"
                +"author=YuCapture\ndescription=Install YuCapture root CA into system trust store\nEOF\n"
                // Drop stale CA files from a previous CA generation:
                // they would stay trusted alongside the new one.
                +"for f in "+mod+"/system/etc/security/cacerts/*.[0-9]; do [ -f \"$f\" ] && [ \"${f##*/}\" != \""+name+"\" ] && rm -f \"$f\"; done\n"
                +"cp -f "+tmp.getAbsolutePath()+" "+mod+"/system/etc/security/cacerts/"+name+"\n"
                +"cp -f "+scriptF.getAbsolutePath()+" "+mod+"/post-fs-data.sh\n"
                +"cp -f "+scriptF.getAbsolutePath()+" "+mod+"/service.sh\n"
                +"chmod 755 "+mod+"/post-fs-data.sh "+mod+"/service.sh\n"
                +"chmod 644 "+mod+"/system/etc/security/cacerts/"+name+" "+mod+"/module.prop\n"
                +"rm -f "+mod+"/disable "+mod+"/remove\n"
                +"echo MODULE_INSTALLED "+name;
            Result r=runSu(script);
            r.ok=r.output.contains("MODULE_INSTALLED");
            return r;
        }catch(Exception e){Result r=new Result();r.ok=false;r.output=e.getMessage()==null?e.getClass().getSimpleName():e.getMessage();return r;}
    }
    public static Result removeModule(){
        Result r=runSu("set -e\n"
            +"[ \"$(id -u)\" = 0 ]\n"
            +"touch /data/adb/modules/yucapture-ca/remove 2>/dev/null || true\n"
            +"rm -rf /data/adb/modules/yucapture-ca\n"
            +"[ ! -e /data/adb/modules/yucapture-ca ]\n"
            +"echo MODULE_REMOVED");
        r.ok=r.ok&&r.output.contains("MODULE_REMOVED");
        return r;
    }
/**
     * Coexistence merge script, used as BOTH post-fs-data.sh and service.sh.
     * Merges into ONE bind mount: current APEX cacerts (already includes any
     * cert module that mounted earlier) + /system cacerts (module overlay
     * merge) + every enabled module's cacerts/*.0 (reference app etc.) + our CA.
     * Dedupe by name+content; same hash different cert gets .1/.2 suffix.
     * service.sh (late) re-checks: if another module mounted after us and
     * dropped our CA, merge again on top including theirs. Fail-safe: any
     * failed check exits 0 silently, mount failure rolls back one level,
     * never loops, never blocks boot. Source dir on /dev (tmpfs, no /data
     * dependency at post-fs-data), SELinux system_file like stock cacerts.
     */
    public static String moduleMergeScript(String hashName){
        // NOTE: tools/make_module.py carries the identical script;
        // keep both in sync (batch9 found the tool had drifted to
        // an older, less safe revision). All hash suffixes
        // (*.0-*.9) merge, not just *.0: collision roots and other
        // modules' .1 certs were dropped by the old glob.
        return ""
            +"#!/system/bin/sh\n"
            +"MODDIR=${0%/*}\n"
            +"OWN="+hashName+"\n"
            +"SRC=\"$MODDIR/system/etc/security/cacerts/$OWN\"\n"
            +"[ -f \"$SRC\" ] || exit 0\n"
            +"grep -q 'BEGIN CERTIFICATE' \"$SRC\" 2>/dev/null || exit 0\n"
            +"APEX=/apex/com.android.conscrypt/cacerts\n"
            +"[ -d \"$APEX\" ] || exit 0\n"
            +"ls \"$APEX\"/*.[0-9] >/dev/null 2>&1 || exit 0\n"
            +"REQ=\"$OWN\"\n"
            +"for base in /data/adb/modules /data/adb/modules_update; do\n"
            +"  [ -d \"$base\" ] || continue\n"
            +"  for d in \"$base\"/*/; do\n"
            +"    [ -d \"$d\" ] || continue\n"
            +"    [ -f \"$d/disable\" ] && continue\n"
            +"    [ -f \"$d/remove\" ] && continue\n"
            +"    for f in \"$d\"system/etc/security/cacerts/*.[0-9]; do\n"
            +"      [ -f \"$f\" ] && grep -q 'BEGIN CERTIFICATE' \"$f\" 2>/dev/null && REQ=\"$REQ ${f##*/}\"\n"
            +"    done\n"
            +"  done\n"
            +"done\n"
            +"MISS=0\n"
            +"for n in $REQ; do [ -f \"$APEX/$n\" ] || MISS=1; done\n"
            +"# Same filename can hold an OLD regenerated CA; existence alone\n"
            +"# must not count as installed.\n"
            +"cmp -s \"$SRC\" \"$APEX/$OWN\" 2>/dev/null || MISS=1\n"
            +"CNT=$(ls \"$APEX\"/*.[0-9] 2>/dev/null | wc -l)\n"
            +"[ \"$MISS\" = 0 ] && [ \"$CNT\" -gt 10 ] 2>/dev/null && exit 0\n"
            +"DST=/dev/yc-cacerts-$$\n"
            +"mkdir -p \"$DST\" 2>/dev/null || { DST=/data/local/tmp/yc-cacerts-$$; mkdir -p \"$DST\" 2>/dev/null || exit 0; }\n"
            +"cp -f \"$APEX\"/*.[0-9] \"$DST\"/ 2>/dev/null || exit 0\n"
            +"for f in /system/etc/security/cacerts/*.[0-9]; do\n"
            +"  [ -f \"$f\" ] || continue\n"
            +"  n=${f##*/}; [ -f \"$DST/$n\" ] || cp -f \"$f\" \"$DST/$n\" 2>/dev/null\n"
            +"done\n"
            +"for base in /data/adb/modules /data/adb/modules_update; do\n"
            +"  [ -d \"$base\" ] || continue\n"
            +"  for d in \"$base\"/*/; do\n"
            +"    [ -d \"$d\" ] || continue\n"
            +"    [ -f \"$d/disable\" ] && continue\n"
            +"    [ -f \"$d/remove\" ] && continue\n"
            +"    for f in \"$d\"system/etc/security/cacerts/*.[0-9]; do\n"
            +"      [ -f \"$f\" ] || continue\n"
            +"      grep -q 'BEGIN CERTIFICATE' \"$f\" 2>/dev/null || continue\n"
            +"      n=${f##*/}\n"
            +"      if [ ! -f \"$DST/$n\" ]; then cp -f \"$f\" \"$DST/$n\" 2>/dev/null\n"
            +"      elif ! cmp -s \"$f\" \"$DST/$n\" 2>/dev/null; then\n"
            +"        b=${n%.*}; i=1\n"
            +"        while [ $i -lt 10 ]; do\n"
            +"          if [ ! -f \"$DST/$b.$i\" ]; then cp -f \"$f\" \"$DST/$b.$i\" 2>/dev/null; break; fi\n"
            +"          cmp -s \"$f\" \"$DST/$b.$i\" 2>/dev/null && break\n"
            +"          i=$((i+1))\n"
            +"        done\n"
            +"      fi\n"
            +"    done\n"
            +"  done\n"
            +"done\n"
            +"# Another module's cert may sit on our hash name with different\n"
            +"# content; move it to a free suffix instead of overwriting it.\n"
            +"if [ -f \"$DST/$OWN\" ] && ! cmp -s \"$SRC\" \"$DST/$OWN\" 2>/dev/null; then\n"
            +"  b=${OWN%.*}; i=1\n"
            +"  while [ $i -lt 10 ]; do\n"
            +"    if [ ! -f \"$DST/$b.$i\" ]; then cp -f \"$DST/$OWN\" \"$DST/$b.$i\" 2>/dev/null; break; fi\n"
            +"    i=$((i+1))\n"
            +"  done\n"
            +"fi\n"
            +"cp -f \"$SRC\" \"$DST/$OWN\" 2>/dev/null || exit 0\n"
            +"N=$(ls \"$DST\"/*.[0-9] 2>/dev/null | wc -l)\n"
            +"[ \"$N\" -gt 10 ] 2>/dev/null || exit 0\n"
            +"cmp -s \"$SRC\" \"$DST/$OWN\" 2>/dev/null || exit 0\n"
            +"chmod 755 \"$DST\" 2>/dev/null\n"
            +"chmod 644 \"$DST\"/* 2>/dev/null\n"
            +"chown 0:0 \"$DST\" \"$DST\"/* 2>/dev/null\n"
            +"chcon u:object_r:system_file:s0 \"$DST\" \"$DST\"/* 2>/dev/null\n"
            +"mount --bind \"$DST\" \"$APEX\" 2>/dev/null || exit 0\n"
            +"M=$(ls \"$APEX\"/*.[0-9] 2>/dev/null | wc -l)\n"
            +"if ! cmp -s \"$SRC\" \"$APEX/$OWN\" 2>/dev/null || [ \"$M\" -le 10 ] 2>/dev/null; then\n"
            +"  umount \"$APEX\" 2>/dev/null\n"
            +"  exit 0\n"
            +"fi\n"
            +"exit 0\n"
            ;
    }
    public static String modulePostFsData(String hashName){return moduleMergeScript(hashName);}
    public static boolean suAvailable(){
        String[] paths={"/system/bin/su","/system/xbin/su","/sbin/su","/data/adb/magisk/magisk",
                "/debug_ramdisk/su","/system/bin/.ext/.su","/data/adb/ksud","/data/adb/ksu/bin/ksud"};
        for(String p:paths)if(new File(p).exists())return true;
        return false;
    }
    public static final class Result{public boolean ok;public String output="";}
    private static final Object SU_LOCK=new Object();
    public static Result runSu(String script){synchronized(SU_LOCK){return runSuLocked(script);}}
    private static Result runSuLocked(String script){
        Result r=new Result();
        Process proc=null;
        try{
            proc=new ProcessBuilder("su").redirectErrorStream(true).start();
            final Process fp=proc;
            // Reader on its own thread: a hung su grant prompt produces no
            // output, so a blocking read() in this thread would never reach
            // the deadline check. waitFor(timeout) bounds the whole call.
            final ByteArrayOutputStream buf=new ByteArrayOutputStream();
            Thread reader=new Thread(()->{
                try{
                    InputStream in=fp.getInputStream();
                    byte[] b=new byte[4096];int n;
                    while((n=in.read(b))!=-1){
                        synchronized(buf){if(buf.size()<256*1024)buf.write(b,0,n);}
                    }
                }catch(Exception ignored){}
            });
            reader.setDaemon(true);reader.start();
            OutputStream out=proc.getOutputStream();
            out.write((script+"\n").getBytes(StandardCharsets.UTF_8));
            out.write("exit $?\n".getBytes(StandardCharsets.UTF_8));
            out.flush();out.close();
            boolean done=proc.waitFor(30,java.util.concurrent.TimeUnit.SECONDS);
            if(!done){
                proc.destroyForcibly();
                r.ok=false;
                synchronized(buf){r.output=buf.toString(StandardCharsets.UTF_8.name()).trim();}
                if(r.output.isEmpty())r.output="Root 请求超时（30 秒未授权或 su 无响应）";
                return r;
            }
            reader.join(2000);
            r.ok=proc.exitValue()==0;
            synchronized(buf){r.output=buf.toString(StandardCharsets.UTF_8.name()).trim();}
        }catch(Exception e){
            r.ok=false;r.output=e.getClass().getSimpleName()+": "+e.getMessage();
        }finally{if(proc!=null)proc.destroy();}
        return r;
    }
    public static boolean rootGranted(){
        Result r=runSu("id");
        return r.ok&&r.output.contains("uid=0");
    }
    /** System CA presence via su: KernelSU unmounts module mounts for
     *  apps without root grant, so the app process itself cannot see the
     *  APEX cacerts entry (trust store shows stock roots only) even
     *  though other apps decrypt fine. A root shell sees the real mount.
     *  Returns "yes" / "no" / "no-root". May trigger grant prompt. */
    public static String systemCertInstalledSu(AppState state){
        try{
            String name=state.ca.systemCaFileName();
            String base=name.substring(0,name.length()-2);
            StringBuilder sb=new StringBuilder("echo UID=$(id -u)\n");
            for(int i=0;i<4;i++){
                sb.append("cat /apex/com.android.conscrypt/cacerts/").append(base).append('.').append(i).append(" 2>/dev/null\n");
                sb.append("cat /system/etc/security/cacerts/").append(base).append('.').append(i).append(" 2>/dev/null\n");
            }
            sb.append("echo YC_CA_DONE\n");
            Result r=runSu(sb.toString());
            String o=r.output==null?"":r.output;
            if(!o.contains("UID=0"))return "no-root";
            state.ensureCa();
            return pemBody(o).contains(pemBody(state.ca.certPem()))?"yes":"no";
        }catch(Exception e){return "no-root";}
    }
    /** PEM body (base64 only) for content comparison: same subject hash
     *  filename can hold an OLD regenerated CA, which browsers reject;
     *  existence alone must not count as installed (26388 实测). */
    static String pemBody(String pem){
        if(pem==null)return "";
        StringBuilder b=new StringBuilder();for(int i=0;i<pem.length();i++){char c=pem.charAt(i);if(Character.isLetterOrDigit(c)||c=='+'||c=='/'||c=='=')b.append(c);}return b.toString();
    }
    public static boolean systemCertInstalled(AppState state){
        try{
            state.ensureCa();
            String want=pemBody(state.ca.certPem());
            String name=state.ca.systemCaFileName();
            // Coexistence merge may store under .1/.2 on hash collision.
            String base=name.substring(0,name.length()-2);
            for(int i=0;i<4;i++){
                for(String dir:new String[]{"/system/etc/security/cacerts","/apex/com.android.conscrypt/cacerts"}){
                    File f=new File(dir,base+"."+i);
                    if(!f.exists()||f.length()>65536)continue;
                    try{
                        String body=pemBody(new String(java.nio.file.Files.readAllBytes(f.toPath()),StandardCharsets.UTF_8));
                        if(body.equals(want))return true;
                    }catch(Exception ignored){}
                }
            }
            return false;
        }catch(Exception e){return false;}
    }
    /** Install CA into system store. Returns human-readable result. */
    public static Result installSystemCert(AppState state){
        try{
            state.ensureCa();
            String name=state.ca.systemCaFileName();
            File tmp=new File(state.ctx.getCacheDir(),name);
            try(FileOutputStream o=new FileOutputStream(tmp)){
                o.write(state.ca.certPem().getBytes(StandardCharsets.UTF_8));
            }
            String src=tmp.getAbsolutePath();
            String script;
            if(Build.VERSION.SDK_INT>=34){
                // APEX conscrypt: tmpfs copy + bind mount (survives until reboot)
                // Fresh dir per run: never rm a dir that may already be
                // bind-mounted over APEX (would empty live trust store).
                script="set -e\n"
                    +"DST=/data/local/tmp/yc-cacerts-$$\n"
                    +"mkdir -p \"$DST\"\n"
                    +"cp -f /apex/com.android.conscrypt/cacerts/*.[0-9] \"$DST\"/ 2>/dev/null || cp -f /system/etc/security/cacerts/*.[0-9] \"$DST\"/\n"
                    +"for d in /data/adb/modules/*/ /data/adb/modules_update/*/; do [ -f \"$d/disable\" ] && continue; [ -f \"$d/remove\" ] && continue; for f in \"$d\"system/etc/security/cacerts/*.[0-9]; do [ -f \"$f\" ] || continue; grep -q 'BEGIN CERTIFICATE' \"$f\" 2>/dev/null || continue; n=${f##*/}; if [ ! -f \"$DST/$n\" ]; then cp -f \"$f\" \"$DST/$n\" 2>/dev/null; elif ! cmp -s \"$f\" \"$DST/$n\" 2>/dev/null; then b=${n%.*}; i=1; while [ $i -lt 10 ]; do if [ ! -f \"$DST/$b.$i\" ]; then cp -f \"$f\" \"$DST/$b.$i\" 2>/dev/null; break; fi; cmp -s \"$f\" \"$DST/$b.$i\" 2>/dev/null && break; i=$((i+1)); done; fi; done done\n"
                    +"cp -f "+src+" \"$DST\"/"+name+"\n"
                    +"N=$(ls \"$DST\"/*.[0-9] 2>/dev/null | wc -l); [ \"$N\" -gt 10 ]\n"
                    +"chmod 644 \"$DST\"/*\n"
                    +"chown 0:0 \"$DST\"/*\n"
                    +"chcon u:object_r:system_file:s0 \"$DST\"/* 2>/dev/null || true\n"
                    +"mount --bind \"$DST\" /apex/com.android.conscrypt/cacerts\n"
                    +"M=$(ls /apex/com.android.conscrypt/cacerts/*.[0-9] 2>/dev/null | wc -l)\n"
                    +"if ! cmp -s "+src+" /apex/com.android.conscrypt/cacerts/"+name+" || [ \"$M\" -le 10 ]; then umount /apex/com.android.conscrypt/cacerts 2>/dev/null; echo INSTALL_ROLLBACK; exit 1; fi\n"
                    +"echo INSTALLED "+name;
            }else{
                script="set -e\n"
                    +"mount -o rw,remount /system 2>/dev/null || mount -o rw,remount / 2>/dev/null || true\n"
                    +"cp -f "+src+" /system/etc/security/cacerts/"+name+"\n"
                    +"chmod 644 /system/etc/security/cacerts/"+name+"\n"
                    +"chown 0:0 /system/etc/security/cacerts/"+name+"\n"
                    +"echo INSTALLED "+name;
            }
            Result r=runSu(script);
            r.ok=r.ok&&r.output.contains("INSTALLED");
            return r;
        }catch(Exception e){
            Result r=new Result();r.ok=false;r.output=e.getMessage()==null?e.getClass().getSimpleName():e.getMessage();return r;
        }
    }
    public static Result removeSystemCert(AppState state){
        try{
            state.ensureCa();
            String name=state.ca.systemCaFileName();
            String script;
            if(Build.VERSION.SDK_INT>=34){
                // Real removal: rebuild the merged trust store WITHOUT our
                // CA (fresh dir, never rm a mounted dir), bind-mount it,
                // verify our CA is gone and the store is still populated;
                // roll back one mount level on any failed check. Other
                // modules' CAs are kept (coexistence); our own module dir
                // is skipped so a still-enabled module does not re-add us
                // in this merge (it would on reboot until disabled).
                File tmp=new File(state.ctx.getCacheDir(),name);
                try(FileOutputStream o=new FileOutputStream(tmp)){
                    o.write(state.ca.certPem().getBytes(StandardCharsets.UTF_8));
                }
                String src=tmp.getAbsolutePath();
                String base=name.substring(0,name.length()-2);
                script="set -e\n[ \"$(id -u)\" = 0 ]\n"
                    +"APEX=/apex/com.android.conscrypt/cacerts\n"
                    +"DST=/dev/yc-cacerts-rm-$$\n"
                    +"mkdir -p \"$DST\" 2>/dev/null || { DST=/data/local/tmp/yc-cacerts-rm-$$; mkdir -p \"$DST\"; }\n"
                    +"cp -f \"$APEX\"/*.[0-9] \"$DST\"/ 2>/dev/null || cp -f /system/etc/security/cacerts/*.[0-9] \"$DST\"/\n"
                    +"for base in /data/adb/modules /data/adb/modules_update; do [ -d \"$base\" ] || continue; for d in \"$base\"/*/; do [ -d \"$d\" ] || continue; id=${d%/}; id=${id##*/}; [ \"$id\" = \"yucapture-ca\" ] && continue; [ -f \"$d/disable\" ] && continue; [ -f \"$d/remove\" ] && continue; for f in \"$d\"system/etc/security/cacerts/*.[0-9]; do [ -f \"$f\" ] || continue; grep -q 'BEGIN CERTIFICATE' \"$f\" 2>/dev/null || continue; n=${f##*/}; if [ ! -f \"$DST/$n\" ]; then cp -f \"$f\" \"$DST/$n\" 2>/dev/null; elif ! cmp -s \"$f\" \"$DST/$n\" 2>/dev/null; then b=${n%.*}; i=1; while [ $i -lt 10 ]; do if [ ! -f \"$DST/$b.$i\" ]; then cp -f \"$f\" \"$DST/$b.$i\" 2>/dev/null; break; fi; cmp -s \"$f\" \"$DST/$b.$i\" 2>/dev/null && break; i=$((i+1)); done; fi; done done; done\n"
                    +"for f in \"$DST\"/"+base+".*; do [ -f \"$f\" ] || continue; cmp -s \"$f\" "+src+" && rm -f \"$f\"; done\n"
                    +"N=$(ls \"$DST\"/*.[0-9] 2>/dev/null | wc -l); [ \"$N\" -gt 10 ]\n"
                    +"chmod 755 \"$DST\"; chmod 644 \"$DST\"/*; chown 0:0 \"$DST\" \"$DST\"/*\n"
                    +"chcon u:object_r:system_file:s0 \"$DST\" \"$DST\"/* 2>/dev/null || true\n"
                    +"mount --bind \"$DST\" \"$APEX\"\n"
                    +"M=$(ls \"$APEX\"/*.[0-9] 2>/dev/null | wc -l)\n"
                    +"if [ \"$M\" -le 10 ]; then umount \"$APEX\" 2>/dev/null; echo REMOVE_ROLLBACK; exit 1; fi\n"
                    +"for f in \"$APEX\"/"+base+".*; do [ -f \"$f\" ] || continue; if cmp -s \"$f\" "+src+"; then umount \"$APEX\" 2>/dev/null; echo REMOVE_STILL_PRESENT; exit 1; fi; done\n"
                    +"echo REMOVED "+name;
            }else{
                script="set -e\n[ \"$(id -u)\" = 0 ]\n"
                    +"mount -o rw,remount /system 2>/dev/null || mount -o rw,remount / 2>/dev/null || true\n"
                    +"rm -f /system/etc/security/cacerts/"+name+"\n"
                    +"[ ! -e /system/etc/security/cacerts/"+name+" ]\n"
                    +"echo REMOVED "+name;
            }
            Result r=runSu(script);
            r.ok=r.ok&&r.output.contains("REMOVED")&&!systemCertInstalled(state);
            return r;
        }catch(Exception e){
            Result r=new Result();r.ok=false;r.output=e.getMessage()==null?e.getClass().getSimpleName():e.getMessage();return r;
        }
    }
    /** Build a flashable Magisk module zip installing our CA as system cert. */
    public static byte[] magiskModuleZip(AppState state) throws Exception {
        state.ensureCa();
        String name=state.ca.systemCaFileName();
        ByteArrayOutputStream bos=new ByteArrayOutputStream();
        try(ZipOutputStream z=new ZipOutputStream(bos)){
            put(z,"module.prop",
                "id=yucapture-ca\nname=YuCapture CA\nversion=0.1.0\nversionCode=4\n"
                +"author=YuCapture\ndescription=Install YuCapture root CA into system trust store\n");
            put(z,"system/etc/security/cacerts/"+name,state.ca.certPem());
            put(z,"post-fs-data.sh",modulePostFsData(name));
            put(z,"service.sh",modulePostFsData(name));
            put(z,"customize.sh",
                "#!/system/bin/sh\n"
                +"[ \"$API\" -ge 26 ] 2>/dev/null || abort \"! Android version too old (API $API)\"\n"
                +"[ -f \"$MODPATH/system/etc/security/cacerts/"+name+"\" ] || abort \"! Cert file missing, abort\"\n"
                +"grep -q 'BEGIN CERTIFICATE' \"$MODPATH/system/etc/security/cacerts/"+name+"\" || abort \"! Cert file corrupted, abort\"\n"
                +"ui_print \"- YuCapture CA module\"\n"
                +"ui_print \"- Cert: "+name+" (integrated current CA)\"\n"
                +"ui_print \"- Reboot to apply; disable/remove module to restore\"\n"
                +"ui_print \"- 可与其他证书模块共存:开机合并全部CA到同一系统证书库\"\n"
                +"ui_print \"- 卡开机恢复:安全模式(Magisk自动禁用模块/KernelSU连按音量减)禁用本模块,或 Recovery 删除 /data/adb/modules/yucapture-ca;脚本fail-safe失败自动放弃挂载不卡开机\"\n"
                +"set_perm_recursive $MODPATH/system 0 0 0755 0644\n"
                +"set_perm $MODPATH/post-fs-data.sh 0 0 0755\n"
                +"set_perm $MODPATH/service.sh 0 0 0755\n");
            put(z,"META-INF/com/google/android/update-binary",
                "#!/sbin/sh\n"
                +"umask 022\n"
                +"ui_print() { echo \"$1\"; }\n"
                +"require_new_magisk() { ui_print \"Magisk v20.4+ required\"; exit 1; }\n"
                +"OUTFD=$2; ZIPFILE=$3\n"
                +"mount /data 2>/dev/null\n"
                +"[ -f /data/adb/magisk/util_functions.sh ] || require_new_magisk\n"
                +". /data/adb/magisk/util_functions.sh\n"
                +"[ $MAGISK_VER_CODE -lt 20400 ] && require_new_magisk\n"
                +"install_module\n"
                +"exit 0\n");
            put(z,"META-INF/com/google/android/updater-script","#MAGISK\n");
        }
        return bos.toByteArray();
    }
    private static void put(ZipOutputStream z,String name,String content) throws IOException {
        z.putNextEntry(new ZipEntry(name));
        z.write(content.getBytes(StandardCharsets.UTF_8));
        z.closeEntry();
    }
}
