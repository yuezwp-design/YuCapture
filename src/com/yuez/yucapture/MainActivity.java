package com.yuez.yucapture;

import android.R;
import android.widget.*;
import android.view.*;
import android.provider.Settings;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.*;
import com.yuez.yucapture.core.*;
import com.yuez.yucapture.core.Record;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.app.PictureInPictureParams;
import android.app.RemoteAction;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.PorterDuff;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.security.KeyChain;
import android.text.Editable;
import android.text.TextPaint;
import android.text.SpannableString;
import android.text.SpannableStringBuilder;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.ClickableSpan;
import android.text.style.UnderlineSpan;
import android.text.method.LinkMovementMethod;
import android.graphics.Paint;
import android.util.Base64;
import android.util.Rational;
import android.util.TypedValue;
import android.view.ContextThemeWrapper;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListAdapter;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.RadioButton;
import android.widget.ScrollView;
import android.widget.Space;
import android.widget.Switch;
import android.widget.TextView;
import android.window.OnBackInvokedCallback;
import com.yuez.yucapture.MainActivity;
import com.yuez.yucapture.RootMode;
import com.yuez.yucapture.core.Ca;
import com.yuez.yucapture.core.CookieJar;
import com.yuez.yucapture.core.Export;
import com.yuez.yucapture.core.HarImport;
import com.yuez.yucapture.core.Http;
import com.yuez.yucapture.core.PostmanImport;
import com.yuez.yucapture.core.Proto;
import com.yuez.yucapture.core.Query;
import com.yuez.yucapture.core.Record;
import com.yuez.yucapture.core.Rules;
import com.yuez.yucapture.core.Sender;
import com.yuez.yucapture.core.Store;
import com.yuez.yucapture.core.Ws;
import java.io.BufferedInputStream;
import java.io.BufferedWriter;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.lang.reflect.Array;
import java.net.HttpURLConnection;
import java.net.IDN;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URL;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.Deque;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.IntFunction;
import java.util.function.Predicate;
import java.util.function.ToIntFunction;
import java.util.function.ToLongFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import org.bouncycastle.asn1.BERTags;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.jcajce.util.AnnotatedPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.jcajce.spec.McElieceCCA2KeyGenParameterSpec;
import org.json.JSONArray;
import org.json.JSONObject;

/* loaded from: classes.dex */
public final class MainActivity extends Activity {
    static final String PIP_CLEAR = "com.yuez.yucapture.PIP_CLEAR";
    static final String PIP_TOGGLE = "com.yuez.yucapture.PIP_TOGGLE";
    static final int REQ_EXPORT_CERT = 13;
    static final int REQ_EXPORT_HAR = 12;
    static final int REQ_EXPORT_RULES = 20;
    static final int REQ_IMPORT_CLIENT = 17;
    static final int REQ_IMPORT_HAR = 15;
    static final int REQ_IMPORT_P12 = 16;
    static final int REQ_IMPORT_POSTMAN = 23;
    static final int REQ_IMPORT_RULES = 19;
    static final int REQ_IMPORT_SERVER = 22;
    static final int REQ_IMPORT_TRUST = 18;
    static final int REQ_NOTIF = 14;
    static final int REQ_PICK_MAPFILE = 21;
    static final int REQ_VPN = 11;
    static final String[][] RULE_TYPES = {new String[]{"redirect", "URL 重定向", "目标 URL", ""}, new String[]{"reqHeader", "改请求头", "头列表（每行 名称: 值，空值=删除）", "单头新值（多行时忽略）"}, new String[]{"respHeader", "改响应头", "头列表（每行 名称: 值，空值=删除）", "单头新值（多行时忽略）"}, new String[]{"reqBody", "替换请求体", "查找文本", "替换为"}, new String[]{"respBody", "替换响应体", "查找文本", "替换为"}, new String[]{"status", "模拟状态码", "状态码", "状态文本"}, new String[]{"mapLocal", "Map Local 本地响应", "响应内容", "Content-Type"}, new String[]{"mapRemote", "Map Remote 远程映射", "目标 URL（正则匹配可用 $1）", "Host 策略 keep/target（空=target）"}, new String[]{"throttle", "弱网模拟", "", ""}, new String[]{"block", "屏蔽请求", "", ""}, new String[]{"delay", "延迟模拟", "", ""}, new String[]{"reqCrypto", "请求体 AES 加密", "密钥(16/24/32字节)", "ECB 或 CBC:<IV>，可加 |field:字段名"}, new String[]{"respCrypto", "响应体 AES 解密", "密钥(16/24/32字节)", "ECB 或 CBC:<IV>，可加 |field:字段名"}, new String[]{"script", "脚本规则", "脚本（onRequest:/onResponse: 白名单调用）", ""}};
    Record detail;
    BaseAdapter homeAdapter;
    ListView homeList;
    TextView homeSubtitle;
    Store.Listener listener;
    Rules.BreakpointListener myBpListener;
    TextView notice;
    LinearLayout pageBox;
    BaseAdapter pipAdapter;
    TextView pipEmpty;
    ListView pipList;
    BroadcastReceiver pipReceiver;
    View pipView;
    FrameLayout root;
    AppState state;
    Ui ui;
    String page = "home";
    boolean inPip = false;
    Query.Filter filter = new Query.Filter();
    boolean searchOpen = false;
    List<Record> viewRecords = new ArrayList();
    boolean multiMode=false;
    final java.util.Set<Long> multiSelected=new java.util.HashSet<>();
    List<Record> historyRecords = null;
    long historySessionId = 0;
    boolean detailResp = false;
    String detailTab = "总览";
    String lastReqTab = "总览";
    String lastRespTab = "响应体";
    boolean bodyHex = false;
    boolean bodyRaw = false;
    String ruleDraftReqHeaders = "";
    String ruleDraftRespHeaders = "";
    String ruleDraftReqBody = "";
    String ruleDraftRespBody = "";
    boolean ruleDraftFromRecord = false;
    boolean streamPaused = false;
    boolean bodyExpanded = false;
    int certInstallTab = 0;
    String highlightTab = "红色";
    String apiFolder = "全部";
    boolean apiComposerOpen = false;
    boolean apiDetail = false;
    boolean apiWsMode = false;
    String sslCertTab = "客户端";
    String favSearch = "";
    String favFilter = "全部";
    boolean favGroup = false;
    List<Record> favCache = null;
    boolean favLoading = false;
    int favLoadGen = 0;
    List<Store.ApiItem> apiItemsCache = null;
    List<String> discoveredPeers = new ArrayList();
    Handler handler = new Handler(Looper.getMainLooper());
    boolean refreshQueued = false;
    final Runnable noticeHideRunnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda207
        @Override // java.lang.Runnable
        public final void run() {
            MainActivity.this.m74lambda$new$0$comyuezyucaptureMainActivity();
        }
    };
    final Runnable searchRunnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda208
        @Override // java.lang.Runnable
        public final void run() {
            MainActivity.this.m75lambda$new$1$comyuezyucaptureMainActivity();
        }
    };
    String detailFingerprint = "";
    final Runnable refreshRunnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda209
        @Override // java.lang.Runnable
        public final void run() {
            MainActivity.this.m76lambda$new$2$comyuezyucaptureMainActivity();
        }
    };
    final Runnable captureRenderRunnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda210
        @Override // java.lang.Runnable
        public final void run() {
            MainActivity.this.m78lambda$new$3$comyuezyucaptureMainActivity();
        }
    };
    boolean captureStarting = false;
    List<Record> savedHistoryRecords = null;
    long savedHistorySessionId = 0;
    final Runnable captureStartCheckRunnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda211
        @Override // java.lang.Runnable
        public final void run() {
            MainActivity.this.m80lambda$new$5$comyuezyucaptureMainActivity();
        }
    };
    String pendingP12Password = "";
    List<Record> pendingHarRecords = null;
    String pendingExportKind = "";
    String apiDraftMethod = "GET";
    String apiDraftUrl = "https://example.com/";
    String apiDraftHeaders = "";
    String apiDraftBody = "";
    String apiDraftName = "";
    String apiDraftScript = "";
    String apiTab = "消息";
    String apiAuthType = "继承";
    String apiAuthVal = "";
    String apiDoc = "";
    int apiRedirects = 10;
    boolean apiUseCookie = true;
    boolean apiAutoSave = true;
    String apiProtocol = "自动";
    String apiProxy = "不使用";
    final List<ApiTab> apiTabs = new ArrayList();
    int activeTab = -1;
    boolean tabsLoaded = false;
    boolean foldTabs = false;
    boolean foldFunc = false;
    boolean foldOther = false;
    String apiDraftParams = null;
    boolean apiParamsDirty = false;
    String upstreamHostDraft = null;
    String upstreamPortDraft = null;
    String reverseRulesDraft = null;
    String moduleStateCache = "";
    String conflictCache = "";
    String ruleSearch = "";
    String ruleGroupFilter = "全部";
    boolean ruleSearchOpen = false;
    boolean upstreamFormOpen = false;
    boolean accessFormOpen = false;
    boolean reportFormOpen = false;
    int searchCursor = -1;
    final Deque<String> pageStack = new ArrayDeque();
    final Map<String, Integer> pageScrollY = new HashMap();
    ScrollView currentScaffoldScroll = null;
    String scaffoldPage = null;
    LinearLayout scaffoldBar = null;
    EditText pendingMapFileInput = null;
    final List<Object> homeItems = new ArrayList();
    String homeSignature = "";
    String homeListSig = "";
    int homeScrollPos = 0;
    int homeScrollOffset = 0;
    String caInstalledFp = null;
    boolean caInstalledValue = false;
    long caInstalledAt = 0;
    final Map<String, Drawable> iconCache = new HashMap();
    int selectableBgRes = 0;
    final SimpleDateFormat rowTimeFmt = new SimpleDateFormat("HH:mm:ss:SSS", Locale.ROOT);
    final SimpleDateFormat fullTimeFmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.ROOT);
    final SimpleDateFormat dayFmt = new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT);
    String restoredPage = null;
    long restoredDetailId = 0;
    int restoredActiveTab = -1;
    final ArrayDeque<Object[]> deletedStack = new ArrayDeque<>();
    final Set<String> collapsedHosts = new HashSet();
    boolean rowSwiping = false;
    boolean homeRefreshDeferred = false;
    String codeLang = "Python - Requests";
    boolean codeWrap = true;
    int detailScrollY = 0;
    String detailScrollKey = "";
    final Set<String> foldedGroups = new HashSet();
    boolean rawHex = false;
    boolean rawWrap = true;
    String rawSearch = "";
    boolean bodyFold = false;
    final Runnable saveSettingsRunnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda212
        @Override // java.lang.Runnable
        public final void run() {
            MainActivity.this.m77lambda$new$236$comyuezyucaptureMainActivity();
        }
    };
    final List<String> pipItems = new ArrayList();
    boolean pipCapturingShown = false;
    boolean sysCaProbeDone = false;
    boolean appsShowSystem = false;
    String appsSearch = "";
    int appsAddGen = 0;
    List<ApplicationInfo> appsCacheAll = null;
    Map<String, String> appsCacheLabels = null;
    AlertDialog sslListsDlg = null;
    final AtomicBoolean rootBusy = new AtomicBoolean();
    boolean bpDialogShowing = false;
    final ArrayDeque<Rules.Pending> bpQueue = new ArrayDeque<>();

    List<Store.ApiItem> loadApiItemsCached() {
        if (this.apiItemsCache == null) {
            this.apiItemsCache = this.state.store.loadApiItems(this.state.historyDir);
        }
        ArrayList arrayList = new ArrayList();
        Iterator<Store.ApiItem> it = this.apiItemsCache.iterator();
        while (it.hasNext()) {
            arrayList.add(it.next().copy());
        }
        return arrayList;
    }

    boolean saveApiItemsCached(List<Store.ApiItem> list) {
        boolean saveApiItems = this.state.store.saveApiItems(this.state.historyDir, list);
        if (saveApiItems) {
            this.apiItemsCache = new ArrayList();
            Iterator<Store.ApiItem> it = list.iterator();
            while (it.hasNext()) {
                this.apiItemsCache.add(it.next().copy());
            }
        } else {
            this.apiItemsCache = null;
        }
        return saveApiItems;
    }

    void invalidateFavorites() {
        this.favCache = null;
        this.favLoadGen++;
    }

    /* renamed from: lambda$new$0$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m74lambda$new$0$comyuezyucaptureMainActivity() {
        this.notice.setVisibility(8);
    }

    /* renamed from: lambda$new$1$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m75lambda$new$1$comyuezyucaptureMainActivity() {
        if (this.page.equals("home")) {
            renderHome(false);
        }
    }

    /* renamed from: lambda$new$2$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m76lambda$new$2$comyuezyucaptureMainActivity() {
        this.refreshQueued = false;
        if (!this.inPip) {
            if (this.page.equals("home")) {
                renderHome(false);
                return;
            }
            if (this.page.equals("detail") && this.detail != null && !this.streamPaused) {
                String str = this.detail.state + "|" + this.detail.statusCode + "|" + this.detail.statusText + "|" + (this.detail.reqHeaders == null ? 0 : this.detail.reqHeaders.size()) + "|" + (this.detail.respHeaders == null ? 0 : this.detail.respHeaders.size()) + "|" + (this.detail.reqBody == null ? 0 : this.detail.reqBody.length) + "|" + (this.detail.respBody == null ? 0 : this.detail.respBody.length) + "|" + (this.detail.respTrailers != null ? this.detail.respTrailers.size() : 0) + "|" + this.detail.respEnd + "|" + this.detail.note;
                if (!str.equals(this.detailFingerprint)) {
                    this.detailFingerprint = str;
                    renderDetail();
                    return;
                }
                return;
            }
            return;
        }
        updatePipList();
    }

    /* renamed from: lambda$new$3$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m78lambda$new$3$comyuezyucaptureMainActivity() {
        if (this.page.equals("home")) {
            renderHome(true);
        }
    }

    /* renamed from: lambda$new$5$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m80lambda$new$5$comyuezyucaptureMainActivity() {
        if (this.state.capturing) {
            this.captureStarting = false;
            this.savedHistoryRecords = null;
            if (this.page.equals("home")) {
                renderHome(true);
                return;
            }
            return;
        }
        if (this.captureStarting) {
            this.captureStarting = false;
            this.handler.postDelayed(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda366
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m79lambda$new$4$comyuezyucaptureMainActivity();
                }
            }, 2500L);
        }
    }

    /* renamed from: lambda$new$4$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m79lambda$new$4$comyuezyucaptureMainActivity() {
        if (this.state.capturing) {
            this.savedHistoryRecords = null;
            if (this.page.equals("home")) {
                renderHome(true);
                return;
            }
            return;
        }
        this.historyRecords = this.savedHistoryRecords;
        this.historySessionId = this.savedHistorySessionId;
        this.savedHistoryRecords = null;
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("启动失败，查看通知栏原因（已恢复原列表）");
        if (this.page.equals("home")) {
            renderHome(true);
        }
    }

    static final class ApiTab {
        String name = "";
        String method = "GET";
        String url = "https://example.com/";
        String headers = "";
        String body = "";
        String script = "";
        String folder = "默认集合";
        String authType = "继承";
        String authVal = "";
        String doc = "";
        String protocol = "自动";
        String proxy = "不使用";
        int redirects = 10;
        boolean useCookie = true;
        boolean autoSave = true;
        String authValCipher = "";
        boolean saved = false;

        ApiTab() {
        }

        ApiTab copy() {
            ApiTab apiTab = new ApiTab();
            apiTab.name = this.name;
            apiTab.method = this.method;
            apiTab.url = this.url;
            apiTab.headers = this.headers;
            apiTab.body = this.body;
            apiTab.script = this.script;
            apiTab.folder = this.folder;
            apiTab.authType = this.authType;
            apiTab.authVal = this.authVal;
            apiTab.doc = this.doc;
            apiTab.protocol = this.protocol;
            apiTab.redirects = this.redirects;
            apiTab.useCookie = this.useCookie;
            apiTab.autoSave = this.autoSave;
            apiTab.proxy = this.proxy;
            apiTab.authValCipher = this.authValCipher;
            apiTab.saved = false;
            return apiTab;
        }
    }

    void loadTabs() {
        if (this.tabsLoaded) {
            return;
        }
        this.tabsLoaded = true;
        try {
            File file = new File(getFilesDir(), "tabs.json");
            if (file.exists()) {
                JSONObject jSONObject = new JSONObject(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
                this.activeTab = jSONObject.optInt("active", -1);
                JSONArray optJSONArray = jSONObject.optJSONArray("tabs");
                if (optJSONArray != null) {
                    for (int i = 0; i < optJSONArray.length(); i++) {
                        try {
                            JSONObject jSONObject2 = optJSONArray.getJSONObject(i);
                            ApiTab apiTab = new ApiTab();
                            apiTab.name = jSONObject2.optString("name", "");
                            apiTab.method = jSONObject2.optString("method", "GET");
                            apiTab.url = jSONObject2.optString("url", "https://example.com/");
                            apiTab.headers = jSONObject2.optString("headers", "");
                            apiTab.body = jSONObject2.optString("body", "");
                            apiTab.script = jSONObject2.optString("script", "");
                            apiTab.folder = jSONObject2.optString("folder", "默认集合");
                            apiTab.saved = jSONObject2.optBoolean("saved", false);
                            apiTab.authType = jSONObject2.optString("authType", "继承");
                            String optString = jSONObject2.optString("authVal", "");
                            apiTab.authVal = this.state == null ? optString : this.state.decryptSecretValue(optString);
                            if (apiTab.authVal.isEmpty() && optString.startsWith("enc1:")) {
                                apiTab.authValCipher = optString;
                            }
                            apiTab.doc = jSONObject2.optString("doc", "");
                            apiTab.protocol = jSONObject2.optString("protocol", "自动");
                            apiTab.redirects = jSONObject2.optInt("redirects", 10);
                            apiTab.useCookie = jSONObject2.optBoolean("useCookie", true);
                            apiTab.autoSave = jSONObject2.optBoolean("autoSave", true);
                            apiTab.proxy = jSONObject2.optString("proxy", "不使用");
                            this.apiTabs.add(apiTab);
                        } catch (Exception e) {
                        }
                    }
                }
            }
        } catch (Exception e2) {
            try {
                Files.copy(new File(getFilesDir(), "tabs.json").toPath(), new File(getFilesDir(), "tabs.json.bak").toPath(), StandardCopyOption.REPLACE_EXISTING);
            } catch (Exception e3) {
            }
        }
        this.apiTabs.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda384
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$loadTabs$6((MainActivity.ApiTab) obj);
            }
        });
        if (this.apiTabs.isEmpty()) {
            this.activeTab = -1;
        } else if (this.activeTab >= this.apiTabs.size()) {
            this.activeTab = this.apiTabs.size() - 1;
        }
    }

    static /* synthetic */ boolean lambda$loadTabs$6(ApiTab apiTab) {
        return !apiTab.saved && (apiTab.name == null || apiTab.name.isEmpty()) && "https://example.com/".equals(apiTab.url) && ((apiTab.headers == null || apiTab.headers.isEmpty()) && ((apiTab.body == null || apiTab.body.isEmpty()) && ((apiTab.script == null || apiTab.script.isEmpty()) && ((apiTab.doc == null || apiTab.doc.isEmpty()) && (apiTab.authVal == null || apiTab.authVal.isEmpty())))));
    }

    /* JADX WARN: Removed duplicated region for block: B:17:0x0093  */
    /* JADX WARN: Removed duplicated region for block: B:20:0x0094  */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    void persistTabs(){
        try{
            org.json.JSONObject o=new org.json.JSONObject();o.put("active",activeTab);
            org.json.JSONArray arr=new org.json.JSONArray();
            for(ApiTab t:apiTabs){
                org.json.JSONObject j=new org.json.JSONObject();
                j.put("name",t.name);j.put("method",t.method);j.put("url",t.url);
                j.put("headers",t.headers);j.put("body",t.body);j.put("script",t.script);
                j.put("folder",t.folder);j.put("saved",t.saved);j.put("authType",t.authType);String encAuth=t.authVal==null||t.authVal.isEmpty()?(t.authValCipher==null?"":t.authValCipher):(state==null?null:state.encryptSecret(t.authVal));j.put("authVal",encAuth==null?"":encAuth);j.put("doc",t.doc);j.put("protocol",t.protocol);j.put("redirects",t.redirects);j.put("useCookie",t.useCookie);j.put("autoSave",t.autoSave);j.put("proxy",t.proxy);arr.put(j);
            }
            o.put("tabs",arr);
            java.io.File tmp=new java.io.File(getFilesDir(),"tabs.json.tmp");
            java.nio.file.Files.write(tmp.toPath(),o.toString().getBytes(StandardCharsets.UTF_8));
            if(!tmp.renameTo(new java.io.File(getFilesDir(),"tabs.json")))
                java.nio.file.Files.move(tmp.toPath(),
                    new java.io.File(getFilesDir(),"tabs.json").toPath(),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }catch(Exception ignored){}
    }

    void syncDraftToTab() {
        loadTabs();
        if (this.activeTab < 0 || this.activeTab >= this.apiTabs.size()) {
            return;
        }
        ApiTab apiTab = this.apiTabs.get(this.activeTab);
        if (apiTab.saved && (!apiTab.name.equals(this.apiDraftName) || !apiTab.method.equals(this.apiDraftMethod) || !apiTab.url.equals(this.apiDraftUrl) || !apiTab.headers.equals(this.apiDraftHeaders) || !apiTab.body.equals(this.apiDraftBody) || !apiTab.script.equals(this.apiDraftScript) || !apiTab.authType.equals(this.apiAuthType) || !apiTab.authVal.equals(this.apiAuthVal) || !apiTab.doc.equals(this.apiDoc))) {
            apiTab.saved = false;
        }
        apiTab.name = this.apiDraftName;
        apiTab.method = this.apiDraftMethod;
        apiTab.url = this.apiDraftUrl;
        apiTab.headers = this.apiDraftHeaders;
        apiTab.body = this.apiDraftBody;
        apiTab.script = this.apiDraftScript;
        apiTab.authType = this.apiAuthType;
        apiTab.authVal = this.apiAuthVal;
        if (this.apiAuthVal != null && !this.apiAuthVal.isEmpty()) {
            apiTab.authValCipher = "";
        }
        apiTab.doc = this.apiDoc;
        apiTab.protocol = this.apiProtocol;
        apiTab.redirects = this.apiRedirects;
        apiTab.useCookie = this.apiUseCookie;
        apiTab.autoSave = this.apiAutoSave;
        apiTab.proxy = this.apiProxy;
        if (!this.apiFolder.equals("全部")) {
            apiTab.folder = this.apiFolder;
        }
        persistTabs();
    }

    void loadTabToDraft(ApiTab apiTab) {
        this.apiDraftName = apiTab.name;
        this.apiDraftMethod = apiTab.method;
        this.apiDraftUrl = apiTab.url;
        this.apiDraftHeaders = apiTab.headers;
        this.apiDraftBody = apiTab.body;
        this.apiDraftScript = apiTab.script;
        this.apiAuthType = apiTab.authType;
        this.apiAuthVal = apiTab.authVal;
        this.apiDoc = apiTab.doc;
        this.apiProtocol = apiTab.protocol;
        this.apiRedirects = apiTab.redirects;
        this.apiUseCookie = apiTab.useCookie;
        this.apiAutoSave = apiTab.autoSave;
        this.apiProxy = apiTab.proxy == null ? "不使用" : apiTab.proxy;
        this.apiDraftParams = null;
        this.apiParamsDirty = false;
        this.apiFolder = apiTab.folder;
        this.apiWsMode = apiTab.url.startsWith("ws");
    }

    String tabDisplayName(ApiTab apiTab) {
        if (apiTab.name != null && !apiTab.name.trim().isEmpty()) {
            return apiTab.name.trim();
        }
        try {
            String host = new URI(apiTab.url).getHost();
            if (host == null || host.isEmpty()) {
                return "未命名";
            }
            return !host.equals("example.com") ? host : "未命名";
        } catch (Exception e) {
            return "未命名";
        }
    }

    ApiTab newApiTab() {
        syncDraftToTab();
        ApiTab apiTab = new ApiTab();
        this.apiTabs.add(apiTab);
        this.activeTab = this.apiTabs.size() - 1;
        loadTabToDraft(apiTab);
        persistTabs();
        return apiTab;
    }

    /* JADX INFO: Access modifiers changed from: package-private */
    /* renamed from: openApiTab, reason: merged with bridge method [inline-methods] */
    public void m114lambda$openDrawer$107$comyuezyucaptureMainActivity(int i) {
        syncDraftToTab();
        this.activeTab = i;
        loadTabToDraft(this.apiTabs.get(i));
        persistTabs();
        this.apiDetail = true;
        this.apiComposerOpen = true;
        ensureApiFolder(this.apiFolder);
        gotoPage("api");
    }

    boolean saveTabToCollection(ApiTab apiTab) {
        if (apiTab.url == null || !(apiTab.url.startsWith("http") || apiTab.url.startsWith("ws"))) {
            return false;
        }
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        final Store.ApiItem apiItem = new Store.ApiItem();
        apiItem.method = apiTab.url.startsWith("ws") ? "WS" : apiTab.method;
        apiItem.url = apiTab.url;
        apiItem.headers = apiTab.headers;
        apiItem.body = apiTab.body;
        apiItem.script = apiTab.script;
        apiItem.authType = apiTab.authType;
        apiItem.authVal = apiTab.authVal;
        apiItem.doc = apiTab.doc;
        apiItem.protocol = apiTab.protocol;
        apiItem.redirects = apiTab.redirects;
        apiItem.useCookie = apiTab.useCookie;
        apiItem.autoSave = apiTab.autoSave;
        apiItem.proxy = apiTab.proxy;
        apiItem.updatedAt = System.currentTimeMillis();
        apiItem.name = apiTab.name.isEmpty() ? apiItem.method + " " + apiTab.url : apiTab.name;
        apiItem.folder = (apiTab.folder == null || apiTab.folder.isEmpty()) ? "默认集合" : apiTab.folder;
        ensureApiFolder(apiItem.folder);
        loadApiItemsCached.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda230
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$saveTabToCollection$7(apiItem, (Store.ApiItem) obj);
            }
        });
        loadApiItemsCached.add(0, apiItem);
        boolean saveApiItemsCached = saveApiItemsCached(loadApiItemsCached);
        if (saveApiItemsCached) {
            apiTab.saved = true;
            persistTabs();
        }
        return saveApiItemsCached;
    }

    static /* synthetic */ boolean lambda$saveTabToCollection$7(Store.ApiItem apiItem, Store.ApiItem apiItem2) {
        return apiItem2.method.equals(apiItem.method) && apiItem2.url.equals(apiItem.url) && apiItem2.folder.equals(apiItem.folder) && apiItem2.name.equals(apiItem.name);
    }

    void closeApiTab(final int i, boolean z, final Runnable runnable) {
        loadTabs();
        if (i < 0 || i >= this.apiTabs.size()) {
            return;
        }
        final ApiTab apiTab = this.apiTabs.get(i);
        final Runnable runnable2 = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda622
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m18lambda$closeApiTab$8$comyuezyucaptureMainActivity(i, runnable);
            }
        };
        if (!z && !apiTab.saved) {
            LinearLayout col = this.ui.col(this);
            float f = 12.0f;
            col.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 20.0f), this.ui.dp(this, 24.0f), this.ui.dp(this, 12.0f));
            TextView tv = this.ui.tv(this, "保存API", 20.0f, this.ui.text, true);
            int i2 = 17;
            tv.setGravity(17);
            col.addView(tv);
            col.addView(space(14));
            int i3 = 0;
            col.addView(this.ui.tv(this, "是否保存此API到集合？如果不保存此API内容将会丢失！", 16.0f, this.ui.text, false));
            col.addView(space(18));
            LinearLayout row = this.ui.row(this);
            AlertDialog[] alertDialogArr = new AlertDialog[1];
            String[] strArr = {"不保存", "取消", "保存"};
            int i4 = 0;
            while (i4 < 3) {
                final int i5 = i4;
                int i6 = i3;
                TextView tv2 = this.ui.tv(this, strArr[i4], 16.0f, this.ui.accentText, true);
                tv2.setGravity(i2);
                tv2.setPadding(i6, this.ui.dp(this, f), i6, this.ui.dp(this, f));
                tv2.setLayoutParams(new LinearLayout.LayoutParams(i6, -2, 1.0f));
                tv2.setClickable(true);
                final AlertDialog[] alertDialogArr2 = alertDialogArr;
                tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda623
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view) {
                        MainActivity.this.m19lambda$closeApiTab$9$comyuezyucaptureMainActivity(alertDialogArr2, i5, runnable2, runnable, apiTab, view);
                    }
                });
                row.addView(tv2);
                i4 = i5 + 1;
                i3 = i6;
                alertDialogArr = alertDialogArr;
                f = 12.0f;
                i2 = 17;
            }
            col.addView(row);
            AlertDialog create = dialogBuilder().setView(col).create();
            alertDialogArr[i3] = create;
            create.setOnCancelListener(new DialogInterface.OnCancelListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda624
                @Override // android.content.DialogInterface.OnCancelListener
                public final void onCancel(DialogInterface dialogInterface) {
                    MainActivity.lambda$closeApiTab$10(runnable, dialogInterface);
                }
            });
            create.show();
            return;
        }
        runnable2.run();
    }

    /* renamed from: lambda$closeApiTab$8$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m18lambda$closeApiTab$8$comyuezyucaptureMainActivity(int i, Runnable runnable) {
        this.apiTabs.remove(i);
        if (this.apiTabs.isEmpty()) {
            this.activeTab = -1;
            resetApiDraft(false);
        } else if (this.activeTab == i) {
            this.activeTab = Math.min(i, this.apiTabs.size() - 1);
            loadTabToDraft(this.apiTabs.get(this.activeTab));
        } else if (this.activeTab > i) {
            this.activeTab--;
        }
        persistTabs();
        if (runnable != null) {
            runnable.run();
        }
    }

    /* renamed from: lambda$closeApiTab$9$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m19lambda$closeApiTab$9$comyuezyucaptureMainActivity(AlertDialog[] alertDialogArr, int i, Runnable runnable, Runnable runnable2, ApiTab apiTab, View view) {
        if (alertDialogArr[0] != null) {
            alertDialogArr[0].dismiss();
        }
        if (i != 0) {
            if (i == 1) {
                if (runnable2 != null) {
                    runnable2.run();
                    return;
                }
                return;
            } else {
                if (i == 2) {
                    boolean saveTabToCollection = saveTabToCollection(apiTab);
                    m574lambda$writeToUri$85$comyuezyucaptureMainActivity(saveTabToCollection ? "已保存到API集合" : "保存失败：URL无效或存储异常，标签页已保留");
                    if (saveTabToCollection) {
                        runnable.run();
                        return;
                    } else {
                        if (runnable2 != null) {
                            runnable2.run();
                            return;
                        }
                        return;
                    }
                }
                return;
            }
        }
        runnable.run();
    }

    static /* synthetic */ void lambda$closeApiTab$10(Runnable runnable, DialogInterface dialogInterface) {
        if (runnable != null) {
            runnable.run();
        }
    }

    void tabLongMenu(final int i, final Runnable runnable) {
        TextView textView;
        AlertDialog[] alertDialogArr;
        final ApiTab apiTab = this.apiTabs.get(i);
        String[] strArr = {"复制新建", "复制cURL", "保存", "另存为", "重命名", "关闭", "强制关闭"};
        int i2 = 7;
        boolean z = true;
        boolean[] zArr = {true, true, true, apiTab.saved, true, true, true};
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f));
        TextView tv = this.ui.tv(this, "选择操作", 19.0f, this.ui.text, true);
        float f = 16.0f;
        tv.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
        col.addView(tv);
        AlertDialog[] alertDialogArr2 = new AlertDialog[1];
        int i3 = 0;
        while (i3 < i2) {
            final int i4 = i3;
            float f2 = f;
            TextView tv2 = this.ui.tv(this, strArr[i3], 16.0f, zArr[i3] ? this.ui.text : this.ui.sub, false);
            tv2.setPadding(this.ui.dp(this, f2), this.ui.dp(this, 14.0f), this.ui.dp(this, f2), this.ui.dp(this, 14.0f));
            if (!zArr[i4]) {
                textView = tv2;
                alertDialogArr = alertDialogArr2;
            } else {
                tv2.setClickable(z);
                final AlertDialog[] alertDialogArr3 = alertDialogArr2;
                textView = tv2;
                alertDialogArr = alertDialogArr2;
                textView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda217
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view) {
                        MainActivity.this.m568lambda$tabLongMenu$13$comyuezyucaptureMainActivity(alertDialogArr3, i4, apiTab, i, runnable, view);
                    }
                });
            }
            col.addView(textView);
            i3 = i4 + 1;
            alertDialogArr2 = alertDialogArr;
            f = 16.0f;
            i2 = 7;
            z = true;
        }
        AlertDialog create = dialogBuilder().setView(col).create();
        alertDialogArr2[0] = create;
        create.show();
    }

    /* renamed from: lambda$tabLongMenu$13$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m568lambda$tabLongMenu$13$comyuezyucaptureMainActivity(AlertDialog[] alertDialogArr, int i, final ApiTab apiTab, final int i2, final Runnable runnable, View view) {
        if (alertDialogArr[0] != null) {
            alertDialogArr[0].dismiss();
        }
        switch (i) {
            case 0:
                this.apiTabs.add(i2 + 1, apiTab.copy());
                persistTabs();
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已复制新建标签页");
                if (runnable != null) {
                    runnable.run();
                    break;
                }
                break;
            case 1:
                Record record = new Record();
                record.method = apiTab.method;
                record.url = apiTab.url;
                record.reqHeaders = parseHeaders(apiTab.headers);
                record.reqBody = apiTab.body.getBytes(StandardCharsets.UTF_8);
                copy("curl", Export.curl(record));
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("cURL 已复制");
                break;
            case 2:
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity(saveTabToCollection(apiTab) ? "已保存到API集合" : "保存失败：URL无效或存储异常");
                if (runnable != null) {
                    runnable.run();
                    break;
                }
                break;
            case 3:
                inputDialog("另存为（新名称）", apiTab.name, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda57
                    @Override // java.util.function.Consumer
                    public final void accept(Object obj) {
                        MainActivity.this.m566lambda$tabLongMenu$11$comyuezyucaptureMainActivity(apiTab, runnable, (String) obj);
                    }
                });
                break;
            case 4:
                inputDialog("重命名", apiTab.name, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda58
                    @Override // java.util.function.Consumer
                    public final void accept(Object obj) {
                        MainActivity.this.m567lambda$tabLongMenu$12$comyuezyucaptureMainActivity(apiTab, i2, runnable, (String) obj);
                    }
                });
                break;
            case 5:
                closeApiTab(i2, false, runnable);
                break;
            case 6:
                closeApiTab(i2, true, runnable);
                break;
        }
    }

    /* renamed from: lambda$tabLongMenu$11$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m566lambda$tabLongMenu$11$comyuezyucaptureMainActivity(ApiTab apiTab, Runnable runnable, String str) {
        ApiTab copy = apiTab.copy();
        copy.name = str.trim();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(saveTabToCollection(copy) ? "已另存为「" + copy.name + "」" : "另存失败");
        if (runnable != null) {
            runnable.run();
        }
    }

    /* renamed from: lambda$tabLongMenu$12$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m567lambda$tabLongMenu$12$comyuezyucaptureMainActivity(ApiTab apiTab, int i, Runnable runnable, String str) {
        apiTab.name = str.trim();
        persistTabs();
        if (i == this.activeTab) {
            this.apiDraftName = apiTab.name;
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已重命名为「" + tabDisplayName(apiTab) + "」");
        if (runnable != null) {
            runnable.run();
        }
    }

    void debugLongMenu(final Runnable runnable) {
        boolean z = !this.state.store.records.isEmpty();
        String[] strArr = {"调试", "清除", "新会话", "分享", "保存"};
        boolean[] zArr = {true, z, true, z, z};
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f));
        TextView tv = this.ui.tv(this, "选择操作", 19.0f, this.ui.text, true);
        tv.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
        col.addView(tv);
        final AlertDialog[] alertDialogArr = new AlertDialog[1];
        for (int i = 0; i < 5; i++) {
            TextView tv2 = this.ui.tv(this, strArr[i], 16.0f, zArr[i] ? this.ui.text : this.ui.sub, false);
            tv2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f));
            if (zArr[i]) {
                tv2.setClickable(true);
                final int cap1010i = i;
                tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda636
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view) {
                        MainActivity.this.m36lambda$debugLongMenu$16$comyuezyucaptureMainActivity(alertDialogArr, cap1010i, runnable, view);
                    }
                });
            }
            col.addView(tv2);
        }
        AlertDialog create = dialogBuilder().setView(col).create();
        alertDialogArr[0] = create;
        create.show();
    }

    /* renamed from: lambda$debugLongMenu$16$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m36lambda$debugLongMenu$16$comyuezyucaptureMainActivity(AlertDialog[] alertDialogArr, int i, final Runnable runnable, View view) {
        if (alertDialogArr[0] != null) {
            alertDialogArr[0].dismiss();
        }
        switch (i) {
            case 0:
                this.activeTab = -1;
                persistTabs();
                this.historyRecords = null;
                renderHome(true);
                break;
            case 1:
                confirm("清除记录", "清空当前调试列表全部记录？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda443
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m34lambda$debugLongMenu$14$comyuezyucaptureMainActivity(runnable);
                    }
                });
                break;
            case 2:
                confirm("新会话", "当前记录将先保存到历史，再开始新会话。继续？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda444
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m35lambda$debugLongMenu$15$comyuezyucaptureMainActivity(runnable);
                    }
                });
                break;
            case 3:
                shareHarRecords(new ArrayList(this.state.store.records), "yucapture.har");
                break;
            case 4:
                this.state.store.saveSession(this.state.historyDir);
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("会话已保存到历史记录");
                break;
        }
    }

    /* renamed from: lambda$debugLongMenu$14$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m34lambda$debugLongMenu$14$comyuezyucaptureMainActivity(Runnable runnable) {
        this.state.store.clear();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已清除");
        if (runnable != null) {
            runnable.run();
        }
    }

    /* renamed from: lambda$debugLongMenu$15$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m35lambda$debugLongMenu$15$comyuezyucaptureMainActivity(Runnable runnable) {
        if (!this.state.store.records.isEmpty()) {
            this.state.store.saveSession(this.state.historyDir);
        }
        this.state.store.currentSessionId = System.currentTimeMillis();
        this.state.store.records.clear();
        this.state.store.notifyChanged();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已开始新会话");
        if (runnable != null) {
            runnable.run();
        }
    }

    @Override // android.app.Activity
    protected void onSaveInstanceState(Bundle bundle) {
        super.onSaveInstanceState(bundle);
        if (this.state != null) {
            try {
                syncDraftToTab();
            } catch (Exception e) {
            }
        }
        bundle.putString("pendingExportKind", this.pendingExportKind);
        bundle.putBoolean("pendingHarSingle", this.pendingHarRecords != null);
        bundle.putString("page", this.page);
        bundle.putStringArrayList("pageStack", new ArrayList<>(this.pageStack));
        bundle.putString("filterText", this.filter.text);
        bundle.putBoolean("filterCase", this.filter.caseSensitive);
        bundle.putBoolean("filterRegex", this.filter.regex);
        bundle.putStringArrayList("filterMethods", new ArrayList<>(this.filter.methods));
        bundle.putIntegerArrayList("filterCodes", new ArrayList<>(this.filter.codeBuckets));
        bundle.putStringArrayList("filterTypes", new ArrayList<>(this.filter.types));
        bundle.putStringArrayList("filterSessions", new ArrayList<>(this.filter.sessions));
        bundle.putStringArrayList("filterProtocols", new ArrayList<>(this.filter.protocols));
        bundle.putBoolean("filterOnlyFailed", this.filter.onlyFailed);
        bundle.putBoolean("searchOpen", this.searchOpen);
        bundle.putLong("detailId", this.detail == null ? 0L : this.detail.id);
        bundle.putBoolean("detailResp", this.detailResp);
        bundle.putString("detailTab", this.detailTab);
        bundle.putString("apiDraftMethod", this.apiDraftMethod);
        bundle.putString("apiDraftUrl", this.apiDraftUrl);
        bundle.putString("apiDraftHeaders", this.apiDraftHeaders);
        bundle.putString("apiDraftBody", this.apiDraftBody);
        bundle.putString("apiDraftName", this.apiDraftName);
        bundle.putString("apiDraftScript", this.apiDraftScript);
        bundle.putString("apiFolder", this.apiFolder);
        bundle.putString("ruleSearch", this.ruleSearch);
        bundle.putString("apiAuthType", this.apiAuthType);
        bundle.putString("apiDoc", this.apiDoc);
        bundle.putString("apiTab", this.apiTab);
        bundle.putLong("historySessionId", this.historySessionId);
        bundle.putString("favSearch", this.favSearch);
        bundle.putString("favFilter", this.favFilter);
        bundle.putBoolean("favGroup", this.favGroup);
        bundle.putString("apiProtocol", this.apiProtocol);
        bundle.putInt("apiRedirects", this.apiRedirects);
        bundle.putBoolean("apiUseCookie", this.apiUseCookie);
        bundle.putBoolean("apiAutoSave", this.apiAutoSave);
        bundle.putString("apiProxy", this.apiProxy);
        bundle.putBoolean("apiWsMode", this.apiWsMode);
        bundle.putBoolean("apiDetail", this.apiDetail);
        bundle.putBoolean("apiComposerOpen", this.apiComposerOpen);
        bundle.putInt("activeTab", this.activeTab);
    }

    @Override // android.app.Activity
    protected void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        if (bundle != null) {
            this.pendingExportKind = bundle.getString("pendingExportKind", "");
            if (bundle.getBoolean("pendingHarSingle", false)) {
                this.pendingHarRecords = new ArrayList();
            }
            this.restoredPage = bundle.getString("page", null);
            ArrayList<String> stringArrayList = bundle.getStringArrayList("pageStack");
            if (stringArrayList != null) {
                this.pageStack.addAll(stringArrayList);
            }
            this.filter.text = bundle.getString("filterText", "");
            this.filter.caseSensitive = bundle.getBoolean("filterCase", false);
            this.filter.regex = bundle.getBoolean("filterRegex", false);
            ArrayList<String> stringArrayList2 = bundle.getStringArrayList("filterMethods");
            if (stringArrayList2 != null) {
                this.filter.methods.addAll(stringArrayList2);
            }
            ArrayList<Integer> integerArrayList = bundle.getIntegerArrayList("filterCodes");
            if (integerArrayList != null) {
                this.filter.codeBuckets.addAll(integerArrayList);
            }
            ArrayList<String> stringArrayList3 = bundle.getStringArrayList("filterTypes");
            if (stringArrayList3 != null) {
                this.filter.types.addAll(stringArrayList3);
            }
            ArrayList<String> stringArrayList4 = bundle.getStringArrayList("filterSessions");
            if (stringArrayList4 != null) {
                this.filter.sessions.addAll(stringArrayList4);
            }
            ArrayList<String> stringArrayList5 = bundle.getStringArrayList("filterProtocols");
            if (stringArrayList5 != null) {
                this.filter.protocols.addAll(stringArrayList5);
            }
            this.filter.onlyFailed = bundle.getBoolean("filterOnlyFailed", false);
            this.searchOpen = bundle.getBoolean("searchOpen", false);
            this.restoredDetailId = bundle.getLong("detailId", 0L);
            this.detailResp = bundle.getBoolean("detailResp", false);
            this.detailTab = bundle.getString("detailTab", "总览");
            this.apiDraftMethod = bundle.getString("apiDraftMethod", this.apiDraftMethod);
            this.apiDraftUrl = bundle.getString("apiDraftUrl", this.apiDraftUrl);
            this.apiDraftHeaders = bundle.getString("apiDraftHeaders", "");
            this.apiDraftBody = bundle.getString("apiDraftBody", "");
            this.apiDraftName = bundle.getString("apiDraftName", "");
            this.apiDraftScript = bundle.getString("apiDraftScript", "");
            this.apiFolder = bundle.getString("apiFolder", "全部");
            this.ruleSearch = bundle.getString("ruleSearch", "");
            this.apiAuthType = bundle.getString("apiAuthType", this.apiAuthType);
            this.apiDoc = bundle.getString("apiDoc", "");
            this.apiTab = bundle.getString("apiTab", this.apiTab);
            this.historySessionId = bundle.getLong("historySessionId", 0L);
            this.favSearch = bundle.getString("favSearch", "");
            this.favFilter = bundle.getString("favFilter", "全部");
            this.favGroup = bundle.getBoolean("favGroup", false);
            this.apiProtocol = bundle.getString("apiProtocol", this.apiProtocol);
            this.apiRedirects = Math.max(0, Math.min(10, bundle.getInt("apiRedirects", this.apiRedirects)));
            this.apiUseCookie = bundle.getBoolean("apiUseCookie", this.apiUseCookie);
            this.apiAutoSave = bundle.getBoolean("apiAutoSave", this.apiAutoSave);
            this.apiProxy = bundle.getString("apiProxy", this.apiProxy);
            this.apiWsMode = bundle.getBoolean("apiWsMode", this.apiWsMode);
            this.apiDetail = bundle.getBoolean("apiDetail", this.apiDetail);
            this.apiComposerOpen = bundle.getBoolean("apiComposerOpen", this.apiComposerOpen);
            this.restoredActiveTab = bundle.getInt("activeTab", -1);
        }
        this.state = AppState.get(this);
        if (this.restoredActiveTab >= 0) {
            loadTabs();
            if (this.restoredActiveTab < this.apiTabs.size()) {
                this.activeTab = this.restoredActiveTab;
                this.apiAuthVal = this.apiTabs.get(this.activeTab).authVal;
            }
        }
        Ui.scale = this.state.store.settings.displayScale;
        Ui.accentName = this.state.store.settings.accentName;
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda289
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m102lambda$onCreate$17$comyuezyucaptureMainActivity();
            }
        }).start();
        this.ui = new Ui(this, this.state.themeMode);
        this.root = new FrameLayout(this);
        this.root.setBackgroundColor(this.ui.bg);
        this.pageBox = this.ui.col(this);
        this.root.addView(this.pageBox, new FrameLayout.LayoutParams(-1, -1));
        this.notice = this.ui.tv(this, "", 13.0f, this.ui.dark ? -14606047 : -1, false);
        this.notice.setBackground(this.ui.round(this, this.ui.accent, 0, 20.0f));
        this.notice.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
        this.notice.setMaxLines(2);
        this.notice.setEllipsize(TextUtils.TruncateAt.END);
        this.notice.setMaxWidth(Math.min(this.ui.dp(this, 340.0f), getResources().getDisplayMetrics().widthPixels - this.ui.dp(this, 32.0f)));
        this.notice.setVisibility(8);
        FrameLayout.LayoutParams layoutParams = new FrameLayout.LayoutParams(-2, -2, 81);
        layoutParams.bottomMargin = this.ui.dp(this, 96.0f);
        this.root.addView(this.notice, layoutParams);
        this.root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda290
            @Override // android.view.View.OnApplyWindowInsetsListener
            public final WindowInsets onApplyWindowInsets(View view, WindowInsets windowInsets) {
                return MainActivity.lambda$onCreate$18(view, windowInsets);
            }
        });
        setContentView(this.root);
        applyBarColors();
        this.listener = new Store.Listener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda291
            @Override // com.yuez.yucapture.core.Store.Listener
            public final void onChanged() {
                MainActivity.this.m103lambda$onCreate$19$comyuezyucaptureMainActivity();
            }
        };
        this.state.store.addListener(this.listener);
        registerPipReceiver();
        if (Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(0, new OnBackInvokedCallback() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda292
                @Override // android.window.OnBackInvokedCallback
                public final void onBackInvoked() {
                    MainActivity.this.onBackPressed();
                }
            });
        }
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != 0) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 14);
        }
        this.myBpListener = new Rules.BreakpointListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda293
            @Override // com.yuez.yucapture.core.Rules.BreakpointListener
            public final void onPending(Rules.Pending pending) {
                MainActivity.this.m106lambda$onCreate$22$comyuezyucaptureMainActivity(pending);
            }
        };
        this.state.store.rules.bpListener = this.myBpListener;
        Ui.scale = this.state.store.settings.displayScale;
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda294
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.pruneHistory();
            }
        }, "yc-prune-history").start();
        if (this.restoredPage != null && !this.restoredPage.equals("home")) {
            if (this.restoredPage.equals("detail") && this.restoredDetailId != 0) {
                Iterator it = new ArrayList(this.state.store.records).iterator();
                while (true) {
                    if (!it.hasNext()) {
                        break;
                    }
                    Record record = (Record) it.next();
                    if (record.id == this.restoredDetailId) {
                        this.detail = record;
                        break;
                    }
                }
            }
            renderPage(this.restoredPage);
        } else {
            renderHome(true);
        }
        restoreHistoryAndDetailAsync();
        probeSystemCaSu(false);
        if (!this.state.store.settings.autoCapture || this.state.capturing) {
            return;
        }
        toggleCapture();
    }

    /* renamed from: lambda$onCreate$17$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m102lambda$onCreate$17$comyuezyucaptureMainActivity() {
        this.state.ensureCa();
    }

    static /* synthetic */ WindowInsets lambda$onCreate$18(View view, WindowInsets windowInsets) {
        view.setPadding(0, windowInsets.getSystemWindowInsetTop(), 0, windowInsets.getSystemWindowInsetBottom());
        return windowInsets;
    }

    /* renamed from: lambda$onCreate$19$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m103lambda$onCreate$19$comyuezyucaptureMainActivity() {
        if (this.refreshQueued) {
            return;
        }
        this.refreshQueued = true;
        this.handler.removeCallbacks(this.refreshRunnable);
        this.handler.postDelayed(this.refreshRunnable, 250L);
    }

    /* renamed from: lambda$onCreate$22$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m106lambda$onCreate$22$comyuezyucaptureMainActivity(final Rules.Pending pending) {
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda302
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m105lambda$onCreate$21$comyuezyucaptureMainActivity(pending);
            }
        });
    }

    /* renamed from: lambda$onCreate$21$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m105lambda$onCreate$21$comyuezyucaptureMainActivity(Rules.Pending pending) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("断点命中：" + pending.record.method + " " + pending.record.host);
        try {
            m449lambda$renderRules$512$comyuezyucaptureMainActivity(pending);
        } catch (Exception e) {
        }
    }

    void restoreHistoryAndDetailAsync() {
        final long j = this.historySessionId;
        final long j2 = this.restoredDetailId;
        if (j != 0 || (j2 != 0 && this.detail == null)) {
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda392
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m535x35f2e06(j, j2);
                }
            }, "yc-restore-state").start();
        }
    }

    /* JADX WARN: Removed duplicated region for block: B:19:0x003c A[EXC_TOP_SPLITTER, SYNTHETIC] */
    /* JADX WARN: Removed duplicated region for block: B:9:0x0023  */
    /* renamed from: lambda$restoreHistoryAndDetailAsync$24$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    /* synthetic */ void m535x35f2e06(final long j, final long j2) {
        List<Record> loadSession = null;
        Record record = null;
        Record record2 = null;
        if (j != 0) {
            try {
                loadSession = this.state.store.loadSession(this.state.historyDir, j);
            } catch (Exception e) {
            }
            if (j2 != 0 && this.detail == null) {
                if (loadSession != null) {
                    Iterator<Record> it = loadSession.iterator();
                    while (true) {
                        if (!it.hasNext()) {
                            break;
                        }
                        Record next = it.next();
                        if (next.id == j2) {
                            record2 = next;
                            break;
                        }
                    }
                }
                if (record2 == null) {
                    try {
                        Iterator<Record> it2 = this.state.store.loadFavorites(this.state.historyDir).iterator();
                        while (true) {
                            if (!it2.hasNext()) {
                                break;
                            }
                            Record next2 = it2.next();
                            if (next2.id == j2) {
                                record2 = next2;
                                break;
                            }
                        }
                        record = record2;
                    } catch (Exception e2) {
                    }
                    final List<Record> list = loadSession;
                    final Record record3 = record;
                    postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda173
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.this.m534x85877205(j, list, record3, j2);
                        }
                    });
                }
            }
            record = record2;
            final List list2 = loadSession;
            final Record record32 = record;
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda173
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m534x85877205(j, list2, record32, j2);
                }
            });
        }
        loadSession = null;
        if (j2 != 0) {
            if (loadSession != null) {
            }
            if (record2 == null) {
            }
        }
        record = record2;
        final List list22 = loadSession;
        final Record record322 = record;
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda173
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m534x85877205(j, list22, record322, j2);
            }
        });
    }

    /* renamed from: lambda$restoreHistoryAndDetailAsync$23$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m534x85877205(long j, List list, Record record, long j2) {
        if (j != 0 && this.historySessionId == j && this.historyRecords == null && list != null && !list.isEmpty()) {
            this.historyRecords = list;
            if (this.page.equals("home")) {
                renderHome(true);
            } else if (this.page.equals("historySession")) {
                renderPage(this.page);
            }
        }
        if (record != null && this.detail == null && this.restoredDetailId == j2) {
            this.detail = record;
            if (this.page.equals("detail")) {
                renderPage("detail");
            }
        }
    }

    @Override // android.app.Activity, android.content.ComponentCallbacks
    public void onConfigurationChanged(Configuration configuration) {
        super.onConfigurationChanged(configuration);
        boolean z = this.ui.dark;
        Ui ui = new Ui(this, this.state.themeMode);
        if (ui.dark != z) {
            this.ui = ui;
            this.root.setBackgroundColor(this.ui.bg);
            applyBarColors();
            refreshCurrentPage();
            if (this.page.equals("home")) {
                renderHome(true);
            }
        }
    }

    @Override // android.app.Activity
    protected void onResume() {
        super.onResume();
        if (this.page.equals("cert") || this.page.equals("enhance") || this.page.equals("certInstall") || System.currentTimeMillis() - this.caInstalledAt > 60000) {
            this.caInstalledFp = null;
        }
        if (this.page.equals("cert") || this.page.equals("enhance") || this.page.equals("certInstall")) {
            refreshCurrentPage();
        } else if (this.page.equals("home")) {
            renderHome(true);
        }
    }

    @Override // android.app.Activity
    protected void onDestroy() {
        this.handler.removeCallbacks(this.noticeHideRunnable);
        this.handler.removeCallbacks(this.searchRunnable);
        this.handler.removeCallbacks(this.refreshRunnable);
        this.handler.removeCallbacks(this.captureRenderRunnable);
        this.handler.removeCallbacks(this.captureStartCheckRunnable);
        this.refreshQueued = false;
        this.state.store.removeListener(this.listener);
        if (this.pipReceiver != null) {
            try {
                unregisterReceiver(this.pipReceiver);
            } catch (Exception e) {
            }
            this.pipReceiver = null;
        }
        if (this.state.store.rules.bpListener == this.myBpListener) {
            this.state.store.rules.bpListener = null;
        }
        super.onDestroy();
    }

    void applyBarColors() {
        getWindow().setStatusBarColor(this.ui.bg);
        getWindow().setNavigationBarColor(this.ui.bg);
        getWindow().getDecorView().setSystemUiVisibility(this.ui.dark ? 0 : 8208);
        applyNoticeColors();
    }

    void applyNoticeColors() {
        if (this.notice == null) {
            return;
        }
        this.notice.setTextColor(this.ui.dark ? -14606047 : -1);
        this.notice.setBackground(this.ui.round(this, this.ui.accent, 0, 20.0f));
    }

    /* JADX INFO: Access modifiers changed from: package-private */
    /* renamed from: showNotice, reason: merged with bridge method [inline-methods] */
    void showNotice(String str){m574lambda$writeToUri$85$comyuezyucaptureMainActivity(str);}
    public void m574lambda$writeToUri$85$comyuezyucaptureMainActivity(String str) {
        if (str == null || str.trim().isEmpty()) {
            str = "操作失败（无错误信息）";
        }
        this.notice.setText(str);
        this.notice.setVisibility(0);
        this.notice.setOnClickListener(null);
        this.handler.removeCallbacks(this.noticeHideRunnable);
        this.handler.postDelayed(this.noticeHideRunnable, 2600L);
    }

    void showUndoNotice(String str) {
        this.notice.setText(str + (this.deletedStack.size() > 1 ? "（共 " + this.deletedStack.size() + " 条可撤销）" : "") + " · 点此撤销");
        this.notice.setVisibility(0);
        this.notice.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda360
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m552lambda$showUndoNotice$25$comyuezyucaptureMainActivity(view);
            }
        });
        this.handler.removeCallbacks(this.noticeHideRunnable);
        this.handler.postDelayed(this.noticeHideRunnable, 4000L);
    }

    /* renamed from: lambda$showUndoNotice$25$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m552lambda$showUndoNotice$25$comyuezyucaptureMainActivity(View view) {
        Object[] poll = this.deletedStack.poll();
        if (poll != null) {
            Record record = (Record) poll[0];
            int intValue = ((Integer) poll[1]).intValue();
            if (!this.state.store.records.contains(record)) {
                int max = Math.max(0, Math.min(intValue, this.state.store.records.size()));
                this.state.store.unmarkDeleted(record);
                this.state.store.records.add(max, record);
            }
            if (this.page.equals("home")) {
                renderHome(true);
            }
            if (this.deletedStack.isEmpty()) {
                this.notice.setVisibility(8);
                this.handler.removeCallbacks(this.noticeHideRunnable);
            } else {
                showUndoNotice("已恢复 1 条");
            }
        }
    }

    void copy(String str, String str2) {
        if (str2 != null && str2.length() > 400000) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("内容过大（" + (str2.length() / 1024) + "KB），请改用导出文件");
            return;
        }
        try {
            ((ClipboardManager) getSystemService("clipboard")).setPrimaryClip(ClipData.newPlainText(str, str2));
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已复制");
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("复制失败：内容过大或剪贴板不可用");
        }
    }

    LinearLayout topBar(String str, String str2) {
        LinearLayout row = this.ui.row(this);
        row.setBackgroundColor(this.ui.bar);
        row.setPadding(this.ui.dp(this, 8.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 6.0f));
        return row;
    }

    /* JADX WARN: Can't fix incorrect switch cases order, some code will duplicate */
    static String iconDesc(String str) {
        char c;
        switch (str.hashCode()) {
            case -1274492040:
                if (str.equals("filter")) {
                    c = '\r';
                    break;
                }
                c = 65535;
                break;
            case -906336856:
                if (str.equals("search")) {
                    c = 1;
                    break;
                }
                c = 65535;
                break;
            case -838595071:
                if (str.equals("upload")) {
                    c = 18;
                    break;
                }
                c = 65535;
                break;
            case 120:
                if (str.equals("x")) {
                    c = 2;
                    break;
                }
                c = 65535;
                break;
            case 100913:
                if (str.equals("eye")) {
                    c = 19;
                    break;
                }
                c = 65535;
                break;
            case 106079:
                if (str.equals("key")) {
                    c = ' ';
                    break;
                }
                c = 65535;
                break;
            case 3015911:
                if (str.equals("back")) {
                    c = 0;
                    break;
                }
                c = 65535;
                break;
            case 3050020:
                if (str.equals("cert")) {
                    c = 31;
                    break;
                }
                c = 65535;
                break;
            case 3052502:
                if (str.equals("chev")) {
                    c = 27;
                    break;
                }
                c = 65535;
                break;
            case 3059573:
                if (str.equals("copy")) {
                    c = '\b';
                    break;
                }
                c = 65535;
                break;
            case 3089482:
                if (str.equals("dots")) {
                    c = 24;
                    break;
                }
                c = 65535;
                break;
            case 3108362:
                if (str.equals("edit")) {
                    c = '\n';
                    break;
                }
                c = 65535;
                break;
            case 3168655:
                if (str.equals("gear")) {
                    c = 30;
                    break;
                }
                c = 65535;
                break;
            case 3327275:
                if (str.equals("lock")) {
                    c = 20;
                    break;
                }
                c = 65535;
                break;
            case 3347807:
                if (str.equals("menu")) {
                    c = 15;
                    break;
                }
                c = 65535;
                break;
            case 3357525:
                if (str.equals("more")) {
                    c = 5;
                    break;
                }
                c = 65535;
                break;
            case 3443508:
                if (str.equals("play")) {
                    c = 6;
                    break;
                }
                c = 65535;
                break;
            case 3444122:
                if (str.equals("plus")) {
                    c = 11;
                    break;
                }
                c = 65535;
                break;
            case 3536286:
                if (str.equals("sort")) {
                    c = 14;
                    break;
                }
                c = 65535;
                break;
            case 3540562:
                if (str.equals("star")) {
                    c = 4;
                    break;
                }
                c = 65535;
                break;
            case 94627080:
                if (str.equals("check")) {
                    c = '\f';
                    break;
                }
                c = 65535;
                break;
            case 103901296:
                if (str.equals("minus")) {
                    c = 26;
                    break;
                }
                c = 65535;
                break;
            case 106440182:
                if (str.equals("pause")) {
                    c = 7;
                    break;
                }
                c = 65535;
                break;
            case 106748508:
                if (str.equals("plane")) {
                    c = 29;
                    break;
                }
                c = 65535;
                break;
            case 109400031:
                if (str.equals("share")) {
                    c = '\t';
                    break;
                }
                c = 65535;
                break;
            case 110621496:
                if (str.equals("trash")) {
                    c = 3;
                    break;
                }
                c = 65535;
                break;
            case 742820850:
                if (str.equals("chev-up")) {
                    c = 22;
                    break;
                }
                c = 65535;
                break;
            case 885762105:
                if (str.equals("chev-down")) {
                    c = 21;
                    break;
                }
                c = 65535;
                break;
            case 926934164:
                if (str.equals("history")) {
                    c = 28;
                    break;
                }
                c = 65535;
                break;
            case 1085444827:
                if (str.equals("refresh")) {
                    c = 16;
                    break;
                }
                c = 65535;
                break;
            case 1427818632:
                if (str.equals("download")) {
                    c = 17;
                    break;
                }
                c = 65535;
                break;
            case 1701556581:
                if (str.equals("chev-right")) {
                    c = 23;
                    break;
                }
                c = 65535;
                break;
            case 2005378358:
                if (str.equals("bookmark")) {
                    c = 25;
                    break;
                }
                c = 65535;
                break;
            default:
                c = 65535;
                break;
        }
        switch (c) {
            case 0:
                return "返回";
            case 1:
                return "搜索";
            case 2:
                return "关闭";
            case 3:
                return "删除";
            case 4:
                return "收藏";
            case 5:
                return "更多";
            case 6:
                return "开始";
            case 7:
                return "暂停";
            case '\b':
                return "复制";
            case '\t':
                return "分享";
            case '\n':
                return "编辑";
            case 11:
                return "新建";
            case '\f':
                return "确认";
            case '\r':
                return "筛选";
            case 14:
                return "排序";
            case 15:
                return "菜单";
            case 16:
                return "刷新";
            case 17:
                return "下载";
            case 18:
                return "上传";
            case 19:
                return "查看";
            case 20:
                return "锁定";
            case 21:
                return "展开";
            case 22:
                return "收起";
            case 23:
                return "进入";
            case 24:
                return "更多";
            case 25:
                return "收藏";
            case 26:
                return "减少";
            case 27:
                return "进入";
            case 28:
                return "历史";
            case 29:
                return "抓包";
            case 30:
                return "设置";
            case BERTags.DATE /* 31 */:
                return "证书";
            case ' ':
                return "密钥";
            default:
                return str;
        }
    }

    View iconBtn(String str, int i, final Runnable runnable) {
        FrameLayout frameLayout = new FrameLayout(this);
        int dp = this.ui.dp(this, 38.0f);
        frameLayout.setLayoutParams(new LinearLayout.LayoutParams(dp, dp));
        float f = 20;
        frameLayout.addView(new IconView(this, str, i, f), new FrameLayout.LayoutParams(this.ui.dp(this, f), this.ui.dp(this, f), 17));
        frameLayout.setClickable(true);
        frameLayout.setContentDescription(iconDesc(str));
        TypedValue typedValue = new TypedValue();
        getTheme().resolveAttribute(R.attr.selectableItemBackgroundBorderless, typedValue, true);
        frameLayout.setBackgroundResource(typedValue.resourceId);
        frameLayout.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda620
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                runnable.run();
            }
        });
        return frameLayout;
    }

    Switch topSwitch(boolean z) {
        Switch switchView = this.ui.switchView(this, z);
        LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(-2, -2);
        layoutParams.leftMargin = this.ui.dp(this, 6.0f);
        layoutParams.rightMargin = this.ui.dp(this, 14.0f);
        switchView.setLayoutParams(layoutParams);
        return switchView;
    }

    TextView addTitle(LinearLayout linearLayout, String str, String str2) {
        TextView textView;
        LinearLayout col = this.ui.col(this);
        col.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        col.setPadding(this.ui.dp(this, 12.0f), 0, 0, 0);
        col.addView(this.ui.tv(this, str, 20.0f, this.ui.text, true));
        if (str2 != null && !str2.isEmpty()) {
            textView = this.ui.tv(this, str2, 12.0f, this.ui.accentText, false);
            col.addView(textView);
        } else {
            textView = null;
        }
        linearLayout.addView(col);
        return textView;
    }

    ScrollView scroll(View view) {
        ScrollView scrollView = new ScrollView(this);
        scrollView.setVerticalScrollBarEnabled(false);
        scrollView.setLayoutParams(new LinearLayout.LayoutParams(-1, 0, 1.0f));
        scrollView.addView(view);
        return scrollView;
    }

    void saveHomeScroll() {
        if (this.homeList != null && this.homeList.getParent() != null && this.homeAdapter != null && this.homeAdapter.getCount() > 0) {
            this.homeScrollPos = this.homeList.getFirstVisiblePosition();
            View childAt = this.homeList.getChildAt(0);
            this.homeScrollOffset = childAt != null ? childAt.getTop() - this.homeList.getPaddingTop() : 0;
        }
    }

    void restoreHomeScroll() {
        if (this.homeList == null || this.homeAdapter == null || this.homeAdapter.getCount() == 0) {
            return;
        }
        int max = Math.max(0, Math.min(this.homeScrollPos, this.homeAdapter.getCount() - 1));
        if (max > 0 || this.homeScrollOffset != 0) {
            this.homeList.setSelectionFromTop(max, this.homeScrollOffset);
        }
    }

    List<Object> buildHomeItems() {
        ArrayList arrayList = new ArrayList();
        if (!this.state.store.settings.groupByDomain) {
            arrayList.addAll(this.viewRecords);
            return arrayList;
        }
        LinkedHashMap linkedHashMap = new LinkedHashMap();
        for (Record record : this.viewRecords) {
            ((List) linkedHashMap.computeIfAbsent(record.host == null ? "" : record.host, new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda91
                @Override // java.util.function.Function
                public final Object apply(Object obj) {
                    return MainActivity.lambda$buildHomeItems$27((String) obj);
                }
            })).add(record);
        }
        ArrayList<Map.Entry> arrayList2 = new ArrayList(linkedHashMap.entrySet());
        arrayList2.sort(new Comparator() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda92
            @Override // java.util.Comparator
            public final int compare(Object obj, Object obj2) {
                int compare;
                compare = Long.compare(((List) ((Map.Entry) obj2).getValue()).stream().mapToLong(new ToLongFunction() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda275
                    @Override // java.util.function.ToLongFunction
                    public final long applyAsLong(Object obj3) {
                        long j;
                        j = ((Record) obj3).reqStart;
                        return j;
                    }
                }).max().orElse(0L), ((List) ((Map.Entry) obj).getValue()).stream().mapToLong(new ToLongFunction() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda276
                    @Override // java.util.function.ToLongFunction
                    public final long applyAsLong(Object obj3) {
                        long j;
                        j = ((Record) obj3).reqStart;
                        return j;
                    }
                }).max().orElse(0L));
                return compare;
            }
        });
        for (Map.Entry entry : arrayList2) {
            String str = (String) entry.getKey();
            boolean contains = this.collapsedHosts.contains(str);
            arrayList.add((str.isEmpty() ? "（无域名）" : str) + "  ·  " + ((List) entry.getValue()).size() + " 条  " + (contains ? "▸" : "▾") + "\u0001" + str);
            if (!contains) {
                arrayList.addAll((Collection) entry.getValue());
            }
        }
        return arrayList;
    }

    static /* synthetic */ List lambda$buildHomeItems$27(String str) {
        return new ArrayList();
    }

    void renderHome(boolean z) {
        String str;
        this.viewRecords = Query.apply(new ArrayList(this.historyRecords != null ? this.historyRecords : this.state.store.records), this.filter, this.state.store.settings.sortField, this.state.store.settings.sortReverse);
        if (this.viewRecords.isEmpty()) {
            str = "";
        } else {
            str = (this.historyRecords != null ? "历史视图 · " : "") + "共 " + this.viewRecords.size() + " 项";
        }
        boolean z2 = caInstalled() || RootMode.systemCertInstalled(this.state);
        String str2 = this.state.capturing + "|" + this.state.store.recordPaused + "|" + this.state.store.settings.decrypt + "|" + z2 + "|" + this.searchOpen + "|" + (this.historyRecords != null) + "|" + this.viewRecords.isEmpty() + "|" + this.state.store.settings.groupByDomain + "|" + this.state.store.settings.swipeDelete + "|" + this.filter.regex + "|" + (this.filter.regexError != null ? this.filter.regexError : "") + "|" + (!this.filter.isEmpty() && this.filter.text.isEmpty());
        String str3 = this.filter.text + "|" + this.filter.caseSensitive + "|" + this.filter.regex + "|" + this.filter.methods + "|" + this.filter.codeBuckets + "|" + this.filter.types + "|" + this.filter.sessions + "|" + this.filter.protocols + "|" + this.filter.onlyFailed + "|" + this.state.store.settings.sortField + "|" + this.state.store.settings.sortReverse + "|" + (this.historyRecords != null ? this.historySessionId : -1L);
        if (!str3.equals(this.homeListSig)) {
            this.homeListSig = str3;
            this.homeScrollPos = 0;
            this.homeScrollOffset = 0;
        }
        if (this.rowSwiping && !z) {
            this.homeRefreshDeferred = true;
            return;
        }
        if (!z && this.page.equals("home") && this.homeList != null && this.homeList.getParent() != null && this.homeAdapter != null && str2.equals(this.homeSignature) && !this.viewRecords.isEmpty()) {
            saveHomeScroll();
            this.homeItems.clear();
            this.homeItems.addAll(buildHomeItems());
            if (this.homeSubtitle != null) {
                this.homeSubtitle.setText(str);
            }
            this.homeAdapter.notifyDataSetChanged();
            restoreHomeScroll();
            return;
        }
        saveHomeScroll();
        this.page = "home";
        this.homeSignature = str2;
        this.pageBox.removeAllViews();
        LinearLayout linearLayout = topBar("抓包", null);
        linearLayout.addView(iconBtn("menu", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda183
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.openDrawer();
            }
        }));
        this.homeSubtitle = addTitle(linearLayout, "调试", null);
        // Reqable 顶栏：调试+钥匙，右垃圾桶三点（无搜索键，搜索在三点菜单）
        linearLayout.getChildAt(1).setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
        linearLayout.addView(iconBtn("key", this.ui.text, () -> gotoPage("cert")));
        Space hsp = new Space(this); hsp.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1.0f)); linearLayout.addView(hsp);
        linearLayout.addView(iconBtn("trash", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda184
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m418lambda$renderHome$33$comyuezyucaptureMainActivity();
            }
        }));
        linearLayout.addView(iconBtn("dots", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda185
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.openOverflow();
            }
        }));
        this.pageBox.addView(linearLayout);
        if (!this.state.capturing && (!this.state.store.settings.decrypt || !z2)) {
            LinearLayout row = this.ui.row(this);
            row.setBackgroundColor(this.ui.warn);
            row.setPadding(this.ui.dp(this, 19.0f), this.ui.dp(this, 11.0f), this.ui.dp(this, 19.0f), this.ui.dp(this, 11.0f));
            TextView tv = this.ui.tv(this, "启用增强模式", 16.0f, -1, false);
            tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            row.addView(tv);
            row.addView(new IconView(this, "arrow-right", -1, 22.0f));
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda186
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m419lambda$renderHome$34$comyuezyucaptureMainActivity(view);
                }
            });
            this.pageBox.addView(row);
        }
        if (this.state.capturing && this.state.store.recordPaused && this.historyRecords == null) {
            LinearLayout row2 = this.ui.row(this);
            row2.setBackgroundColor(this.ui.warn);
            row2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 11.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 11.0f));
            TextView tv2 = this.ui.tv(this, "已暂停记录：流量继续直通转发，不生成新记录。点此恢复记录", 13.5f, -1, true);
            tv2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            row2.addView(tv2);
            row2.addView(new IconView(this, "play", -1, 20.0f));
            row2.setClickable(true);
            row2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda187
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m420lambda$renderHome$35$comyuezyucaptureMainActivity(view);
                }
            });
            this.pageBox.addView(row2);
        }
        if (this.searchOpen) {
            this.pageBox.addView(searchRow());
        }
        if (this.filter.regex && !this.filter.text.isEmpty() && this.filter.regexError != null && !this.filter.regexError.isEmpty()) {
            LinearLayout row3 = this.ui.row(this);
            row3.setBackgroundColor(this.ui.warn);
            row3.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 9.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 9.0f));
            TextView tv3 = this.ui.tv(this, "正则表达式无效：" + this.filter.regexError + "（无匹配结果，修正后自动恢复）", 13.0f, -1, false);
            tv3.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            row3.addView(tv3);
            this.pageBox.addView(row3);
        }
        if (!this.filter.isEmpty() && this.filter.text.isEmpty()) {
            this.pageBox.addView(filterSummaryRow());
        }
        FrameLayout frameLayout = new FrameLayout(this);
        frameLayout.setLayoutParams(new LinearLayout.LayoutParams(-1, 0, 1.0f));
        if (this.viewRecords.isEmpty()) {
            this.homeList = null;
            this.homeAdapter = null;
            this.homeItems.clear();
            View emptyHome = emptyHome();
            emptyHome.setLayoutParams(new FrameLayout.LayoutParams(-1, -1));
            frameLayout.addView(emptyHome);
        } else {
            this.homeItems.clear();
            this.homeItems.addAll(buildHomeItems());
            List<Object> list = this.homeItems;
            ListView listView = new ListView(this);
            listView.setVerticalScrollBarEnabled(false);
            listView.setDivider(new ColorDrawable(this.ui.line));
            listView.setDividerHeight(Math.max(1, this.ui.dp(this, 0.6f)));
            listView.setBackgroundColor(this.ui.bg);
            this.homeList = listView;
            this.homeAdapter = new AnonymousClass1(list);
            listView.setAdapter((ListAdapter) this.homeAdapter);
            listView.setLayoutParams(new FrameLayout.LayoutParams(-1, -1));
            frameLayout.addView(listView);
            restoreHomeScroll();
        }
        if(!this.multiMode)frameLayout.addView(fab());
        this.pageBox.addView(frameLayout);
        if(this.multiMode)this.pageBox.addView(multiBar());
    }
    android.view.View multiBar(){
        LinearLayout bar=this.ui.row(this);
        bar.setBackgroundColor(this.ui.bar);
        bar.setPadding(this.ui.dp(this,8.0f),this.ui.dp(this,6.0f),this.ui.dp(this,8.0f),this.ui.dp(this,6.0f));
        java.util.List<Record> sel=new java.util.ArrayList<>();
        for(Record r:this.viewRecords)if(this.multiSelected.contains(r.id))sel.add(r);
        String[][] acts={{"已选 "+sel.size(),"count"},{"全选","all"},{"收藏","fav"},{"删除","del"},{"重放","replay"},{"退出","exit"}};
        for(String[] a:acts){
            TextView t=this.ui.chipView(this,a[0],"count".equals(a[1]));
            t.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f));
            t.setGravity(17);
            final String kind=a[1];
            t.setOnClickListener(v->multiAction(kind,sel));
            bar.addView(t);
        }
        return bar;
    }
    void multiAction(String kind,java.util.List<Record> sel){
        if("count".equals(kind))return;
        if("exit".equals(kind)){this.multiMode=false;this.multiSelected.clear();renderHome(true);return;}
        if("all".equals(kind)){
            if(this.multiSelected.size()>=this.viewRecords.size())this.multiSelected.clear();
            else for(Record r:this.viewRecords)this.multiSelected.add(r.id);
            renderHome(true);return;
        }
        if(sel.isEmpty()){showNotice("先勾选记录");return;}
        if("fav".equals(kind)){
            int n=0;for(Record r:sel){if(!r.favorite){r.favorite=true;saveFavoriteCached(r);n++;}}
            showNotice("已收藏 "+n+" 条");renderHome(true);return;
        }
        if("del".equals(kind)){
            confirm("删除所选","删除所选 "+sel.size()+" 条记录？收藏记录会保留。",()->{
                int n=0;for(Record r:sel){if(!r.favorite){this.state.store.markDeleted(r);this.state.store.records.remove(r);this.multiSelected.remove(r.id);n++;}}
                showNotice("已删除 "+n+" 条");renderHome(true);
            });return;
        }
        if("replay".equals(kind)){
            java.util.List<Record> src=new java.util.ArrayList<>();
            for(Record r:sel){
                if(r.url!=null&&(r.url.startsWith("http://")||r.url.startsWith("https://"))
                        &&r.method!=null&&r.method.matches("[A-Z]{2,10}"))src.add(r);
                if(src.size()>=50)break;
            }
            if(src.isEmpty()){showNotice("所选没有可重放的请求");return;}
            confirm("重放所选","按列表顺序重放所选 "+src.size()+" 条请求？",()->{
                showNotice("重放所选中 0/"+src.size());
                new Thread(()->{
                    int ok=0;
                    for(int i=0;i<src.size();i++){
                        Record r=src.get(i);
                        Record send=Sender.send(this.state.store,r.method,r.url,r.reqHeaders,r.reqBody,
                            (this.state.capturing&&"VPN".equals(this.state.mode))?this.state.vpnProtector:null,
                            this.state.proxy.senderFactory());
                        if(send.statusCode>0)ok++;
                        final int done=i+1;
                        postAlive(()->showNotice("重放所选中 "+done+"/"+src.size()));
                    }
                    final int okF=ok;
                    saveReplayTask(src,okF);
                    postAlive(()->{showNotice("重放所选完成：成功 "+okF+"/"+src.size());renderHome(true);});
                }).start();
            });
        }
    }

    /* renamed from: lambda$renderHome$33$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m418lambda$renderHome$33$comyuezyucaptureMainActivity() {
        if (this.historyRecords != null) {
            boolean z = this.historySessionId != 0;
            confirm(z ? "删除历史会话" : "清空导入记录", z ? "删除该历史会话文件并退出历史视图？" : "清空导入的 HAR 记录并退出该视图？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda456
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m416lambda$renderHome$31$comyuezyucaptureMainActivity(z);
                }
            });
        } else {
            confirm("清空记录", "清空当前列表全部记录？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda457
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m417lambda$renderHome$32$comyuezyucaptureMainActivity();
                }
            });
        }
    }

    /* renamed from: lambda$renderHome$31$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m416lambda$renderHome$31$comyuezyucaptureMainActivity(boolean z) {
        if (z) {
            this.state.store.deleteSession(this.state.historyDir, this.historySessionId);
        }
        this.historyRecords = null;
        this.historySessionId = 0L;
        renderHome(true);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(z ? "已删除该历史会话" : "已清空导入记录");
    }

    /* renamed from: lambda$renderHome$32$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m417lambda$renderHome$32$comyuezyucaptureMainActivity() {
        this.state.store.clear();
        renderHome(true);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已清空");
    }

    /* renamed from: lambda$renderHome$34$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m419lambda$renderHome$34$comyuezyucaptureMainActivity(View view) {
        gotoPage("enhance");
    }

    /* renamed from: lambda$renderHome$35$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m420lambda$renderHome$35$comyuezyucaptureMainActivity(View view) {
        toggleRecordPaused();
    }

    /* renamed from: com.yuez.yucapture.MainActivity$1, reason: invalid class name */
    class AnonymousClass1 extends BaseAdapter {
        final /* synthetic */ List val$items;

        AnonymousClass1(List list) {
            this.val$items = list;
        }

        @Override // android.widget.Adapter
        public int getCount() {
            return this.val$items.size();
        }

        @Override // android.widget.Adapter
        public Object getItem(int i) {
            return this.val$items.get(i);
        }

        @Override // android.widget.Adapter
        public long getItemId(int i) {
            Object obj = this.val$items.get(i);
            return obj instanceof Record ? ((Record) obj).id : i;
        }

        @Override // android.widget.BaseAdapter, android.widget.Adapter
        public int getViewTypeCount() {
            return 2;
        }

        @Override // android.widget.BaseAdapter, android.widget.Adapter
        public int getItemViewType(int i) {
            return !(this.val$items.get(i) instanceof Record) ? 1 : 0;
        }

        @Override // android.widget.BaseAdapter, android.widget.ListAdapter
        public boolean isEnabled(int i) {
            return true;
        }

        @Override // android.widget.Adapter
        public View getView(int i, View view, ViewGroup viewGroup) {
            TextView tv = null;
            Object obj = this.val$items.get(i);
            if (obj instanceof String) {
                if (view instanceof TextView) {
                    tv = (TextView) view;
                } else {
                    tv = MainActivity.this.ui.tv(MainActivity.this, "", 12.0f, MainActivity.this.ui.sub, true);
                    tv.setBackgroundColor(MainActivity.this.ui.chip);
                    tv.setPadding(MainActivity.this.ui.dp(MainActivity.this, 16.0f), MainActivity.this.ui.dp(MainActivity.this, 6.0f), MainActivity.this.ui.dp(MainActivity.this, 16.0f), MainActivity.this.ui.dp(MainActivity.this, 6.0f));
                }
                String str = (String) obj;
                final int indexOf = str.indexOf(1);
                tv.setText(indexOf >= 0 ? str.substring(0, indexOf) : str);
                tv.setClickable(true);
                tv.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$1$$ExternalSyntheticLambda0
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view2) {
                        MainActivity.AnonymousClass1.this.m577lambda$getView$0$comyuezyucaptureMainActivity$1(indexOf, str, view2);
                    }
                });
                return tv;
            }
            if (view == null || !(view.getTag() instanceof Object[])) {
                view = MainActivity.this.createRecordRowView();
            }
            MainActivity.this.bindRecordRow(view, (Record) obj);
            return view;
        }

        /* renamed from: lambda$getView$0$com-yuez-yucapture-MainActivity$1, reason: not valid java name */
        /* synthetic */ void m577lambda$getView$0$comyuezyucaptureMainActivity$1(int i, String str, View view) {
            if (i < 0) {
                return;
            }
            String substring = str.substring(i + 1);
            if (!MainActivity.this.collapsedHosts.remove(substring)) {
                MainActivity.this.collapsedHosts.add(substring);
            }
            MainActivity.this.homeItems.clear();
            MainActivity.this.homeItems.addAll(MainActivity.this.buildHomeItems());
            if (MainActivity.this.homeAdapter != null) {
                MainActivity.this.homeAdapter.notifyDataSetChanged();
            }
        }
    }

    View emptyHome() {
        // Reqable 空态：中央加号/已选应用图标 + 点击右下角按钮启动调试
        LinearLayout col = this.ui.col(this);
        col.setBackgroundColor(this.ui.bg);
        col.setGravity(17);
        if (this.filter.isEmpty() && this.historyRecords == null) {
            FrameLayout center = new FrameLayout(this);
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(this.ui.dp(this, 56.0f), this.ui.dp(this, 56.0f));
            clp.gravity = 1; center.setLayoutParams(clp);
            boolean shown = false;
            try {
                if (!this.state.store.settings.captureAllApps && !this.state.store.settings.selectedApps.isEmpty()) {
                    String pkg = this.state.store.settings.selectedApps.iterator().next();
                    android.graphics.drawable.Drawable d = getPackageManager().getApplicationIcon(pkg);
                    ImageView iv = new ImageView(this); iv.setImageDrawable(d);
                    center.addView(iv, new FrameLayout.LayoutParams(-1, -1));
                    shown = true;
                }
            } catch (Exception ignored) {}
            if (!shown) center.addView(new IconView(this, "plus", this.ui.sub, 40.0f),
                new FrameLayout.LayoutParams(this.ui.dp(this, 40.0f), this.ui.dp(this, 40.0f), 17));
            center.setClickable(true);
            center.setContentDescription("选择应用程序");
            center.setOnClickListener(v -> gotoPage("apps"));
            if (!this.state.capturing) col.addView(center);
            TextView hint = this.ui.tv(this, this.state.capturing ? "正在等待请求..." : "点击右下角按钮启动调试", 14.0f, this.ui.sub, false);
            hint.setGravity(17);
            LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(-2, -2);
            hlp.gravity = 1; hlp.topMargin = this.ui.dp(this, this.state.capturing ? 0.0f : 14.0f);
            hint.setLayoutParams(hlp);
            col.addView(hint);
        }
        if (!this.filter.isEmpty()) {
            TextView chipView = this.ui.chipView(this, "无匹配记录 · 清除搜索与筛选", true);
            LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(-2, -2);
            lp2.gravity = 1; lp2.topMargin = this.ui.dp(this, 14.0f);
            chipView.setLayoutParams(lp2);
            chipView.setOnClickListener(v->{ this.filter=new Query.Filter(); this.searchOpen=false; renderHome(true); });
            col.addView(chipView);
        }
        return col;
    }

    /* renamed from: lambda$emptyHome$36$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m63lambda$emptyHome$36$comyuezyucaptureMainActivity(View view) {
        this.filter = new Query.Filter();
        this.searchOpen = false;
        renderHome(true);
    }

    View fab() {
        // Reqable 悬浮球重绘: 56dp 圆+柔阴影, 白纸飞机尖朝右上带折线, 停止态斜杠带底色描边切开飞机
        final boolean capturing = this.state.capturing;
        final int bgColor = capturing ? 0xFF7AC74F : 0xFFF5B544;
        View btn = new View(this) {
            @Override protected void onDraw(android.graphics.Canvas cv) {
                float w = getWidth(), h = getHeight();
                android.graphics.Paint p = new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);
                p.setColor(bgColor);
                cv.drawCircle(w / 2f, h / 2f, w / 2f, p);
                // 纸飞机: 24 网格, 尖(20,4) 尾下(14.5,20) 折点(10.5,13.5) 尾左(4,10.5)
                float box = w * 0.74f, ox = (w - box) / 2f, oy = (h - box) / 2f, u = box / 24f;
                android.graphics.Path plane = new android.graphics.Path();
                plane.moveTo(ox + 20 * u, oy + 4 * u);
                plane.lineTo(ox + 14.5f * u, oy + 20 * u);
                plane.lineTo(ox + 10.5f * u, oy + 13.5f * u);
                plane.lineTo(ox + 4 * u, oy + 10.5f * u);
                plane.close();
                p.setColor(0xFFFFFFFF);
                cv.drawPath(plane, p);
                // 下折面略暗, 分出纸面层次
                android.graphics.Path fold = new android.graphics.Path();
                fold.moveTo(ox + 20 * u, oy + 4 * u);
                fold.lineTo(ox + 14.5f * u, oy + 20 * u);
                fold.lineTo(ox + 10.5f * u, oy + 13.5f * u);
                fold.close();
                p.setColor(0xE6FFFFFF);
                cv.drawPath(fold, p);
                // 折线: 底色细线 折点->尖
                p.setStyle(android.graphics.Paint.Style.STROKE);
                p.setStrokeCap(android.graphics.Paint.Cap.ROUND);
                p.setColor(bgColor);
                p.setStrokeWidth(1.4f * u);
                cv.drawLine(ox + 10.5f * u, oy + 13.5f * u, ox + 20 * u, oy + 4 * u, p);
                if (!capturing) {
                    // 斜杠: 先底色粗描边切开飞机, 再白线
                    float x1 = ox + 4.5f * u, y1 = oy + 4.5f * u, x2 = ox + 19.5f * u, y2 = oy + 19.5f * u;
                    p.setColor(bgColor); p.setStrokeWidth(3.2f * u);
                    cv.drawLine(x1, y1, x2, y2, p);
                    p.setColor(0xFFFFFFFF); p.setStrokeWidth(2.2f * u);
                    cv.drawLine(x1, y1, x2, y2, p);
                }
            }
        };
        btn.setElevation(0.0f); // 全App无阴影口径 vc742
        btn.setOutlineProvider(new android.view.ViewOutlineProvider() {
            @Override public void getOutline(View v, android.graphics.Outline o) {
                o.setOval(0, 0, v.getWidth(), v.getHeight());
            }
        });
        btn.setClipToOutline(true);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(this.ui.dp(this, 56.0f), this.ui.dp(this, 56.0f), 8388693);
        lp.setMargins(0, 0, this.ui.dp(this, 16.0f), this.ui.dp(this, 16.0f));
        btn.setLayoutParams(lp);
        btn.setClickable(true);
        btn.setContentDescription(capturing ? "停止抓包" : "开始抓包");
        btn.setOnClickListener(v -> toggleCapture());
        return btn;
    }

    /* renamed from: lambda$fab$37$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m64lambda$fab$37$comyuezyucaptureMainActivity(View view) {
        toggleCapture();
    }

    View searchRow() {
        LinearLayout row = this.ui.row(this);
        row.setBackgroundColor(this.ui.bar);
        row.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 6.0f), this.ui.dp(this, 8.0f));
        final EditText input = this.ui.input(this, "搜索内容（域名/路径/头/体）", this.filter.text);
        input.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        input.setSingleLine(true);
        input.post(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda379
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m545lambda$searchRow$38$comyuezyucaptureMainActivity(input);
            }
        });
        input.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.2
            @Override // android.text.TextWatcher
            public void beforeTextChanged(CharSequence charSequence, int i, int i2, int i3) {
            }

            @Override // android.text.TextWatcher
            public void onTextChanged(CharSequence charSequence, int i, int i2, int i3) {
                MainActivity.this.filter.text = charSequence.toString();
                MainActivity.this.searchCursor = i + i2;
                MainActivity.this.handler.removeCallbacks(MainActivity.this.searchRunnable);
                MainActivity.this.handler.postDelayed(MainActivity.this.searchRunnable, 400L);
            }

            @Override // android.text.TextWatcher
            public void afterTextChanged(Editable editable) {
            }
        });
        row.addView(input);
        TextView chipView = this.ui.chipView(this, "Aa", this.filter.caseSensitive);
        chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda380
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m546lambda$searchRow$39$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView);
        TextView chipView2 = this.ui.chipView(this, ".*", this.filter.regex);
        chipView2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda381
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m547lambda$searchRow$40$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView2);
        row.addView(iconBtn("x", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda382
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m548lambda$searchRow$41$comyuezyucaptureMainActivity();
            }
        }));
        return row;
    }

    /* renamed from: lambda$searchRow$38$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m545lambda$searchRow$38$comyuezyucaptureMainActivity(EditText editText) {
        editText.requestFocus();
        editText.setSelection(this.searchCursor < 0 ? editText.getText().length() : Math.min(this.searchCursor, editText.getText().length()));
    }

    /* renamed from: lambda$searchRow$39$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m546lambda$searchRow$39$comyuezyucaptureMainActivity(View view) {
        this.filter.caseSensitive = !this.filter.caseSensitive;
        renderHome(true);
    }

    /* renamed from: lambda$searchRow$40$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m547lambda$searchRow$40$comyuezyucaptureMainActivity(View view) {
        this.filter.regex = !this.filter.regex;
        renderHome(true);
    }

    /* renamed from: lambda$searchRow$41$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m548lambda$searchRow$41$comyuezyucaptureMainActivity() {
        this.searchOpen = false;
        this.filter.text = "";
        renderHome(true);
    }

    View filterSummaryRow() {
        LinearLayout row = this.ui.row(this);
        row.setBackgroundColor(this.ui.accentSoft);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 7.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 7.0f));
        StringBuilder sb = new StringBuilder("筛选中：");
        if (!this.filter.methods.isEmpty()) {
            sb.append(this.filter.methods).append(' ');
        }
        if (!this.filter.codeBuckets.isEmpty()) {
            sb.append("状态码").append(this.filter.codeBuckets).append(' ');
        }
        if (!this.filter.types.isEmpty()) {
            sb.append(this.filter.types).append(' ');
        }
        if (!this.filter.sessions.isEmpty()) {
            sb.append(this.filter.sessions).append(' ');
        }
        if (!this.filter.protocols.isEmpty()) {
            sb.append(this.filter.protocols).append(' ');
        }
        if (this.filter.onlyFailed) {
            sb.append("仅失败");
        }
        TextView tv = this.ui.tv(this, sb.toString(), 12.5f, this.ui.text, false);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        TextView tv2 = this.ui.tv(this, "清除", 12.5f, this.ui.accent, true);
        tv2.setPadding(this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f));
        tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda335
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m67lambda$filterSummaryRow$42$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(tv2);
        return row;
    }

    /* renamed from: lambda$filterSummaryRow$42$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m67lambda$filterSummaryRow$42$comyuezyucaptureMainActivity(View view) {
        this.filter = new Query.Filter();
        renderHome(true);
    }

    int highlightColor(Record record) {
        if (!this.state.store.settings.highlightOn) {
            return 0;
        }
        HashMap hashMap = new HashMap();
        hashMap.put("红色", 870675315);
        hashMap.put("黄色", 872404303);
        hashMap.put("绿色", 864143236);
        hashMap.put("蓝色", 862238198);
        hashMap.put("青色", 860737761);
        hashMap.put("划线", 1);
        for (Map.Entry<String, String[]> entry : this.state.store.settings.highlight.entrySet()) {
            String[] value = entry.getValue();
            boolean z = !value[0].trim().isEmpty() && containsCsv(value[0], record.method);
            if (!value[1].trim().isEmpty() && containsCsv(value[1], String.valueOf(record.statusCode))) {
                z = true;
            }
            if (!value[2].trim().isEmpty() && containsTypeCsv(value[2], record.typeKind())) {
                z = true;
            }
            if (z) {
                return ((Integer) hashMap.getOrDefault(entry.getKey(), 0)).intValue();
            }
        }
        return 0;
    }

    boolean containsTypeCsv(String str, String str2) {
        HashMap hashMap = new HashMap();
        hashMap.put("图片", "img");
        hashMap.put("网页", "html");
        hashMap.put("文本", "text");
        hashMap.put("文件", "file");
        hashMap.put("媒体", "media");
        hashMap.put("链接", "link");
        hashMap.put("脚本", "JS");
        hashMap.put("image", "img");
        hashMap.put("html", "html");
        hashMap.put("css", "css");
        hashMap.put("样式", "css");
        for (String str3 : str.split("[,，\\s]+")) {
            if (str3.equalsIgnoreCase(str2) || str2.equals(hashMap.get(str3))) {
                return true;
            }
        }
        return false;
    }

    boolean containsCsv(String str, String str2) {
        for (String str3 : str.split("[,，\\s]+")) {
            if (str3.equalsIgnoreCase(str2)) {
                return true;
            }
        }
        return false;
    }

    View createRecordRowView() {
        LinearLayout col = this.ui.col(this);
        LinearLayout row = this.ui.row(this);
        FrameLayout frameLayout = new FrameLayout(this);
        row.addView(frameLayout);
        TextView tv = this.ui.tv(this, "", 15.0f, this.ui.text, false);
        tv.setPadding(this.ui.dp(this, 10.0f), 0, this.ui.dp(this, 8.0f), 0);
        tv.setSingleLine(true);
        tv.setEllipsize(TextUtils.TruncateAt.END);
        row.addView(tv);
        TextView tv2 = this.ui.tv(this, "", 11.0f, -1, false);
        tv2.setGravity(17);
        tv2.setBackground(this.ui.round(this, this.ui.dark ? -11908534 : -4342339, 0, 9.0f));
        tv2.setPadding(this.ui.dp(this, 7.0f), this.ui.dp(this, 1.0f), this.ui.dp(this, 7.0f), this.ui.dp(this, 1.0f));
        row.addView(tv2);
        Space space = new Space(this);
        space.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1.0f));
        row.addView(space);
        TextView tv3 = this.ui.tv(this, "", 13.0f, this.ui.sub, false);
        row.addView(tv3);
        col.addView(row);
        TextView tv4 = this.ui.tv(this, "", 14.5f, this.ui.text, false);
        tv4.setSingleLine(true);
        tv4.setEllipsize(TextUtils.TruncateAt.END);
        col.addView(tv4);
        LinearLayout row2 = this.ui.row(this);
        TextView tv5 = this.ui.tv(this, "", 13.5f, this.ui.sub, false);
        tv5.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        tv5.setSingleLine(true);
        tv5.setEllipsize(TextUtils.TruncateAt.END);
        row2.addView(tv5);
        TextView tv6 = this.ui.tv(this, "", 11.0f, this.ui.sub, true);
        tv6.setGravity(17);
        tv6.setPadding(this.ui.dp(this, 6.0f), this.ui.dp(this, 1.0f), this.ui.dp(this, 6.0f), this.ui.dp(this, 1.0f));
        row2.addView(tv6);
        TextView tv7 = this.ui.tv(this, "", 13.0f, this.ui.sub, false);
        tv7.setPadding(this.ui.dp(this, 8.0f), 0, 0, 0);
        row2.addView(tv7);
        col.addView(row2);
        FrameLayout frameLayout2 = new FrameLayout(this);
        TextView tv8 = this.ui.tv(this, "删除", 15.0f, -1, true);
        tv8.setGravity(21);
        tv8.setPadding(0, 0, this.ui.dp(this, 24.0f), 0);
        tv8.setBackgroundColor(-2937041);
        frameLayout2.addView(tv8, new FrameLayout.LayoutParams(-1, -1));
        frameLayout2.addView(col, new FrameLayout.LayoutParams(-1, -2));
        frameLayout2.setTag(new Object[]{frameLayout, tv, tv3, tv4, row2, tv5, tv7, tv2, col, tv8, tv6});
        return frameLayout2;
    }

    /* JADX WARN: Removed duplicated region for block: B:153:0x0143  */
    /* JADX WARN: Removed duplicated region for block: B:35:0x0137  */
    /* JADX WARN: Removed duplicated region for block: B:38:0x0151  */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    void bindRecordRow(View rowView,Record r){
        Object[] h=(Object[])rowView.getTag();
        LinearLayout col=(LinearLayout)h[8];
        col.setTranslationX(0);col.setAlpha(1f);col.animate().cancel();
        FrameLayout iconBox=(FrameLayout)h[0];
        TextView app=(TextView)h[1],time=(TextView)h[2],url=(TextView)h[3];
        LinearLayout bottom=(LinearLayout)h[4];
        TextView st=(TextView)h[5],meta=(TextView)h[6],badge=(TextView)h[7];
        boolean compact=state.store.settings.previewCompact;
        int padV=compact?4:7;
        col.setPadding(ui.dp(this,14),ui.dp(this,padV),ui.dp(this,14),ui.dp(this,padV));
        col.setMinimumHeight(ui.dp(this,compact?64:82));
        int hl=highlightColor(r);
        col.setBackgroundColor(hl!=0&&hl!=0x00000001?hl:ui.bg);
        int is=ui.dp(this,compact?24:28);
        iconBox.setLayoutParams(new LinearLayout.LayoutParams(is,is));
        // child icon view is reused across binds (see below)
        android.graphics.drawable.Drawable appIcon=null;
        if(!r.appId.isEmpty()){
            appIcon=iconCache.get(r.appId);
            if(appIcon==null&&!iconCache.containsKey(r.appId)){
                try{appIcon=getPackageManager().getApplicationIcon(r.appId);}catch(Exception ignored){}
                iconCache.put(r.appId,appIcon);
            }
        }
        if(appIcon!=null){
            iconBox.setBackground(null);
            ImageView iv=iconBox.getChildCount()>0&&iconBox.getChildAt(0) instanceof ImageView
                ?(ImageView)iconBox.getChildAt(0):null;
            if(iv==null){iconBox.removeAllViews();iv=new ImageView(this);iconBox.addView(iv);}
            if(!r.appId.equals(iv.getTag())){iv.setTag(r.appId);iv.setImageDrawable(appIcon.getConstantState()!=null?appIcon.getConstantState().newDrawable().mutate():appIcon);}
            iv.setLayoutParams(new FrameLayout.LayoutParams(is,is));
        }else{
            iconBox.setBackground(ui.round(this,ui.chip,0,7));
            String kind=r.typeKind();
            String iconName=kind.equals("json")?"json":kind.equals("img")?"img":kind.equals("link")?"link":kind.equals("media")?"play":kind.equals("file")||kind.equals("text")?"file":kind.equals("JS")||kind.equals("css")||kind.equals("xml")||kind.equals("html")||kind.equals("grpc")?"code":"globe";
            IconView iv=iconBox.getChildCount()>0&&iconBox.getChildAt(0) instanceof IconView
                ?(IconView)iconBox.getChildAt(0):null;
            if(iv==null){iconBox.removeAllViews();iv=new IconView(this,iconName,ui.accent,compact?13:15);iconBox.addView(iv);}
            iv.setName(iconName);iv.setColor(ui.sub);
            int ivs=ui.dp(this,compact?13:15);
            iv.setLayoutParams(new FrameLayout.LayoutParams(ivs,ivs,Gravity.CENTER));
        }
        app.setText((multiMode?(multiSelected.contains(r.id)?"\u2611 ":"\u2610 "):"")+(r.appName.isEmpty()?"未知应用":r.appName)+(r.resent?"  ·  重发":""));
        app.setTextColor(r.read?ui.readGrey:ui.text);app.setTypeface(android.graphics.Typeface.DEFAULT,r.read?android.graphics.Typeface.NORMAL:android.graphics.Typeface.BOLD);iconBox.setAlpha(r.read?0.4f:1f);
        time.setTextColor(r.read?ui.readGrey:ui.sub);badge.setTextColor(r.read?ui.readGrey:ui.sub);
        badge.setText(String.valueOf(r.id));
        time.setText(rowTimeFmt.format(new Date(r.reqStart)));
        url.setText((r.method!=null&&r.method.length()>=2&&r.method.length()<=10?r.method:"TLS")+"  "+r.url);url.setTextColor(r.read?ui.readGrey:ui.text);url.setTypeface(android.graphics.Typeface.DEFAULT,r.read?android.graphics.Typeface.NORMAL:android.graphics.Typeface.BOLD);
        url.setTextSize((compact?13f:14.5f)*Ui.scale);
        int flags=url.getPaintFlags();
        if(hl==0x00000001)url.setPaintFlags(flags|android.graphics.Paint.STRIKE_THRU_TEXT_FLAG);
        else url.setPaintFlags(flags&~android.graphics.Paint.STRIKE_THRU_TEXT_FLAG);
        url.setPadding(ui.dp(this,compact?30:34),ui.dp(this,compact?1:3),0,0);
        bottom.setPadding(ui.dp(this,compact?30:34),ui.dp(this,compact?1:3),0,0);
        String status;int sc;
        if(r.state.equals("直通")){status="直通";sc=ui.warnText;}
        else if(r.state.equals("失败")){status="失败";sc=ui.bad;}
        else if(r.statusCode>0){status=r.statusCode+" "+r.statusText;sc=r.statusCode<400?ui.good:ui.bad;}
        else{status="正在等待响应";sc=ui.sub;}
        st.setText(status);st.setTextColor(r.read?ui.readGrey:sc);meta.setTextColor(r.read?ui.readGrey:ui.sub);
        meta.setText((r.durationMs()>0?r.durationMs()+"ms · ":"")+Query.humanSize(r.reqRawSize+r.respRawSize));
        TextView typeTag=(TextView)h[10];
        String kind=r.typeKind();
        String tag=kind.equals("JS")?"JS":kind.equals("css")?"CSS":kind.equals("json")?"JSON"
            :kind.equals("img")?"PNG":kind.equals("html")?"HTML":kind.equals("xml")?"XML"
            :kind.equals("grpc")?"gRPC":kind.equals("media")?"MEDIA":kind.equals("text")?"TEXT":"";
        typeTag.setText(tag);
        typeTag.setVisibility(tag.isEmpty()?View.GONE:View.VISIBLE);
        int tagColor=kind.equals("JS")?0xFFF2C14E:kind.equals("css")?0xFF4D9FFF
            :kind.equals("json")?0xFF7BC47F:kind.equals("img")?0xFF9C6BFF
            :kind.equals("html")?0xFFFF7A59:ui.sub;
        typeTag.setTextColor(r.read?ui.readGrey:tagColor);typeTag.setAlpha(r.read?0.55f:1f);
        typeTag.setBackground(ui.round(this,ui.chip,0,4));
        col.setClickable(true);
        col.setOnClickListener(v->{
            if(multiMode){
                if(!multiSelected.remove(r.id))multiSelected.add(r.id);
                renderHome(true);
            }else openDetail(r);
        });
        col.setOnLongClickListener(v->{
            if(multiMode){
                if(!multiSelected.remove(r.id))multiSelected.add(r.id);
                renderHome(true);return true;
            }
            recordLongPress(r);return true;
        });
        final float[] swipeDown=new float[2];final boolean[] swiping={false};
        final android.view.VelocityTracker[] swipeVt=new android.view.VelocityTracker[1];
        col.setOnTouchListener((v,ev)->{
            if(multiMode||!state.store.settings.swipeDelete||historyRecords!=null
                    ||!page.equals("home"))return false;
            int act=ev.getActionMasked();
            if(act==android.view.MotionEvent.ACTION_DOWN){
                swipeDown[0]=ev.getX();swipeDown[1]=ev.getY();swiping[0]=false;
                col.animate().cancel();
                if(swipeVt[0]!=null)swipeVt[0].recycle();
                swipeVt[0]=android.view.VelocityTracker.obtain();swipeVt[0].addMovement(ev);
                return false;
            }
            if(swipeVt[0]!=null)swipeVt[0].addMovement(ev);
            if(act==android.view.MotionEvent.ACTION_MOVE){
                float dx=ev.getX()-swipeDown[0],dy=ev.getY()-swipeDown[1];
                if(!swiping[0]){
                    if(dx<-ui.dp(this,4)&&Math.abs(dx)>Math.abs(dy)*0.8f){
                        swiping[0]=true;rowSwiping=true;col.setPressed(false);col.cancelLongPress();
                        col.setLayerType(android.view.View.LAYER_TYPE_HARDWARE,null);
                        if(col.getParent()!=null)col.getParent().requestDisallowInterceptTouchEvent(true);
                    }else{
                        if(dx<-ui.dp(this,2)&&Math.abs(dx)>Math.abs(dy)
                            &&col.getParent()!=null)
                            col.getParent().requestDisallowInterceptTouchEvent(true);
                        return false;
                    }
                }
                col.setTranslationX(Math.min(0,dx));
                return true;
            }
            if(act==android.view.MotionEvent.ACTION_UP||act==android.view.MotionEvent.ACTION_CANCEL){
                float vx=0;
                if(swipeVt[0]!=null){swipeVt[0].computeCurrentVelocity(1000);vx=swipeVt[0].getXVelocity();swipeVt[0].recycle();swipeVt[0]=null;}
                if(!swiping[0])return false;
                swiping[0]=false;rowSwiping=false;
                if(homeRefreshDeferred){homeRefreshDeferred=false;handler.postDelayed(()->renderHome(false),220);}
                float dx=ev.getX()-swipeDown[0];
                boolean commit=act==android.view.MotionEvent.ACTION_UP
                    &&(dx<-ui.dp(this,48)||(dx<-ui.dp(this,16)&&vx<-ui.dp(this,400)))
                    &&vx<ui.dp(this,600);
                if(commit&&r.favorite){
                    col.animate().translationX(0).setDuration(140)
                        .setInterpolator(new android.view.animation.DecelerateInterpolator())
                        .withEndAction(()->col.setLayerType(android.view.View.LAYER_TYPE_NONE,null)).start();
                    showNotice("收藏记录不滑动删除，先取消收藏");return true;
                }
                if(commit){
                    // Delete from data immediately; animation is visual only,
                    // so a list rebind cancelling it cannot lose the delete.
                    deletedStack.push(new Object[]{r,state.store.records.indexOf(r)});
                    if(deletedStack.size()>20)deletedStack.removeLast();
                    state.store.markDeleted(r);
                    state.store.records.remove(r);
                    int w=col.getWidth()>0?col.getWidth():ui.dp(this,360);
                    col.animate().translationX(-w).alpha(0.4f).setDuration(140)
                        .setInterpolator(new android.view.animation.DecelerateInterpolator())
                        .withEndAction(()->{
                            col.setLayerType(android.view.View.LAYER_TYPE_NONE,null);
                            showUndoNotice("已删除 1 条记录");
                            renderHome(true);
                        }).start();
                }else col.animate().translationX(0).setDuration(140)
                    .setInterpolator(new android.view.animation.DecelerateInterpolator())
                    .withEndAction(()->col.setLayerType(android.view.View.LAYER_TYPE_NONE,null)).start();
                return true;
            }
            return false;
        });
    }

    /* renamed from: lambda$bindRecordRow$43$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m5lambda$bindRecordRow$43$comyuezyucaptureMainActivity(Record record, View view) {
        openDetail(record);
    }

    /* renamed from: lambda$bindRecordRow$44$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m6lambda$bindRecordRow$44$comyuezyucaptureMainActivity(Record record, View view) {
        m343lambda$renderDetail$195$comyuezyucaptureMainActivity(record);
        return true;
    }

    /* renamed from: lambda$bindRecordRow$47$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m9lambda$bindRecordRow$47$comyuezyucaptureMainActivity(float[] fArr, boolean[] zArr, LinearLayout linearLayout, Record record, View view, MotionEvent motionEvent) {
        boolean z = false;
        if (!this.state.store.settings.swipeDelete || this.historyRecords != null || !this.page.equals("home")) {
            return false;
        }
        int actionMasked = motionEvent.getActionMasked();
        if (actionMasked == 0) {
            fArr[0] = motionEvent.getX();
            fArr[1] = motionEvent.getY();
            zArr[0] = false;
            linearLayout.animate().cancel();
            return false;
        }
        if (actionMasked == 2) {
            float x = motionEvent.getX() - fArr[0];
            float y = motionEvent.getY() - fArr[1];
            if (!zArr[0]) {
                if (x >= (-this.ui.dp(this, 12.0f)) || Math.abs(x) <= Math.abs(y) * 1.2f) {
                    return false;
                }
                zArr[0] = true;
                this.rowSwiping = true;
                linearLayout.setPressed(false);
                linearLayout.cancelLongPress();
                if (linearLayout.getParent() != null) {
                    linearLayout.getParent().requestDisallowInterceptTouchEvent(true);
                }
            }
            linearLayout.setTranslationX(Math.max(-(linearLayout.getWidth() > 0 ? linearLayout.getWidth() * 0.6f : this.ui.dp(this, 240.0f)), Math.min(0.0f, x)));
            return true;
        }
        if ((actionMasked != 1 && actionMasked != 3) || !zArr[0]) {
            return false;
        }
        zArr[0] = false;
        this.rowSwiping = false;
        if (this.homeRefreshDeferred) {
            this.homeRefreshDeferred = false;
            this.handler.postDelayed(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda242
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m7lambda$bindRecordRow$45$comyuezyucaptureMainActivity();
                }
            }, 220L);
        }
        float x2 = motionEvent.getX() - fArr[0];
        if (actionMasked == 1 && x2 < (-this.ui.dp(this, 72.0f))) {
            z = true;
        }
        if (z && record.favorite) {
            linearLayout.animate().translationX(0.0f).setDuration(160L).start();
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("收藏记录不滑动删除，先取消收藏");
            return true;
        }
        if (!z) {
            linearLayout.animate().translationX(0.0f).setDuration(160L).start();
        } else {
            this.deletedStack.push(new Object[]{record, Integer.valueOf(this.state.store.records.indexOf(record))});
            if (this.deletedStack.size() > 20) {
                this.deletedStack.removeLast();
            }
            this.state.store.markDeleted(record);
            this.state.store.records.remove(record);
            linearLayout.animate().translationX(-(linearLayout.getWidth() > 0 ? linearLayout.getWidth() : this.ui.dp(this, 360.0f))).alpha(0.4f).setDuration(160L).withEndAction(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda243
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m8lambda$bindRecordRow$46$comyuezyucaptureMainActivity();
                }
            }).start();
        }
        return true;
    }

    /* renamed from: lambda$bindRecordRow$45$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m7lambda$bindRecordRow$45$comyuezyucaptureMainActivity() {
        renderHome(false);
    }

    /* renamed from: lambda$bindRecordRow$46$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m8lambda$bindRecordRow$46$comyuezyucaptureMainActivity() {
        showUndoNotice("已删除 1 条记录");
        renderHome(true);
    }

    View recordRow(Record record) {
        View createRecordRowView = createRecordRowView();
        bindRecordRow(createRecordRowView, record);
        return createRecordRowView;
    }

    void recordMenu(Record record){m343lambda$renderDetail$195$comyuezyucaptureMainActivity(record);}
    void recordLongPress(final Record record) {
        String[] labels = {"复制 URL", "复制 cURL", "编辑重发", "重发请求", "高级重发", "SSL绕行此域名", "分享单条 HAR", "保存", "删除", "添加到集合", "生成代码", "生成重写规则", record.favorite ? "取消收藏" : "收藏", "备注"};
        String[] icons = {"copy", "copy", "edit", "refresh", "refresh", "shield", "share", "save", "trash", "stack", "code", "filter", "heart", "edit"};
        int[] map = {6, 7, 0, 8, 9, 10, 13, 1, 15, 11, 2, 14, 5, 3};
        LinearLayout col = this.ui.col(this);
        col.setPadding(0, this.ui.dp(this, 6.0f), 0, this.ui.dp(this, 6.0f));
        TextView head = this.ui.tv(this, (record.method == null || record.method.isEmpty() ? "TLS" : record.method) + "  " + record.host, 16.0f, this.ui.text, true);
        head.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 16.0f), 0);
        head.setSingleLine(true); head.setEllipsize(android.text.TextUtils.TruncateAt.END);
        col.addView(head);
        TextView sub = this.ui.tv(this, (record.statusCode > 0 ? record.statusCode + " · " : "") + record.url, 12.5f, this.ui.sub, false);
        sub.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 3.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
        sub.setSingleLine(true); sub.setEllipsize(android.text.TextUtils.TruncateAt.END);
        col.addView(sub);
        col.addView(this.ui.hairline(this));
        final android.app.AlertDialog[] dlg = new android.app.AlertDialog[1];
        for (int i = 0; i < labels.length; i++) {
            final int idx = map[i];
            col.addView(this.ui.menuRow(this, icons[i], labels[i], "", () -> { if (dlg[0] != null) dlg[0].dismiss(); m192lambda$recordMenu$49$comyuezyucaptureMainActivity(record, null, idx); }));
        }
        dlg[0] = dialogBuilder().setView(scrollWrap(col)).create();
        dlg[0].show();
        if (dlg[0].getWindow() != null) dlg[0].getWindow().setLayout((int) (getResources().getDisplayMetrics().widthPixels * 0.88f), -2);
    }
    public void m343lambda$renderDetail$195$comyuezyucaptureMainActivity(final Record record) {
        String[] labels = {"编辑", "保存", "生成代码", "备注", "自定义选项卡", record.favorite ? "取消收藏" : "收藏", "复制 URL", "复制 cURL", "重发请求", "高级重发", "SSL绕行此域名", "添加到集合", "导出单条 HAR", "分享单条 HAR", "生成重写规则", "删除"};
        String[] icons = {"edit", "download", "code", "edit", "grid", "heart", "copy", "copy", "refresh", "refresh", "shield", "download", "export", "share", "filter", "trash"};
        String[][] items = new String[labels.length][];
        Runnable[] acts = new Runnable[labels.length];
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            items[i] = new String[]{icons[i], labels[i]};
            acts[i] = () -> m192lambda$recordMenu$49$comyuezyucaptureMainActivity(record, null, idx);
        }
        anchoredMenu(items, acts);
    }

    /* renamed from: lambda$recordMenu$49$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m192lambda$recordMenu$49$comyuezyucaptureMainActivity(final Record record, DialogInterface dialogInterface, int i) {
        switch (i) {
            case 0:
                editResend(record);
                break;
            case 1:
                saveRecordToApi(record);
                break;
            case 2:
                codeGenDialog(record);
                break;
            case 3:
                inputDialog("备注", record.remark, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda196
                    @Override // java.util.function.Consumer
                    public final void accept(Object obj) {
                        MainActivity.this.m191lambda$recordMenu$48$comyuezyucaptureMainActivity(record, (String) obj);
                    }
                });
                break;
            case 4:
                customTabDialog();
                break;
            case 5:
                record.favorite = !record.favorite;
                if (record.favorite) {
                    saveFavoriteCached(record);
                } else {
                    removeFavoriteCached(record);
                }
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity(record.favorite ? "已收藏" : "已取消收藏");
                refreshCurrentPage();
                break;
            case 6:
                copy("url", record.url);
                break;
            case 7:
                copy("curl", Export.curl(record));
                break;
            case 8:
                resend(record, null);
                break;
            case 9:
                editResend(record);
                break;
            case 10:
                if (record.host != null && !record.host.isEmpty()) {
                    if (this.state.store.settings.sslBypass.contains(record.host)) {
                        this.state.store.settings.sslBypass.remove(record.host);
                        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已取消 SSL 绕行：" + record.host);
                    } else {
                        this.state.store.settings.sslBypass.add(record.host);
                        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已加入 SSL 绕行：" + record.host);
                    }
                    this.state.saveSettings();
                }
                break;
            case 11:
                saveRecordToApi(record);
                break;
            case 12:
                exportSingleHar(record);
                break;
            case 13:
                shareSingleHar(record);
                break;
            case 14:
                ruleFromRecord(record);
                break;
            case 15:
                this.deletedStack.push(new Object[]{record, Integer.valueOf(this.state.store.records.indexOf(record))});
                if (this.deletedStack.size() > 20) this.deletedStack.removeLast();
                this.state.store.markDeleted(record);
                this.state.store.records.remove(record);
                showUndoNotice("已删除 1 条记录");
                refreshCurrentPage();
                break;
        }
    }

    /* renamed from: lambda$recordMenu$48$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m191lambda$recordMenu$48$comyuezyucaptureMainActivity(Record record, String str) {
        record.remark = str;
        if (record.favorite) {
            saveFavoriteCached(record);
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(record.favorite ? "已保存备注" : "备注已记录（收藏或停止抓包保存会话后持久化）");
        refreshCurrentPage();
    }

    void codeGenDialog(final Record record) {
        this.page = "codeGen";
        LinearLayout col = pageScaffold("生成代码", record.method + " " + record.host);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 20.0f), this.ui.dp(this, 16.0f));
        LinearLayout row = this.ui.row(this);
        final TextView tv = this.ui.tv(this, this.codeLang + "  ▾", 17.0f, this.ui.text, true);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        tv.setClickable(true);
        row.addView(tv);
        final TextView monoText = monoText("");
        final Runnable runnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda549
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m20lambda$codeGenDialog$50$comyuezyucaptureMainActivity(record, tv, monoText);
            }
        };
        tv.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda550
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m22lambda$codeGenDialog$52$comyuezyucaptureMainActivity(runnable, view);
            }
        });
        row.addView(iconBtn("gear", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda551
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m24lambda$codeGenDialog$54$comyuezyucaptureMainActivity(monoText, runnable, record);
            }
        }));
        row.addView(iconBtn("download", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda552
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m25lambda$codeGenDialog$55$comyuezyucaptureMainActivity(record);
            }
        }));
        row.addView(iconBtn("copy", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda553
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m26lambda$codeGenDialog$56$comyuezyucaptureMainActivity(record);
            }
        }));
        col.addView(row);
        col.addView(space(10));
        ScrollView scrollWrap = scrollWrap(monoText);
        scrollWrap.setLayoutParams(new LinearLayout.LayoutParams(-1, 0, 1.0f));
        col.addView(scrollWrap);
        runnable.run();
    }

    /* renamed from: lambda$codeGenDialog$50$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m20lambda$codeGenDialog$50$comyuezyucaptureMainActivity(Record record, TextView textView, TextView textView2) {
        String code = Export.code(record, this.codeLang);
        textView.setText(this.codeLang + "  ▾");
        textView2.setText(monoCode(code).getText());
    }

    /* renamed from: lambda$codeGenDialog$52$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m22lambda$codeGenDialog$52$comyuezyucaptureMainActivity(final Runnable runnable, View view) {
        menuItems(Export.CODE_LANGS, i -> m21lambda$codeGenDialog$51$comyuezyucaptureMainActivity(runnable, null, i));
    }

    /* renamed from: lambda$codeGenDialog$51$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m21lambda$codeGenDialog$51$comyuezyucaptureMainActivity(Runnable runnable, DialogInterface dialogInterface, int i) {
        this.codeLang = Export.CODE_LANGS[i];
        runnable.run();
    }

    /* renamed from: lambda$codeGenDialog$54$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m24lambda$codeGenDialog$54$comyuezyucaptureMainActivity(final TextView textView, final Runnable runnable, final Record record) {
        menuItems(new String[]{this.codeWrap ? "换行：开（点关）" : "换行：关（点开）", "复制代码", "下载保存"}, i -> m23lambda$codeGenDialog$53$comyuezyucaptureMainActivity(textView, runnable, record, null, i));
    }

    /* renamed from: lambda$codeGenDialog$53$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m23lambda$codeGenDialog$53$comyuezyucaptureMainActivity(TextView textView, Runnable runnable, Record record, DialogInterface dialogInterface, int i) {
        if (i == 0) {
            this.codeWrap = !this.codeWrap;
            textView.setHorizontallyScrolling(!this.codeWrap);
            runnable.run();
        } else if (i != 1) {
            saveTextFile("yucapture-code.txt", Export.code(record, this.codeLang));
        } else {
            copy("code", Export.code(record, this.codeLang));
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("代码已复制");
        }
    }

    /* renamed from: lambda$codeGenDialog$55$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m25lambda$codeGenDialog$55$comyuezyucaptureMainActivity(Record record) {
        saveTextFile("yucapture-code.txt", Export.code(record, this.codeLang));
    }

    /* renamed from: lambda$codeGenDialog$56$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m26lambda$codeGenDialog$56$comyuezyucaptureMainActivity(Record record) {
        copy("code", Export.code(record, this.codeLang));
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("代码已复制");
    }

    String withLineNumbers(String str) {
        return str;
    }

    void saveBytesFile(final String str, final byte[] bArr) {
        inputDialogValid("保存文件（名称.后缀）", str, name -> {
            String n = name == null ? "" : name.trim();
            if (n.isEmpty()) return "文件名不能为空";
            if (n.contains("/") || n.contains("\\")) return "文件名不能包含 / 或 \\";
            if (!n.contains(".")) { int d = str.lastIndexOf('.'); if (d >= 0) n = n + str.substring(d); }
            final String fn = n;
            try {
                File file = new File(getExternalFilesDir(null), "export");
                file.mkdirs();
                File file2 = new File(file, fn);
                Files.write(file2.toPath(), bArr, new OpenOption[0]);
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存到 " + file2.getAbsolutePath());
            } catch (Exception e) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("保存失败：" + errText(e));
            }
            return null;
        });
        if (true) return;
        try {
            File file = new File(getExternalFilesDir(null), "export");
            file.mkdirs();
            File file2 = new File(file, str);
            Files.write(file2.toPath(), bArr, new OpenOption[0]);
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存到 " + file2.getAbsolutePath());
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("保存失败：" + errText(e));
        }
    }

    void saveTextFile(final String str, final String str2) {
        inputDialogValid("保存文件（名称.后缀）", str, name -> {
            String n = name == null ? "" : name.trim();
            if (n.isEmpty()) return "文件名不能为空";
            if (n.contains("/") || n.contains("\\")) return "文件名不能包含 / 或 \\";
            if (!n.contains(".")) { int d = str.lastIndexOf('.'); if (d >= 0) n = n + str.substring(d); }
            final String fn = n;
            try {
                File file = new File(getExternalFilesDir(null), "export");
                file.mkdirs();
                File file2 = new File(file, fn);
                Files.write(file2.toPath(), str2.getBytes(StandardCharsets.UTF_8), new OpenOption[0]);
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存到 " + file2.getAbsolutePath());
            } catch (Exception e) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("保存失败：" + errText(e));
            }
            return null;
        });
        if (true) return;
        try {
            File file = new File(getExternalFilesDir(null), "export");
            file.mkdirs();
            File file2 = new File(file, str);
            Files.write(file2.toPath(), str2.getBytes(StandardCharsets.UTF_8), new OpenOption[0]);
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存到 " + file2.getAbsolutePath());
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("保存失败：" + errText(e));
        }
    }

    void customTabDialog() {
        final String[] strArr = {"总览", "原始", "参数", "请求头", "请求体", "Cookies", "响应头", "响应体"};
        HashSet hashSet = new HashSet(Arrays.asList(this.state.store.settings.hiddenDetailTabs.split(",")));
        final boolean[] zArr = new boolean[8];
        for (int i = 0; i < 8; i++) {
            zArr[i] = !hashSet.contains(strArr[i]);
        }
        dialogBuilder().setTitle("自定义选项卡（勾选显示）").setMultiChoiceItems(strArr, zArr, new DialogInterface.OnMultiChoiceClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda205
            @Override // android.content.DialogInterface.OnMultiChoiceClickListener
            public final void onClick(DialogInterface dialogInterface, int i2, boolean z) {
                MainActivity.lambda$customTabDialog$57(zArr, dialogInterface, i2, z);
            }
        }).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("保存", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda206
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i2) {
                MainActivity.this.m33lambda$customTabDialog$58$comyuezyucaptureMainActivity(strArr, zArr, dialogInterface, i2);
            }
        }).show();
    }

    static /* synthetic */ void lambda$customTabDialog$57(boolean[] zArr, DialogInterface dialogInterface, int i, boolean z) {
        zArr[i] = z;
    }

    /* renamed from: lambda$customTabDialog$58$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m33lambda$customTabDialog$58$comyuezyucaptureMainActivity(String[] strArr, boolean[] zArr, DialogInterface dialogInterface, int i) {
        StringBuilder sb = new StringBuilder();
        for (int i2 = 0; i2 < strArr.length; i2++) {
            if (!zArr[i2]) {
                if (sb.length() > 0) {
                    sb.append(',');
                }
                sb.append(strArr[i2]);
            }
        }
        boolean z = false;
        boolean z2 = false;
        for (int i3 = 0; i3 < strArr.length; i3++) {
            if (zArr[i3]) {
                if (i3 < 6) {
                    z = true;
                } else {
                    z2 = true;
                }
            }
        }
        if (!z || !z2) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("请求侧和响应侧各至少保留一个选项卡");
            return;
        }
        this.state.store.settings.hiddenDetailTabs = sb.toString();
        this.state.saveSettings();
        if (this.detail != null && "detail".equals(this.page)) {
            renderDetail();
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("选项卡已更新");
    }

    void resetApiDraft(boolean z) {
        this.apiAuthType = "无";
        this.apiAuthVal = "";
        this.apiDoc = "";
        this.apiProtocol = "自动";
        this.apiRedirects = 10;
        this.apiUseCookie = true;
        this.apiAutoSave = true;
        this.apiProxy = "不使用";
        this.apiDraftMethod = "GET";
        this.apiDraftName = "";
        this.apiDraftHeaders = "Accept: */*\nAccept-Encoding: gzip, deflate\nAccept-Language: zh-CN,zh;q=0.9\nCache-Control: no-cache\nConnection: keep-alive\nPragma: no-cache\nUser-Agent: YuCapture/0.1.0";
        this.apiDraftBody = "";
        this.apiDraftScript = "";
        this.apiDraftParams = null;
        this.apiParamsDirty = false;
        this.apiDraftUrl = z ? "wss://echo.websocket.org/" : "https://example.com/";
    }

    void saveRecordToApi(Record record) {
        if (record.url == null || !record.url.startsWith("http")) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("该记录没有可重发的 http/https URL，未保存");
            return;
        }
        String str = this.apiFolder.equals("全部") ? "默认集合" : this.apiFolder;
        final Store.ApiItem fromRecord = Store.ApiItem.fromRecord(record, str);
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        boolean anyMatch = loadApiItemsCached.stream().anyMatch(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda45
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$saveRecordToApi$59(fromRecord, (Store.ApiItem) obj);
            }
        });
        loadApiItemsCached.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda46
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$saveRecordToApi$60(fromRecord, (Store.ApiItem) obj);
            }
        });
        loadApiItemsCached.add(0, fromRecord);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(saveApiItemsCached(loadApiItemsCached) ? anyMatch ? "已覆盖同 URL 请求" : "已保存到API集合「" + str + "」" : "保存失败：内容过长或存储异常");
    }

    static /* synthetic */ boolean lambda$saveRecordToApi$59(Store.ApiItem apiItem, Store.ApiItem apiItem2) {
        return apiItem2.method.equals(apiItem.method) && apiItem2.url.equals(apiItem.url) && apiItem2.folder.equals(apiItem.folder) && apiItem2.name.equals(apiItem.name);
    }

    static /* synthetic */ boolean lambda$saveRecordToApi$60(Store.ApiItem apiItem, Store.ApiItem apiItem2) {
        return apiItem2.method.equals(apiItem.method) && apiItem2.url.equals(apiItem.url) && apiItem2.folder.equals(apiItem.folder) && apiItem2.name.equals(apiItem.name);
    }

    void toggleRecordPaused() {
        String str;
        if (!this.state.capturing) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("先开始抓包，再暂停记录");
            return;
        }
        this.state.store.recordPaused = !this.state.store.recordPaused;
        startService(new Intent(this, (Class<?>) CaptureService.class).setAction(CaptureService.ACTION_REFRESH));
        if (this.state.store.recordPaused) {
            str = "已暂停记录：流量继续直通转发，不生成新记录（改写/断点暂停生效）";
        } else {
            str = "已恢复记录";
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(str);
        renderHome(true);
    }

    void refreshCurrentPage() {
        renderPage(this.page);
    }

    /* JADX WARN: Can't fix incorrect switch cases order, some code will duplicate */
    void renderPage(String str) {
        char c;
        this.page = str;
        if (str.equals("rootdev")) { renderRootDev(); return; }
        switch (str.hashCode()) {
            case -1988520114:
                if (str.equals("historyCache")) {
                    c = 22;
                    break;
                }
                c = 65535;
                break;
            case -1916116432:
                if (str.equals("sslcert")) {
                    c = 21;
                    break;
                }
                c = 65535;
                break;
            case -1785238953:
                if (str.equals("favorites")) {
                    c = '\n';
                    break;
                }
                c = 65535;
                break;
            case -1603157330:
                if (str.equals("enhance")) {
                    c = 19;
                    break;
                }
                c = 65535;
                break;
            case -1560586571:
                if (str.equals("deviceLocal")) {
                    c = 23;
                    break;
                }
                c = 65535;
                break;
            case -1423461020:
                if (str.equals("access")) {
                    c = 14;
                    break;
                }
                c = 65535;
                break;
            case -1368816084:
                if (str.equals("caInfo")) {
                    c = 24;
                    break;
                }
                c = 65535;
                break;
            case -1335224239:
                if (str.equals("detail")) {
                    c = 25;
                    break;
                }
                c = 65535;
                break;
            case -1274492040:
                if (str.equals("filter")) {
                    c = 18;
                    break;
                }
                c = 65535;
                break;
            case -934521548:
                if (str.equals("report")) {
                    c = 15;
                    break;
                }
                c = 65535;
                break;
            case -793065265:
                if (str.equals("appsAdd")) {
                    c = 6;
                    break;
                }
                c = 65535;
                break;
            case -681210700:
                if (str.equals("highlight")) {
                    c = '\b';
                    break;
                }
                c = 65535;
                break;
            case -439139625:
                if (str.equals("certInstall")) {
                    c = 3;
                    break;
                }
                c = 65535;
                break;
            case 96794:
                if (str.equals("api")) {
                    c = '\t';
                    break;
                }
                c = 65535;
                break;
            case 107930:
                if (str.equals("mcp")) {
                    c = 17;
                    break;
                }
                c = 65535;
                break;
            case 114188:
                if (str.equals("ssl")) {
                    c = 7;
                    break;
                }
                c = 65535;
                break;
            case 3000946:
                if (str.equals("apps")) {
                    c = 5;
                    break;
                }
                c = 65535;
                break;
            case 3050020:
                if (str.equals("cert")) {
                    c = 2;
                    break;
                }
                c = 65535;
                break;
            case 92611469:
                if (str.equals("about")) {
                    c = 16;
                    break;
                }
                c = 65535;
                break;
            case 108873975:
                if (str.equals("rules")) {
                    c = 11;
                    break;
                }
                c = 65535;
                break;
            case 547817489:
                if (str.equals("debuglog")) {
                    c = 20;
                    break;
                }
                c = 65535;
                break;
            case 926934164:
                if (str.equals("history")) {
                    c = 0;
                    break;
                }
                c = 65535;
                break;
            case 1434631203:
                if (str.equals("settings")) {
                    c = 4;
                    break;
                }
                c = 65535;
                break;
            case 1559801053:
                if (str.equals("devices")) {
                    c = '\f';
                    break;
                }
                c = 65535;
                break;
            case 1737402210:
                if (str.equals("historySession")) {
                    c = 1;
                    break;
                }
                c = 65535;
                break;
            case 1769520603:
                if (str.equals("upstream")) {
                    c = '\r';
                    break;
                }
                c = 65535;
                break;
            default:
                c = 65535;
                break;
        }
        switch (c) {
            case 0:
                renderHistory();
                break;
            case 1:
                renderHistorySession();
                break;
            case 2:
                renderCert();
                break;
            case 3:
                renderCertInstall(this.certInstallTab);
                break;
            case 4:
                renderSettings();
                break;
            case 5:
                renderApps();
                break;
            case 6:
                renderAppsAdd();
                break;
            case 7:
                renderSsl();
                break;
            case '\b':
                renderHighlight();
                break;
            case '\t':
                renderApi();
                break;
            case '\n':
                renderFavorites();
                break;
            case 11:
                renderRules();
                break;
            case '\f':
                renderHome(true);
                break;
            case '\r':
                renderUpstream();
                break;
            case 14:
                renderAccess();
                break;
            case 15:
                renderReport();
                break;
            case 16:
                renderAbout();
                break;
            case 17:
                renderMcp();
                break;
            case 18:
                renderFilter();
                break;
            case 19:
                renderEnhance();
                break;
            case 20:
                renderDebugLog();
                break;
            case 21:
                renderSslCert();
                break;
            case 22:
                renderHistoryCache();
                break;
            case 23:
                renderHome(true);
                break;
            case 24:
                renderCaInfo();
                break;
            case 25:
                if (this.detail == null) {
                    renderHome(true);
                    break;
                } else {
                    renderDetail();
                    break;
                }
            default:
                this.page = "home";
                renderHome(true);
                break;
        }
    }

    void toggleCapture() {
        Intent prepare;
        if (this.captureStarting) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在启动，请稍候");
            return;
        }
        if (this.state.capturing) {
            startService(new Intent(this, (Class<?>) CaptureService.class).setAction(CaptureService.ACTION_STOP));
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已停止抓包");
            this.handler.removeCallbacks(this.captureRenderRunnable);
            this.handler.postDelayed(this.captureRenderRunnable, 400L);
            this.handler.postDelayed(() -> { updatePipParams(); updatePipList(); }, 500L);
            return;
        }
        if (!"VPN".equals(this.state.mode) || (prepare = VpnService.prepare(this)) == null) {
            startCaptureService();
        } else {
            startActivityForResult(prepare, 11);
        }
    }

    void startCaptureService() {
        this.captureStarting = true;
        this.savedHistoryRecords = this.historyRecords;
        this.savedHistorySessionId = this.historySessionId;
        this.historyRecords = null;
        this.historySessionId = 0L;
        startForegroundService(new Intent(this, (Class<?>) CaptureService.class).setAction(CaptureService.ACTION_START));
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在启动抓包…");
        this.handler.removeCallbacks(this.captureStartCheckRunnable);
        this.handler.postDelayed(this.captureStartCheckRunnable, 900L);
    }

    static byte[] readCapped(InputStream inputStream, int i, String str) throws IOException {
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        byte[] bArr = new byte[PKIFailureInfo.certRevoked];
        while (true) {
            int read = inputStream.read(bArr);
            if (read != -1) {
                if (byteArrayOutputStream.size() + read > i) {
                    throw new IOException(str);
                }
                byteArrayOutputStream.write(bArr, 0, read);
            } else {
                return byteArrayOutputStream.toByteArray();
            }
        }
    }

    @Override // android.app.Activity
    protected void onActivityResult(final int i, int i2, final Intent intent) {
        byte[] exportP12;
        super.onActivityResult(i, i2, intent);
        if (i == 11) {
            if (i2 != -1) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("未授权 VPN，无法抓包");
                return;
            } else {
                startCaptureService();
                return;
            }
        }
        if (i == 15 && i2 == -1 && intent != null && intent.getData() != null) {
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda513
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m83lambda$onActivityResult$63$comyuezyucaptureMainActivity(intent);
                }
            }).start();
            return;
        }
        if ((i == 16 || i == 17 || i == 18 || i == 22) && i2 == -1 && intent != null && intent.getData() != null) {
            final Uri data = intent.getData();
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda514
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m92lambda$onActivityResult$72$comyuezyucaptureMainActivity(data, i);
                }
            }).start();
            return;
        }
        if (i == 23 && i2 == -1 && intent != null && intent.getData() != null) {
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda515
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m95lambda$onActivityResult$75$comyuezyucaptureMainActivity(intent);
                }
            }).start();
            return;
        }
        if (i == 19 && i2 == -1 && intent != null && intent.getData() != null) {
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda516
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m98lambda$onActivityResult$78$comyuezyucaptureMainActivity(intent);
                }
            }).start();
            return;
        }
        if (i == 20 && i2 == -1 && intent != null && intent.getData() != null) {
            writeToUri(intent.getData(), this.state.store.rules.toJson().getBytes(StandardCharsets.UTF_8), "重写规则已导出（" + this.state.store.rules.rules.size() + " 条 JSON）");
            return;
        }
        if (i == 21 && i2 == -1 && intent != null && intent.getData() != null) {
            final Uri data2 = intent.getData();
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda517
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m101lambda$onActivityResult$81$comyuezyucaptureMainActivity(data2);
                }
            }).start();
            return;
        }
        if (i == 12 && i2 == -1 && intent != null && intent.getData() != null) {
            if (this.pendingHarRecords != null && this.pendingHarRecords.isEmpty()) {
                this.pendingHarRecords = null;
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("页面重建后单条导出已取消，请重新选择");
                return;
            } else {
                List<Record> list = this.pendingHarRecords != null ? this.pendingHarRecords : this.viewRecords;
                this.pendingHarRecords = null;
                writeHarToUri(intent.getData(), new ArrayList(list), this.state.store.settings.maskData);
                return;
            }
        }
        if (i == 13 && i2 != -1) {
            this.pendingP12Password = "";
            return;
        }
        if (i == 13 && i2 == -1 && intent != null && intent.getData() != null) {
            if (!this.pendingExportKind.equals("p12") || !this.pendingP12Password.isEmpty()) {
                try {
                    if (this.pendingExportKind.equals("magisk")) {
                        exportP12 = RootMode.magiskModuleZip(this.state);
                    } else if (this.pendingExportKind.equals("der")) {
                        exportP12 = this.state.ca.certDer();
                    } else {
                        exportP12 = this.pendingExportKind.equals("p12") ? this.state.ca.exportP12(this.pendingP12Password.toCharArray()) : this.state.ca.certPem().getBytes(StandardCharsets.UTF_8);
                    }
                    this.pendingP12Password = "";
                    writeToUri(intent.getData(), exportP12, this.pendingExportKind.equals("magisk") ? "Magisk 模块已导出" : "证书已导出");
                    return;
                } catch (Exception e) {
                    this.pendingP12Password = "";
                    m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导出失败：" + errText(e));
                    return;
                }
            }
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("页面重建后 p12 导出已取消，请重新导出并设密码");
        }
    }

    /* renamed from: lambda$onActivityResult$63$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m83lambda$onActivityResult$63$comyuezyucaptureMainActivity(Intent intent) {
        try {
            InputStream openInputStream = getContentResolver().openInputStream(intent.getData());
            try {
                final List<Record> parse = HarImport.parse(new String(readCapped(openInputStream, Http.MAX_BODY_BYTES, "HAR 文件超过 32MB"), StandardCharsets.UTF_8), System.currentTimeMillis());
                postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda440
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m81lambda$onActivityResult$61$comyuezyucaptureMainActivity(parse);
                    }
                });
                if (openInputStream != null) {
                    openInputStream.close();
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda441
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m82lambda$onActivityResult$62$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$onActivityResult$61$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m81lambda$onActivityResult$61$comyuezyucaptureMainActivity(List list) {
        this.historyRecords = list;
        this.historySessionId = 0L;
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已导入 " + list.size() + " 条 HAR 记录（历史视图）" + (this.state.capturing ? "，抓包仍在后台记录，返回即回实时列表" : ""));
        renderHome(true);
    }

    /* renamed from: lambda$onActivityResult$62$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m82lambda$onActivityResult$62$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：" + errText(exc));
    }

    /* renamed from: lambda$onActivityResult$72$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m92lambda$onActivityResult$72$comyuezyucaptureMainActivity(Uri uri, final int i) {
        try {
            InputStream openInputStream = getContentResolver().openInputStream(uri);
            try {
                final byte[] readCapped = readCapped(openInputStream, 4194304, "证书文件超过 4MB");
                postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda520
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m90lambda$onActivityResult$70$comyuezyucaptureMainActivity(i, readCapped);
                    }
                });
                if (openInputStream != null) {
                    openInputStream.close();
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda521
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m91lambda$onActivityResult$71$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$onActivityResult$70$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m90lambda$onActivityResult$70$comyuezyucaptureMainActivity(final int i, final byte[] bArr) {
        if (i == 18) {
            try {
                X509Certificate parseTrustCa = parseTrustCa(bArr);
                writeFileAtomic(new File(getFilesDir(), "ssl-trust.crt"), bArr);
                this.state.loadSslCerts();
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity(this.state.proxy.extraTrustCert != null && Arrays.equals(this.state.proxy.extraTrustCert.getEncoded(), parseTrustCa.getEncoded()) ? "上游信任 CA 已导入" : "导入后重载失败，请重试");
                renderSslCert();
                return;
            } catch (Exception e) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：" + errText(e) + "（原有信任 CA 未更改）");
                return;
            }
        }
        inputDialog(i == 16 ? "输入 p12 密码（将替换当前 CA）" : i == 22 ? "输入服务端证书 p12 密码" : "输入客户端证书 p12 密码", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda218
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m89lambda$onActivityResult$69$comyuezyucaptureMainActivity(i, bArr, (String) obj);
            }
        });
    }

    /* renamed from: lambda$onActivityResult$69$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m89lambda$onActivityResult$69$comyuezyucaptureMainActivity(final int i, final byte[] bArr, final String str) {
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda395
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m88lambda$onActivityResult$68$comyuezyucaptureMainActivity(i, bArr, str);
            }
        }).start();
    }

    /* renamed from: lambda$onActivityResult$68$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m88lambda$onActivityResult$68$comyuezyucaptureMainActivity(final int i, byte[] bArr, String str) {
        try {
            if (i == 16) {
                this.state.ca.importP12(bArr, str.toCharArray());
                this.state.proxy.invalidateUpstreamFactory();
                this.state.store.sessionBypass.clear();
                postIfPage("cert", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda0
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m84lambda$onActivityResult$64$comyuezyucaptureMainActivity();
                    }
                });
                return;
            }
            if (i == 22) {
                validateClientP12(bArr, str.toCharArray());
                writeFileAtomic(new File(getFilesDir(), "ssl-server.p12"), bArr);
                String encryptSecret = this.state.encryptSecret(str);
                if (encryptSecret != null) {
                    this.state.prefs().edit().putString("sslServerPass", encryptSecret).apply();
                }
                this.state.loadSslCerts();
                postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda1
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m85lambda$onActivityResult$65$comyuezyucaptureMainActivity();
                    }
                });
                return;
            }
            validateClientP12(bArr, str.toCharArray());
            writeFileAtomic(new File(getFilesDir(), "ssl-client.p12"), bArr);
            String encryptSecret2 = this.state.encryptSecret(str);
            if (encryptSecret2 != null) {
                this.state.prefs().edit().putString("sslClientPass", encryptSecret2).apply();
            }
            this.state.loadSslCerts();
            boolean z = this.state.proxy.clientCertP12 != null && Arrays.equals(this.state.proxy.clientCertP12, bArr);
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda2
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m86lambda$onActivityResult$66$comyuezyucaptureMainActivity(z);
                }
            });
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda3
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m87lambda$onActivityResult$67$comyuezyucaptureMainActivity(e, i);
                }
            });
        }
    }

    /* renamed from: lambda$onActivityResult$64$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m84lambda$onActivityResult$64$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("CA 已导入替换，请重新安装证书到系统/浏览器");
        renderCert();
    }

    /* renamed from: lambda$onActivityResult$65$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m85lambda$onActivityResult$65$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(this.state.serverCertP12 != null ? "服务端证书已导入，可在下方开启 MCP HTTPS" : "导入后重载失败，请重试");
        renderSslCert();
    }

    /* renamed from: lambda$onActivityResult$66$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m86lambda$onActivityResult$66$comyuezyucaptureMainActivity(boolean z) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(z ? "客户端证书已导入，双向 TLS 上游将自动出示" : "导入后重载失败，请重试");
        renderSslCert();
    }

    /* renamed from: lambda$onActivityResult$67$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m87lambda$onActivityResult$67$comyuezyucaptureMainActivity(Exception exc, int i) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：" + errText(exc) + (i == 17 ? "（原有客户端证书未更改）" : ""));
    }

    /* renamed from: lambda$onActivityResult$71$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m91lambda$onActivityResult$71$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("读取文件失败：" + errText(exc));
    }

    /* renamed from: lambda$onActivityResult$75$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m95lambda$onActivityResult$75$comyuezyucaptureMainActivity(Intent intent) {
        try {
            InputStream openInputStream = getContentResolver().openInputStream(intent.getData());
            try {
                final PostmanImport.Result parse = PostmanImport.parse(new String(readCapped(openInputStream, Http.MAX_DECODED_BYTES, "Postman 文件超过 16MB"), StandardCharsets.UTF_8));
                postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda188
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m259lambda$renderApi$476$comyuezyucaptureMainActivity(parse);
                    }
                });
                if (openInputStream != null) {
                    openInputStream.close();
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda189
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m94lambda$onActivityResult$74$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$onActivityResult$74$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m94lambda$onActivityResult$74$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：" + errText(exc));
    }

    /* renamed from: lambda$onActivityResult$78$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m98lambda$onActivityResult$78$comyuezyucaptureMainActivity(Intent intent) {
        try {
            InputStream openInputStream = getContentResolver().openInputStream(intent.getData());
            try {
                final byte[] readCapped = readCapped(openInputStream, 4194304, "规则文件超过 4MB");
                postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda527
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m96lambda$onActivityResult$76$comyuezyucaptureMainActivity(readCapped);
                    }
                });
                if (openInputStream != null) {
                    openInputStream.close();
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda528
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m97lambda$onActivityResult$77$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$onActivityResult$76$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m96lambda$onActivityResult$76$comyuezyucaptureMainActivity(byte[] bArr) {
        int importJson = this.state.store.rules.importJson(new String(bArr, StandardCharsets.UTF_8));
        saveRules();
        renderRules();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(importJson > 0 ? "已导入 " + importJson + " 条重写规则（默认禁用，检查后手动启用）" : "导入失败：没有有效规则（格式不对或校验未过）");
    }

    /* renamed from: lambda$onActivityResult$77$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m97lambda$onActivityResult$77$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：" + errText(exc));
    }

    /* JADX WARN: Code restructure failed: missing block: B:15:0x005f, code lost:
    
        throw new java.io.IOException("文件超过 10MB");
     */
    /* renamed from: lambda$onActivityResult$81$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    /* synthetic */ void m101lambda$onActivityResult$81$comyuezyucaptureMainActivity(Uri uri) {
        try {
            InputStream openInputStream = getContentResolver().openInputStream(uri);
            try {
                File file = new File(getFilesDir(), "maplocal");
                file.mkdirs();
                final File file2 = new File(file, "map-" + System.currentTimeMillis() + ".bin");
                FileOutputStream fileOutputStream = new FileOutputStream(file2);
                try {
                    byte[] bArr = new byte[PKIFailureInfo.certRevoked];
                    long j = 0;
                    while (true) {
                        int read = openInputStream.read(bArr);
                        if (read == -1) {
                            fileOutputStream.close();
                            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda82
                                @Override // java.lang.Runnable
                                public final void run() {
                                    MainActivity.this.m99lambda$onActivityResult$79$comyuezyucaptureMainActivity(file2);
                                }
                            });
                            if (openInputStream != null) {
                                openInputStream.close();
                                return;
                            }
                            return;
                        }
                        j += read;
                        if (j > 10485760) {
                            break;
                        } else {
                            fileOutputStream.write(bArr, 0, read);
                        }
                    }
                } finally {
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda83
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m100lambda$onActivityResult$80$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$onActivityResult$79$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m99lambda$onActivityResult$79$comyuezyucaptureMainActivity(File file) {
        if (this.pendingMapFileInput != null) {
            this.pendingMapFileInput.setText(file.getAbsolutePath());
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("Map Local 文件已保存到应用目录");
    }

    /* renamed from: lambda$onActivityResult$80$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m100lambda$onActivityResult$80$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("读取文件失败：" + errText(exc));
    }

    static String errText(Exception exc) {
        String message = exc == null ? null : exc.getMessage();
        return (message == null || message.trim().isEmpty()) ? exc == null ? "未知错误" : exc.getClass().getSimpleName() : message;
    }

    static X509Certificate parseTrustCa(byte[] bArr) throws Exception {
        Certificate generateCertificate = CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(bArr));
        if (!(generateCertificate instanceof X509Certificate)) {
            throw new IllegalArgumentException("不是有效的 X.509 证书");
        }
        X509Certificate x509Certificate = (X509Certificate) generateCertificate;
        x509Certificate.checkValidity();
        return x509Certificate;
    }

    static void validateClientP12(byte[] bArr, char[] cArr) throws Exception {
        Ca.ensureProvider();
        KeyStore keyStore = KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME);
        keyStore.load(new ByteArrayInputStream(bArr), cArr);
        Enumeration<String> aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String nextElement = aliases.nextElement();
            if (keyStore.isKeyEntry(nextElement) && keyStore.getKey(nextElement, cArr) != null && keyStore.getCertificate(nextElement) != null) {
                return;
            }
        }
        throw new IllegalArgumentException("p12 中没有可用的私钥+证书条目");
    }

    static void writeFileAtomic(File file, byte[] bArr) throws IOException {
        File file2 = new File(file.getParentFile(), file.getName() + ".tmp");
        FileOutputStream fileOutputStream = new FileOutputStream(file2);
        try {
            fileOutputStream.write(bArr);
            fileOutputStream.close();
            if (!file2.renameTo(file)) {
                file2.delete();
                throw new IOException("写入 " + file.getName() + " 失败");
            }
        } catch (Throwable th) {
            try {
                fileOutputStream.close();
            } catch (Throwable th2) {
                th.addSuppressed(th2);
            }
            throw th;
        }
    }

    void writeHarToUri(final Uri uri, final List<Record> list, final boolean z) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在生成 HAR…");
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda150
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m573lambda$writeHarToUri$84$comyuezyucaptureMainActivity(uri, list, z);
            }
        }).start();
    }

    /* renamed from: lambda$writeHarToUri$84$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m573lambda$writeHarToUri$84$comyuezyucaptureMainActivity(Uri uri, List list, final boolean z) {
        try {
            OutputStream openOutputStream = getContentResolver().openOutputStream(uri);
            try {
                BufferedWriter bufferedWriter = new BufferedWriter(new OutputStreamWriter(openOutputStream, StandardCharsets.UTF_8));
                try {
                    Export.writeHar(bufferedWriter, list, z);
                    bufferedWriter.close();
                    if (openOutputStream != null) {
                        openOutputStream.close();
                    }
                    postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda625
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.this.m571lambda$writeHarToUri$82$comyuezyucaptureMainActivity(z);
                        }
                    });
                } finally {
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda626
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m572lambda$writeHarToUri$83$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$writeHarToUri$82$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m571lambda$writeHarToUri$82$comyuezyucaptureMainActivity(boolean z) {
        String str;
        if (z) {
            str = "HAR 已导出（敏感头与 URL 敏感参数已打码）";
        } else {
            str = "HAR 已导出（数据脱敏已关，敏感头未打码）";
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(str);
    }

    /* renamed from: lambda$writeHarToUri$83$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m572lambda$writeHarToUri$83$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("HAR 导出失败：" + errText(exc));
    }

    void writeToUri(final Uri uri, final byte[] bArr, final String str) {
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda540
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m576lambda$writeToUri$87$comyuezyucaptureMainActivity(uri, bArr, str);
            }
        }).start();
    }

    /* renamed from: lambda$writeToUri$87$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m576lambda$writeToUri$87$comyuezyucaptureMainActivity(Uri uri, byte[] bArr, final String str) {
        try {
            OutputStream openOutputStream = getContentResolver().openOutputStream(uri);
            try {
                openOutputStream.write(bArr);
                postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda142
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m574lambda$writeToUri$85$comyuezyucaptureMainActivity(str);
                    }
                });
                if (openOutputStream != null) {
                    openOutputStream.close();
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda143
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m575lambda$writeToUri$86$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$writeToUri$86$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m575lambda$writeToUri$86$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("写入失败：" + errText(exc));
    }

    void bulkFavorite(){
        java.util.List<Record> src=new java.util.ArrayList<>(this.viewRecords);
        if(src.isEmpty()){showNotice("当前列表为空");return;}
        confirm("收藏当前筛选结果","收藏当前列表 "+src.size()+" 条记录？",()->{
            int n=0;for(Record r:src){if(!r.favorite){r.favorite=true;saveFavoriteCached(r);n++;}}
            showNotice("已收藏 "+n+" 条");renderHome(true);
        });
    }
    void bulkDelete(){
        java.util.List<Record> src=new java.util.ArrayList<>(this.viewRecords);
        if(src.isEmpty()){showNotice("当前列表为空");return;}
        confirm("删除当前筛选结果","删除当前列表 "+src.size()+" 条记录？收藏记录会保留。",()->{
            int n=0;for(Record r:src){if(!r.favorite){this.state.store.markDeleted(r);this.state.store.records.remove(r);n++;}}
            showNotice("已删除 "+n+" 条");renderHome(true);
        });
    }
    void batchReplay(){
        java.util.List<Record> src=new java.util.ArrayList<>();
        for(Record r:this.viewRecords){
            if(r.url!=null&&(r.url.startsWith("http://")||r.url.startsWith("https://"))
                    &&r.method!=null&&r.method.matches("[A-Z]{2,10}"))src.add(r);
            if(src.size()>=50)break;
        }
        if(src.isEmpty()){showNotice("当前列表没有可重放的请求");return;}
        confirm("批量重放","将按列表顺序重放 "+src.size()+" 条请求（最多 50 条），新记录会出现在列表中。继续？",()->{
            showNotice("批量重放中 0/"+src.size());
            new Thread(()->{
                int ok=0;
                for(int i=0;i<src.size();i++){
                    Record r=src.get(i);
                    Record send=Sender.send(this.state.store,r.method,r.url,r.reqHeaders,r.reqBody,
                        (this.state.capturing&&"VPN".equals(this.state.mode))?this.state.vpnProtector:null,
                        this.state.proxy.senderFactory());
                    if(send.statusCode>0)ok++;
                    final int done=i+1;
                    postAlive(()->showNotice("批量重放中 "+done+"/"+src.size()));
                }
                final int okF=ok;
                saveReplayTask(src,okF);
                postAlive(()->{showNotice("批量重放完成：成功 "+okF+"/"+src.size());
                    if(this.page.equals("home"))renderHome(true);});
            }).start();
        });
    }
    void resend(final Record record, final Runnable runnable) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在重发…");
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda199
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m533lambda$resend$89$comyuezyucaptureMainActivity(record, runnable);
            }
        }).start();
    }

    /* renamed from: lambda$resend$89$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m533lambda$resend$89$comyuezyucaptureMainActivity(Record record, final Runnable runnable) {
        final Record send = Sender.send(this.state.store, record.method, record.url, record.reqHeaders, record.reqBody, (this.state.capturing && "VPN".equals(this.state.mode)) ? this.state.vpnProtector : null, this.state.proxy.senderFactory());
        send.appName = record.appName; send.appId = record.appId; send.resent = true;
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda591
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m532lambda$resend$88$comyuezyucaptureMainActivity(send, runnable);
            }
        });
    }

    /* renamed from: lambda$resend$88$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m532lambda$resend$88$comyuezyucaptureMainActivity(Record record, Runnable runnable) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("重发完成：" + (record.statusCode > 0 ? Integer.valueOf(record.statusCode) : record.state));
        if (runnable != null) {
            runnable.run();
        }
        if (this.page.equals("home")) {
            renderHome(true);
        }
    }

    String validateMethodUrl(String str, String str2) {
        if (str == null || !str.matches("[A-Za-z][A-Za-z0-9_-]{0,19}")) {
            return "方法无效（如 GET/POST）";
        }
        try {
            URI uri = new URI(str2);
            if (!"http".equalsIgnoreCase(uri.getScheme()) && !"https".equalsIgnoreCase(uri.getScheme())) {
                return "URL 需以 http:// 或 https:// 开头";
            }
            if (uri.getHost() == null) {
                return "URL 缺少主机名";
            }
            if (uri.getHost().isEmpty()) {
                return "URL 缺少主机名";
            }
            return null;
        } catch (Exception e) {
            return "URL 格式无效";
        }
    }

    void editResend(final Record record) {
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 20.0f), 0);
        final EditText input = this.ui.input(this, "方法", record.method);
        input.setSingleLine(true);
        final EditText input2 = this.ui.input(this, "URL", record.url);
        input2.setSingleLine(true);
        final EditText input3 = this.ui.input(this, "请求头（每行 名: 值）", headersText(record.reqHeaders));
        input3.setMinLines(4);
        input3.setGravity(48);
        final boolean isBinary = isBinary(record.reqBody);
        final EditText input4 = this.ui.input(this, isBinary ? "请求体为二进制（" + record.reqBody.length + " B），留空保持原样，填写则整体替换" : "请求体", isBinary ? "" : new String(record.reqBody, StandardCharsets.UTF_8));
        input4.setMinLines(3);
        input4.setGravity(48);
        if (isBinary) {
            col.addView(this.ui.tv(this, "原请求体含二进制字节，文本框留空将原样发送；填写内容会以 UTF-8 整体替换。", 12.0f, this.ui.warnText, false));
        }
        col.addView(input);
        col.addView(space(8));
        col.addView(input2);
        col.addView(space(8));
        col.addView(input3);
        col.addView(space(8));
        col.addView(input4);
        final AlertDialog create = dialogBuilder().setTitle("编辑后重发").setView(scrollWrap(col)).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("发送", (DialogInterface.OnClickListener) null).create();
        create.setOnShowListener(new DialogInterface.OnShowListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda606
            @Override // android.content.DialogInterface.OnShowListener
            public final void onShow(DialogInterface dialogInterface) {
                MainActivity.this.m62lambda$editResend$91$comyuezyucaptureMainActivity(create, input, input2, input3, input4, isBinary, record, dialogInterface);
            }
        });
        create.show();
    }

    /* renamed from: lambda$editResend$91$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m62lambda$editResend$91$comyuezyucaptureMainActivity(final AlertDialog alertDialog, final EditText editText, final EditText editText2, final EditText editText3, final EditText editText4, final boolean z, final Record record, DialogInterface dialogInterface) {
        alertDialog.getButton(-1).setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda539
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m61lambda$editResend$90$comyuezyucaptureMainActivity(editText, editText2, editText3, editText4, z, record, alertDialog, view);
            }
        });
    }

    /* renamed from: lambda$editResend$90$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m61lambda$editResend$90$comyuezyucaptureMainActivity(EditText editText, EditText editText2, EditText editText3, EditText editText4, boolean z, Record record, AlertDialog alertDialog, View view) {
        String validateMethodUrl = validateMethodUrl(editText.getText().toString().trim(), editText2.getText().toString().trim());
        if (validateMethodUrl != null) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity(validateMethodUrl);
            return;
        }
        Record record2 = new Record();
        record2.method = editText.getText().toString().trim().toUpperCase(Locale.ROOT);
        record2.url = editText2.getText().toString().trim();
        record2.reqHeaders = parseHeaders(editText3.getText().toString());
        String obj = editText4.getText().toString();
        record2.reqBody = (z && obj.isEmpty()) ? record.reqBody : obj.getBytes(StandardCharsets.UTF_8);
        int countBadHeaderLines = countBadHeaderLines(editText3.getText().toString());
        if (countBadHeaderLines > 0) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("有 " + countBadHeaderLines + " 行请求头格式无效已忽略（需 名: 值）");
        }
        alertDialog.dismiss();
        resend(record2, null);
    }

    View space(int i) {
        Space space = new Space(this);
        space.setLayoutParams(new LinearLayout.LayoutParams(1, this.ui.dp(this, i)));
        return space;
    }

    ScrollView scrollWrap(View view) {
        ScrollView scrollView = new ScrollView(this);
        scrollView.setVerticalScrollBarEnabled(false);
        scrollView.addView(view);
        return scrollView;
    }

    String headersText(List<String[]> list) {
        StringBuilder sb = new StringBuilder();
        for (String[] strArr : list) {
            sb.append(strArr[0]).append(": ").append(strArr[1]).append('\n');
        }
        return sb.toString();
    }

    static boolean isBinary(byte[] bArr) {
        if (bArr == null || bArr.length == 0) {
            return false;
        }
        if (bArr.length >= 2 && ((bArr[0] == -1 && bArr[1] == -2) || (bArr[0] == -2 && bArr[1] == -1))) {
            return false;
        }
        int min = Math.min(bArr.length, PKIFailureInfo.certConfirmed);
        int i = 0;
        for (int i2 = 0; i2 < min; i2++) {
            int i3 = bArr[i2] & 255;
            if (i3 == 0) {
                return true;
            }
            if (i3 < 9 || (i3 > 13 && i3 < 32)) {
                i++;
            }
        }
        return i > min / 10;
    }

    static int countBadHeaderLines(String str) {
        int i = 0;
        for (String str2 : str.split("\n")) {
            if (!str2.trim().isEmpty() && str2.indexOf(58) <= 0) {
                i++;
            }
        }
        return i;
    }

    List<String[]> parseHeaders(String str) {
        int indexOf;
        ArrayList arrayList = new ArrayList();
        for (String str2 : str.split("\n")) {
            if (!str2.trim().startsWith("#") && (indexOf = str2.indexOf(58)) > 0) {
                arrayList.add(new String[]{str2.substring(0, indexOf).trim(), str2.substring(indexOf + 1).trim()});
            }
        }
        return arrayList;
    }

    View drawerSection(String str) {
        return drawerSection(str, false, null);
    }

    View drawerSection(String str, boolean z, final Runnable runnable) {
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 2.0f));
        TextView tv = this.ui.tv(this, str, 13.0f, this.ui.sub, true);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        row.addView(new IconView(this, z ? "chev-up" : "chev", this.ui.sub, 20.0f));
        if (runnable != null) {
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda373
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    runnable.run();
                }
            });
        }
        return row;
    }

    View swipeRightClose(View view, Runnable runnable) {
        return swipeRightClose(view, runnable, null);
    }

    View swipeRightClose(final View view, final Runnable runnable, final Runnable runnable2) {
        FrameLayout frameLayout = new FrameLayout(this);
        TextView tv = this.ui.tv(this, "关闭", 14.0f, -1, true);
        tv.setGravity(16);
        tv.setPadding(this.ui.dp(this, 18.0f), 0, 0, 0);
        tv.setBackgroundColor(-5036514);
        frameLayout.addView(tv, new FrameLayout.LayoutParams(-1, -1));
        view.setBackgroundColor(this.ui.bg);
        frameLayout.addView(view, new FrameLayout.LayoutParams(-1, -2));
        final float[] fArr = {0.0f, 0.0f};
        final boolean[] zArr = {false};
        final boolean[] zArr2 = {false};
        final Runnable[] runnableArr = {null};
        view.setOnTouchListener(new View.OnTouchListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda638
            @Override // android.view.View.OnTouchListener
            public final boolean onTouch(View view2, MotionEvent motionEvent) {
                return MainActivity.this.m565lambda$swipeRightClose$94$comyuezyucaptureMainActivity(fArr, zArr, zArr2, runnable2, runnableArr, view, runnable, view2, motionEvent);
            }
        });
        return frameLayout;
    }

    /* renamed from: lambda$swipeRightClose$94$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m565lambda$swipeRightClose$94$comyuezyucaptureMainActivity(float[] fArr, boolean[] zArr, final boolean[] zArr2, final Runnable runnable, Runnable[] runnableArr, View view, Runnable runnable2, final View view2, MotionEvent motionEvent) {
        switch (motionEvent.getActionMasked()) {
            case 0:
                fArr[0] = motionEvent.getRawX();
                fArr[1] = motionEvent.getRawY();
                zArr[0] = false;
                zArr2[0] = false;
                if (runnable != null) {
                    runnableArr[0] = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda524
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.lambda$swipeRightClose$93(zArr2, view2, runnable);
                        }
                    };
                    this.handler.postDelayed(runnableArr[0], 520L);
                }
                return true;
            case 1:
            case 3:
                if (runnableArr[0] != null) {
                    this.handler.removeCallbacks(runnableArr[0]);
                }
                if (zArr2[0]) {
                    return true;
                }
                if (!zArr[0] && motionEvent.getActionMasked() == 1) {
                    view2.performClick();
                    return true;
                }
                if (!zArr[0]) {
                    return false;
                }
                float rawX = motionEvent.getRawX() - fArr[0];
                view.animate().translationX(0.0f).setDuration(140L).setInterpolator(new android.view.animation.DecelerateInterpolator()).start();
                zArr[0] = false;
                if (rawX > this.ui.dp(this, 48.0f) && motionEvent.getActionMasked() == 1) {
                    runnable2.run();
                }
                return true;
            case 2:
                float rawX2 = motionEvent.getRawX() - fArr[0];
                float rawY = motionEvent.getRawY() - fArr[1];
                if ((Math.abs(rawX2) > this.ui.dp(this, 10.0f) || Math.abs(rawY) > this.ui.dp(this, 10.0f)) && runnableArr[0] != null) {
                    this.handler.removeCallbacks(runnableArr[0]);
                }
                if (!zArr[0] && rawX2 > this.ui.dp(this, 4.0f) && rawX2 > Math.abs(rawY) * 0.8f) {
                    zArr[0] = true;
                    if (view2.getParent() != null) {
                        view2.getParent().requestDisallowInterceptTouchEvent(true);
                    }
                }
                if (zArr[0]) {
                    view.setTranslationX(Math.max(0.0f, rawX2));
                }
                return true;
            default:
                return false;
        }
    }

    static /* synthetic */ void lambda$swipeRightClose$93(boolean[] zArr, View view, Runnable runnable) {
        zArr[0] = true;
        view.performHapticFeedback(0);
        runnable.run();
    }

    View swipeLeftRemove(final View view, final Runnable runnable) {
        if (!this.state.store.settings.swipeDelete) {
            return view;
        }
        final float[] fArr = {0.0f, 0.0f};
        final boolean[] zArr = {false};
        FrameLayout frameLayout = new FrameLayout(this) { // from class: com.yuez.yucapture.MainActivity.3
            @Override // android.view.ViewGroup
            public boolean onInterceptTouchEvent(MotionEvent motionEvent) {
                switch (motionEvent.getActionMasked()) {
                    case 0:
                        fArr[0] = motionEvent.getRawX();
                        fArr[1] = motionEvent.getRawY();
                        zArr[0] = false;
                        return false;
                    case 1:
                    default:
                        return false;
                    case 2:
                        float rawX = motionEvent.getRawX() - fArr[0];
                        float rawY = motionEvent.getRawY() - fArr[1];
                        if (!zArr[0] && rawX < (-MainActivity.this.ui.dp(MainActivity.this, 4.0f)) && (-rawX) > Math.abs(rawY) * 0.8f) {
                            zArr[0] = true;
                            if (getParent() != null) {
                                getParent().requestDisallowInterceptTouchEvent(true);
                            }
                            return true;
                        }
                        return zArr[0];
                }
            }

            @Override // android.view.View
            public boolean onTouchEvent(MotionEvent motionEvent) {
                switch (motionEvent.getActionMasked()) {
                    case 0:
                        fArr[0] = motionEvent.getRawX();
                        fArr[1] = motionEvent.getRawY();
                        zArr[0] = false;
                        return true;
                    case 1:
                    case 3:
                        if (zArr[0]) {
                            float rawX = motionEvent.getRawX() - fArr[0];
                            view.animate().translationX(0.0f).setDuration(140L).setInterpolator(new android.view.animation.DecelerateInterpolator()).start();
                            zArr[0] = false;
                            if (rawX < (-MainActivity.this.ui.dp(MainActivity.this, 48.0f)) && motionEvent.getActionMasked() == 1) {
                                runnable.run();
                            }
                        }
                        return true;
                    case 2:
                        float rawX2 = motionEvent.getRawX() - fArr[0];
                        float rawY = motionEvent.getRawY() - fArr[1];
                        if (!zArr[0] && rawX2 < (-MainActivity.this.ui.dp(MainActivity.this, 4.0f)) && (-rawX2) > Math.abs(rawY) * 0.8f) {
                            zArr[0] = true;
                            if (getParent() != null) {
                                getParent().requestDisallowInterceptTouchEvent(true);
                            }
                        }
                        if (zArr[0]) {
                            view.setTranslationX(Math.min(0.0f, rawX2));
                        }
                        return true;
                    default:
                        return super.onTouchEvent(motionEvent);
                }
            }
        };
        TextView tv = this.ui.tv(this, "移除", 14.0f, -1, true);
        tv.setGravity(8388629);
        tv.setPadding(0, 0, this.ui.dp(this, 18.0f), 0);
        tv.setBackgroundColor(-5036514);
        frameLayout.addView(tv, new FrameLayout.LayoutParams(-1, -1));
        view.setBackgroundColor(this.ui.bg);
        frameLayout.addView(view, new FrameLayout.LayoutParams(-1, -2));
        return frameLayout;
    }

    void openDrawer() {
        String str;
        LinearLayout col = this.ui.col(this);
        col.setBackgroundColor(this.ui.bg);
        LinearLayout col2 = this.ui.col(this);
        col2.setBackgroundColor(this.ui.bg);
        col2.setPadding(0, 0, 0, this.ui.dp(this, 88.0f));
        LinearLayout row = this.ui.row(this);
        row.setBackgroundColor(this.ui.surface);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f));
        FrameLayout frameLayout = new FrameLayout(this);
        int dp = this.ui.dp(this, 36.0f);
        frameLayout.setLayoutParams(new LinearLayout.LayoutParams(dp, dp));
        frameLayout.addView(new IconView(this, "plane", this.ui.accent, 32.0f), new FrameLayout.LayoutParams(this.ui.dp(this, 32.0f), this.ui.dp(this, 32.0f), 17));
        row.addView(frameLayout);
        LinearLayout col3 = this.ui.col(this);
        col3.setPadding(this.ui.dp(this, 9.0f), 0, 0, 0);
        col3.addView(this.ui.tv(this, "YuCapture", 19.0f, this.ui.text, true));
        Ui ui = this.ui;
        if (this.state.capturing) {
            str = (this.state.store.recordPaused ? "已暂停记录 · " : "抓包中 · ") + this.state.mode + " · " + (this.state.proxy.boundPort > 0 ? this.state.proxy.boundPort : this.state.store.settings.proxyPort);
        } else {
            str = "未启动 · 纯本地";
        }
        col3.addView(ui.tv(this, str, 13.0f, this.ui.sub, false));
        col3.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(col3);
        LinearLayout linearLayout2 = new LinearLayout(this);
        linearLayout2.setContentDescription("新建标签页");
        linearLayout2.setPadding(this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f));
        linearLayout2.addView(new IconView(this, "circle-plus", this.ui.text, 24.0f));
        linearLayout2.setClickable(true);
        row.addView(linearLayout2);
        col.addView(row);
        final AlertDialog[] alertDialogArr = new AlertDialog[1];
        final Consumer consumer = new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda244
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.lambda$openDrawer$95(alertDialogArr, (Runnable) obj);
            }
        };
        linearLayout2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda265
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m154lambda$openDrawer$99$comyuezyucaptureMainActivity(consumer, view);
            }
        });
        LinearLayout row2 = this.ui.row(this);
        row2.setBackgroundColor(this.ui.warn);
        row2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 11.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 11.0f));
        boolean z = caInstalled() || RootMode.systemCertInstalled(this.state);
        TextView tv = this.ui.tv(this, (z && this.state.store.settings.decrypt) ? "增强模式已启用" : z ? "证书已就绪，点此开启解密" : "启用增强模式", 16.0f, -1, false);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row2.addView(tv);
        row2.addView(new IconView(this, "arrow-right", -1, 22.0f));
        row2.setClickable(true);
        row2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda266
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m108lambda$openDrawer$101$comyuezyucaptureMainActivity(consumer, view);
            }
        });
        if (!z || !this.state.store.settings.decrypt) {
            col2.addView(row2);
        }
        loadTabs();
        syncDraftToTab();
        final Runnable[] runnableArr = {null};
        runnableArr[0] = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda267
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m109lambda$openDrawer$102$comyuezyucaptureMainActivity(alertDialogArr);
            }
        };
        col2.addView(drawerSection("标签页", this.foldTabs, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda268
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m110lambda$openDrawer$103$comyuezyucaptureMainActivity(runnableArr);
            }
        }));
        if (!this.foldTabs) {
            boolean z2 = this.activeTab < 0;
            LinearLayout row3 = this.ui.row(this);
            row3.setPadding(0, this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
            View view = new View(this);
            view.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 3.0f), this.ui.dp(this, 26.0f)));
            view.setBackgroundColor(z2 ? this.ui.accent : 0);
            row3.addView(view);
            Ui ui2 = this.ui;
            IconView iconView = new IconView(this, "signal", z2 ? ui2.accent : ui2.sub, 22.0f);
            LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(this.ui.dp(this, 22.0f), this.ui.dp(this, 22.0f));
            layoutParams.leftMargin = this.ui.dp(this, 13.0f);
            iconView.setLayoutParams(layoutParams);
            row3.addView(iconView);
            TextView tv2 = this.ui.tv(this, "调试", 16.0f, z2 ? this.ui.accent : this.ui.sub, false);
            tv2.setPadding(this.ui.dp(this, 14.0f), 0, 0, 0);
            row3.addView(tv2);
            row3.addView(this.ui.tv(this, "(" + this.state.store.records.size() + ")", 16.0f, this.ui.good, false));
            row3.setClickable(true);
            row3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda269
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    MainActivity.this.m112lambda$openDrawer$105$comyuezyucaptureMainActivity(consumer, view2);
                }
            });
            row3.setOnLongClickListener(new View.OnLongClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda270
                @Override // android.view.View.OnLongClickListener
                public final boolean onLongClick(View view2) {
                    return MainActivity.this.m113lambda$openDrawer$106$comyuezyucaptureMainActivity(runnableArr, view2);
                }
            });
            col2.addView(row3);
            int i = 0;
            while (i < this.apiTabs.size()) {
                ApiTab apiTab = this.apiTabs.get(i);
                boolean z3 = i == this.activeTab;
                LinearLayout row4 = this.ui.row(this);
                row4.setPadding(0, this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
                View view2 = new View(this);
                view2.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 3.0f), this.ui.dp(this, 26.0f)));
                view2.setBackgroundColor(z3 ? this.ui.accent : 0);
                row4.addView(view2);
                Ui ui3 = this.ui;
                IconView iconView2 = new IconView(this, "plane", z3 ? ui3.accent : ui3.sub, 22.0f);
                LinearLayout.LayoutParams layoutParams2 = new LinearLayout.LayoutParams(this.ui.dp(this, 22.0f), this.ui.dp(this, 22.0f));
                layoutParams2.leftMargin = this.ui.dp(this, 13.0f);
                iconView2.setLayoutParams(layoutParams2);
                row4.addView(iconView2);
                Ui ui4 = this.ui;
                String tabDisplayName = tabDisplayName(apiTab);
                Ui ui5 = this.ui;
                TextView tv3 = ui4.tv(this, tabDisplayName, 16.0f, z3 ? ui5.accent : ui5.sub, false);
                tv3.setPadding(this.ui.dp(this, 14.0f), 0, 0, 0);
                tv3.setSingleLine(true);
                tv3.setEllipsize(TextUtils.TruncateAt.END);
                tv3.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
                row4.addView(tv3);
                if (!apiTab.saved) {
                    View view3 = new View(this);
                    view3.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 9.0f), this.ui.dp(this, 9.0f)));
                    view3.setBackground(this.ui.round(this, this.ui.accent, 0, 5.0f));
                    row4.addView(view3);
                }
                row4.setClickable(true);
                final int cap4633i = i;
                row4.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda271
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view4) {
                        MainActivity.this.m115lambda$openDrawer$108$comyuezyucaptureMainActivity(consumer, cap4633i, view4);
                    }
                });
                final int cap4639i = i;
                row4.setOnLongClickListener(new View.OnLongClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda272
                    @Override // android.view.View.OnLongClickListener
                    public final boolean onLongClick(View view4) {
                        return MainActivity.this.m116lambda$openDrawer$109$comyuezyucaptureMainActivity(cap4639i, runnableArr, view4);
                    }
                });
                final int cap4645i = i;
                final int cap4650i = i;
                col2.addView(swipeRightClose(row4, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda245
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m117lambda$openDrawer$110$comyuezyucaptureMainActivity(cap4645i, runnableArr);
                    }
                }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda246
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m118lambda$openDrawer$111$comyuezyucaptureMainActivity(cap4650i, runnableArr);
                    }
                }));
                i++;
            }
        }
        col2.addView(drawerSection("功能", this.foldFunc, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda247
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m119lambda$openDrawer$112$comyuezyucaptureMainActivity(runnableArr);
            }
        }));
        if (!this.foldFunc) {
            col2.addView(this.ui.menuRow(this, "stack", "API集合", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda248
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m121lambda$openDrawer$114$comyuezyucaptureMainActivity(consumer);
                }
            }));
            col2.addView(this.ui.menuRow(this, "heart", "我的收藏", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda249
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m123lambda$openDrawer$116$comyuezyucaptureMainActivity(consumer);
                }
            }));
            col2.addView(this.ui.menuRow(this, "history", "历史记录", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda250
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m125lambda$openDrawer$118$comyuezyucaptureMainActivity(consumer);
                }
            }));
                        col2.addView(this.ui.menuRow(this, "shield", "证书管理", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda252
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m129lambda$openDrawer$122$comyuezyucaptureMainActivity(consumer);
                }
            }));
            col2.addView(this.ui.menuRow(this, "code", "MCP服务", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda253
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m131lambda$openDrawer$124$comyuezyucaptureMainActivity(consumer);
                }
            }));
            col2.addView(this.ui.menuRow(this, "edit", "改写规则", this.state.store.rules.rules.size() + " 条", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda254
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m133lambda$openDrawer$126$comyuezyucaptureMainActivity(consumer);
                }
            }));
            col2.addView(this.ui.menuRow(this, "grid", "工具箱", "", ()->consumer.accept((Runnable)()->renderToolbox())));
        }
        col2.addView(drawerSection("其他", this.foldOther, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda256
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m134lambda$openDrawer$127$comyuezyucaptureMainActivity(runnableArr);
            }
        }));
        if (!this.foldOther) {
            col2.addView(this.ui.menuRow(this, "gear", "设置", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda257
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m136lambda$openDrawer$129$comyuezyucaptureMainActivity(consumer);
                }
            }));
            col2.addView(this.ui.menuRow(this, "help", "使用说明", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda259
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m140lambda$openDrawer$133$comyuezyucaptureMainActivity(consumer);
                }
            }));
                                            }
        try {
            final Class<?> cls = Class.forName(getPackageName().replace(".dev", "") + new StringBuilder().append(".Self").append("CheckActivity").toString());
            col2.addView(this.ui.menuRow(this, "check", (String) cls.getMethod(AnnotatedPrivateKey.LABEL, new Class[0]).invoke(null, new Object[0]), "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda263
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m148lambda$openDrawer$141$comyuezyucaptureMainActivity(consumer, cls);
                }
            }));
        } catch (Exception e) {
        }
        col2.addView(this.ui.hairline(this));
        TextView tv4 = this.ui.tv(this, "YuCapture 0.1.0 · 纯本地抓包", 12.0f, this.ui.sub, false);
        tv4.setPadding(this.ui.dp(this, 18.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 18.0f), this.ui.dp(this, 18.0f));
        col2.addView(tv4);
        FrameLayout frameLayout2 = new FrameLayout(this);
        frameLayout2.addView(scrollWrap(col2), new FrameLayout.LayoutParams(-1, -1));
        FrameLayout frameLayout3 = new FrameLayout(this);
        frameLayout3.setBackground(this.ui.round(this, this.ui.surface, this.ui.line, 14.0f));
        frameLayout3.setContentDescription("编辑请求");
        frameLayout3.addView(new IconView(this, "pencil-fill", this.ui.text, 38.0f), new FrameLayout.LayoutParams(this.ui.dp(this, 38.0f), this.ui.dp(this, 38.0f), 17));
        FrameLayout.LayoutParams layoutParams3 = new FrameLayout.LayoutParams(this.ui.dp(this, 56.0f), this.ui.dp(this, 56.0f), 8388693);
        layoutParams3.rightMargin = this.ui.dp(this, 19.0f);
        layoutParams3.bottomMargin = this.ui.dp(this, 18.0f);
        frameLayout3.setLayoutParams(layoutParams3);
        frameLayout3.setClickable(true);
        frameLayout3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda264
            @Override // android.view.View.OnClickListener
            public final void onClick(View view4) {
                MainActivity.this.m150lambda$openDrawer$143$comyuezyucaptureMainActivity(consumer, view4);
            }
        });
        frameLayout2.addView(frameLayout3);
        col.addView(frameLayout2, new LinearLayout.LayoutParams(-1, 0, 1.0f));
        AlertDialog create = dialogBuilder().setView(col).create();
        alertDialogArr[0] = create;
        create.show();
        Window window = create.getWindow();
        if (window != null) {
            WindowManager.LayoutParams attributes = window.getAttributes();
            attributes.width = (int) (getResources().getDisplayMetrics().widthPixels * 0.75d);
            attributes.height = -1;
            attributes.gravity = 8388611;
            attributes.dimAmount = 0.25f;
            window.setAttributes(attributes);
            window.addFlags(android.view.WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
            window.setStatusBarColor(this.ui.bg);
            window.getDecorView().setSystemUiVisibility(this.ui.dark ? 0 : 8208);
            window.setBackgroundDrawable(new ColorDrawable(this.ui.bg));
        }
    }

    static /* synthetic */ void lambda$openDrawer$95(AlertDialog[] alertDialogArr, Runnable runnable) {
        if (alertDialogArr[0] != null) {
            alertDialogArr[0].dismiss();
        }
        runnable.run();
    }

    /* renamed from: lambda$openDrawer$96$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m151lambda$openDrawer$96$comyuezyucaptureMainActivity() {
        renderHome(true);
    }

    /* renamed from: lambda$openDrawer$97$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m152lambda$openDrawer$97$comyuezyucaptureMainActivity(Consumer consumer, View view) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda562
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m151lambda$openDrawer$96$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$98$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m153lambda$openDrawer$98$comyuezyucaptureMainActivity() {
        newApiTab();
        this.apiDetail = true;
        this.apiComposerOpen = true;
        ensureApiFolder(this.apiFolder);
        gotoPage("api");
    }

    /* renamed from: lambda$openDrawer$99$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m154lambda$openDrawer$99$comyuezyucaptureMainActivity(Consumer consumer, View view) {
        anchoredMenu(new String[][]{{"globe", "新建HTTP"}, {"link", "新建WebSocket"}, {"copy", "剪贴板导入"}, {"file", "打开文件"}},
            new Runnable[]{
                () -> consumer.accept((Runnable) () -> { m153lambda$openDrawer$98$comyuezyucaptureMainActivity(); this.apiWsMode = false; resetApiDraft(false); renderApi(); }),
                () -> consumer.accept((Runnable) () -> { m153lambda$openDrawer$98$comyuezyucaptureMainActivity(); this.apiWsMode = true; resetApiDraft(true); renderApi(); }),
                () -> consumer.accept((Runnable) () -> {
                    m153lambda$openDrawer$98$comyuezyucaptureMainActivity();
                    String clip = "";
                    try {
                        android.content.ClipData cd = ((ClipboardManager) getSystemService("clipboard")).getPrimaryClip();
                        if (cd != null && cd.getItemCount() > 0) clip = String.valueOf(cd.getItemAt(0).coerceToText(this));
                    } catch (Exception e) { }
                    if (clip.trim().isEmpty()) { m574lambda$writeToUri$85$comyuezyucaptureMainActivity("剪贴板是空的"); return; }
                    if (clip.trim().startsWith("curl")) m231lambda$renderApi$447$comyuezyucaptureMainActivity(clip);
                    else if (clip.contains("HTTP/")) m229lambda$renderApi$445$comyuezyucaptureMainActivity(clip);
                    else {
                        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?:https?|wss?)://[^\\s'\"]+").matcher(clip);
                        if (m.find()) { this.apiDraftUrl = m.group(); this.apiWsMode = this.apiDraftUrl.startsWith("ws"); renderApi(); m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已从剪贴板导入 URL"); }
                        else m574lambda$writeToUri$85$comyuezyucaptureMainActivity("剪贴板里没找到 URL/cURL/报文");
                    }
                }),
                () -> consumer.accept((Runnable) () -> {
                    m153lambda$openDrawer$98$comyuezyucaptureMainActivity();
                    Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
                    intent.setType("*/*");
                    startActivityForResult(intent, 23);
                })
            });
    }

    /* renamed from: lambda$openDrawer$100$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m107lambda$openDrawer$100$comyuezyucaptureMainActivity() {
        gotoPage("enhance");
    }

    /* renamed from: lambda$openDrawer$101$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m108lambda$openDrawer$101$comyuezyucaptureMainActivity(Consumer consumer, View view) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda579
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m107lambda$openDrawer$100$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$102$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m109lambda$openDrawer$102$comyuezyucaptureMainActivity(AlertDialog[] alertDialogArr) {
        if (alertDialogArr[0] != null) {
            alertDialogArr[0].dismiss();
        }
        openDrawer();
    }

    /* renamed from: lambda$openDrawer$103$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m110lambda$openDrawer$103$comyuezyucaptureMainActivity(Runnable[] runnableArr) {
        this.foldTabs = !this.foldTabs;
        runnableArr[0].run();
    }

    /* renamed from: lambda$openDrawer$104$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m111lambda$openDrawer$104$comyuezyucaptureMainActivity() {
        this.activeTab = -1;
        persistTabs();
        this.historyRecords = null;
        this.historySessionId = 0L;
        renderHome(true);
    }

    /* renamed from: lambda$openDrawer$105$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m112lambda$openDrawer$105$comyuezyucaptureMainActivity(Consumer consumer, View view) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda448
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m111lambda$openDrawer$104$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$106$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m113lambda$openDrawer$106$comyuezyucaptureMainActivity(Runnable[] runnableArr, View view) {
        debugLongMenu(runnableArr[0]);
        return true;
    }

    /* renamed from: lambda$openDrawer$108$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m115lambda$openDrawer$108$comyuezyucaptureMainActivity(Consumer consumer, final int i, View view) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda225
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m114lambda$openDrawer$107$comyuezyucaptureMainActivity(i);
            }
        });
    }

    /* renamed from: lambda$openDrawer$109$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m116lambda$openDrawer$109$comyuezyucaptureMainActivity(int i, Runnable[] runnableArr, View view) {
        tabLongMenu(i, runnableArr[0]);
        return true;
    }

    /* renamed from: lambda$openDrawer$110$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m117lambda$openDrawer$110$comyuezyucaptureMainActivity(int i, Runnable[] runnableArr) {
        closeApiTab(i, false, runnableArr[0]);
    }

    /* renamed from: lambda$openDrawer$111$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m118lambda$openDrawer$111$comyuezyucaptureMainActivity(int i, Runnable[] runnableArr) {
        tabLongMenu(i, runnableArr[0]);
    }

    /* renamed from: lambda$openDrawer$112$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m119lambda$openDrawer$112$comyuezyucaptureMainActivity(Runnable[] runnableArr) {
        this.foldFunc = !this.foldFunc;
        runnableArr[0].run();
    }

    /* renamed from: lambda$openDrawer$113$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m120lambda$openDrawer$113$comyuezyucaptureMainActivity() {
        gotoPage("api");
    }

    /* renamed from: lambda$openDrawer$114$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m121lambda$openDrawer$114$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda60
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m120lambda$openDrawer$113$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$115$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m122lambda$openDrawer$115$comyuezyucaptureMainActivity() {
        gotoPage("favorites");
    }

    /* renamed from: lambda$openDrawer$116$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m123lambda$openDrawer$116$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda216
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m122lambda$openDrawer$115$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$117$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m124lambda$openDrawer$117$comyuezyucaptureMainActivity() {
        gotoPage("history");
    }

    /* renamed from: lambda$openDrawer$118$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m125lambda$openDrawer$118$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda97
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m124lambda$openDrawer$117$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$119$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m126lambda$openDrawer$119$comyuezyucaptureMainActivity() {
        renderHome(true);
    }

    /* renamed from: lambda$openDrawer$120$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m127lambda$openDrawer$120$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda197
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m126lambda$openDrawer$119$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$121$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m128lambda$openDrawer$121$comyuezyucaptureMainActivity() {
        gotoPage("cert");
    }

    /* renamed from: lambda$openDrawer$122$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m129lambda$openDrawer$122$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda582
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m128lambda$openDrawer$121$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$123$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m130lambda$openDrawer$123$comyuezyucaptureMainActivity() {
        gotoPage("mcp");
    }

    /* renamed from: lambda$openDrawer$124$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m131lambda$openDrawer$124$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda73
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m130lambda$openDrawer$123$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$125$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m132lambda$openDrawer$125$comyuezyucaptureMainActivity() {
        gotoPage("rules");
    }

    /* renamed from: lambda$openDrawer$126$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m133lambda$openDrawer$126$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda474
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m132lambda$openDrawer$125$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$127$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m134lambda$openDrawer$127$comyuezyucaptureMainActivity(Runnable[] runnableArr) {
        this.foldOther = !this.foldOther;
        runnableArr[0].run();
    }

    /* renamed from: lambda$openDrawer$128$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m135lambda$openDrawer$128$comyuezyucaptureMainActivity() {
        gotoPage("settings");
    }

    /* renamed from: lambda$openDrawer$129$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m136lambda$openDrawer$129$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda226
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m135lambda$openDrawer$128$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$131$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m138lambda$openDrawer$131$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda279
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m137lambda$openDrawer$130$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$130$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m137lambda$openDrawer$130$comyuezyucaptureMainActivity() {
        
    }

    /* renamed from: lambda$openDrawer$132$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m139lambda$openDrawer$132$comyuezyucaptureMainActivity() {
        gotoPage("about");
    }

    /* renamed from: lambda$openDrawer$133$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m140lambda$openDrawer$133$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda375
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m139lambda$openDrawer$132$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openDrawer$141$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m148lambda$openDrawer$141$comyuezyucaptureMainActivity(Consumer consumer, final Class cls) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda547
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m147lambda$openDrawer$140$comyuezyucaptureMainActivity(cls);
            }
        });
    }

    /* renamed from: lambda$openDrawer$140$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m147lambda$openDrawer$140$comyuezyucaptureMainActivity(Class cls) {
        startActivity(new Intent(this, (Class<?>) cls));
    }

    /* renamed from: lambda$openDrawer$142$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m149lambda$openDrawer$142$comyuezyucaptureMainActivity() {
        loadTabs();
        if (this.activeTab < 0) {
            newApiTab();
        } else {
            loadTabToDraft(this.apiTabs.get(this.activeTab));
        }
        this.apiDetail = true;
        this.apiComposerOpen = true;
        ensureApiFolder(this.apiFolder);
        gotoPage("api");
    }

    /* renamed from: lambda$openDrawer$143$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m150lambda$openDrawer$143$comyuezyucaptureMainActivity(Consumer consumer, View view) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda135
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m149lambda$openDrawer$142$comyuezyucaptureMainActivity();
            }
        });
    }

    void menuItems(String[] labels, java.util.function.IntConsumer handler) {
        String[][] items = new String[labels.length][];
        Runnable[] acts = new Runnable[labels.length];
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            String lb = labels[i];
            String icon = lb.contains("删除") ? "trash" : lb.contains("复制") ? "copy" : lb.contains("导出") || lb.contains("下载") ? "export" : lb.contains("导入") || lb.contains("粘贴") ? "download" : lb.contains("分享") ? "share" : lb.contains("重命名") || lb.contains("编辑") ? "edit" : lb.contains("收藏") || lb.contains("星标") ? "star" : lb.contains(" - ") ? "code" : "grid";
            items[i] = new String[]{icon, lb};
            acts[i] = () -> handler.accept(idx);
        }
        anchoredMenu(items, acts);
    }

    void anchoredMenu(String[][] strArr, final Runnable[] runnableArr) {
        LinearLayout col = this.ui.col(this);
        col.setBackground(this.ui.round(this, this.ui.surface, 0, 6.0f));
        final AlertDialog[] alertDialogArr = new AlertDialog[1];
        for (int i = 0; i < strArr.length; i++) {
            final int cap5176i = i;
            col.addView(this.ui.menuRowInline(this, strArr[i][0], strArr[i][1], "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda477
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.lambda$anchoredMenu$144(alertDialogArr, runnableArr, cap5176i);
                }
            }));
        }
        LinearLayout col2 = this.ui.col(this);
        col2.addView(col);
        col2.addView(space(10));
        AlertDialog create = dialogBuilder().setView(scrollWrap(col2)).create();
        alertDialogArr[0] = create;
        create.show();
        Window window = create.getWindow();
        if (window != null) {
            WindowManager.LayoutParams attributes = window.getAttributes();
            int longest = 0;
            for (String[] it : strArr) longest = Math.max(longest, it[1].length());
            int wantDp = Math.max(190, Math.min(280, longest * 9 + 76));
            attributes.width = Math.min(this.ui.dp(this, wantDp), (int) (getResources().getDisplayMetrics().widthPixels * 0.86d));
            attributes.height = Math.min((int) (getResources().getDisplayMetrics().heightPixels * 0.92d), this.ui.dp(this, (strArr.length * 48) + 10));
            attributes.gravity = 8388661;
            attributes.y = this.ui.dp(this, 40.0f);
            attributes.x = this.ui.dp(this, 10.0f);
            window.setAttributes(attributes);
            window.setBackgroundDrawable(new ColorDrawable(0));
        }
    }

    static /* synthetic */ void lambda$anchoredMenu$144(AlertDialog[] alertDialogArr, Runnable[] runnableArr, int i) {
        if (alertDialogArr[0] != null) {
            alertDialogArr[0].dismiss();
        }
        runnableArr[i].run();
    }

    void moreMenu() {
        anchoredMenu(new String[][]{{"refresh", "批量重放当前列表"}, {"list", this.multiMode ? "退出多选" : "多选"}, {"star", "收藏当前筛选结果"}, {"trash", "删除当前筛选结果"}, {this.state.store.recordPaused ? "play" : "pause", this.state.store.recordPaused ? "恢复记录" : "暂停记录"}, {"eye", "永不记录"}},
            new Runnable[]{() -> batchReplay(), () -> { this.multiMode = !this.multiMode; if (!this.multiMode) this.multiSelected.clear(); renderHome(true); }, () -> bulkFavorite(), () -> bulkDelete(), () -> toggleRecordPaused(), () -> m183lambda$openOverflow$174$comyuezyucaptureMainActivity()});
    }

    void openOverflow() {
        String str;
        LinearLayout col = this.ui.col(this);
        col.setBackground(this.ui.round(this, this.ui.surface, 0, 6.0f));
        final AlertDialog[] alertDialogArr = new AlertDialog[1];
        final Consumer consumer = new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda340
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.lambda$openOverflow$145(alertDialogArr, (Runnable) obj);
            }
        };
        final Store.Settings settings = this.state.store.settings;
        boolean isEmpty = true ^ this.viewRecords.isEmpty();
        col.addView(this.ui.menuRowInline(this, "filter", "筛选", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda350
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m156lambda$openOverflow$147$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "search", "搜索", "", isEmpty, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda351
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m158lambda$openOverflow$149$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "sort", "排序", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda352
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m159lambda$openOverflow$150$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "share", "分享", "", isEmpty, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda353
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m160lambda$openOverflow$151$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "export", "导出", "", isEmpty, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda354
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m161lambda$openOverflow$152$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "grid", "预览模式", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda355
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m163lambda$openOverflow$154$comyuezyucaptureMainActivity(consumer, settings);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "link", "域名分组", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda356
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m165lambda$openOverflow$156$comyuezyucaptureMainActivity(consumer, settings);
            }
        }));
        Ui ui = this.ui;
        if (settings.captureAllApps) {
            str = "全部";
        } else {
            str = (settings.appsExcludeMode ? "排除 " : "") + settings.selectedApps.size();
        }
        col.addView(ui.menuRowInline(this, "apps9", "应用程序", str, true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda357
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m167lambda$openOverflow$158$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "globe", "代理端口", proxyPortLabel(), true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda358
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m168lambda$openOverflow$159$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "shield", "记录模式", this.state.mode, true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda341
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m169lambda$openOverflow$160$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "key", "增强模式", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda342
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m171lambda$openOverflow$162$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "lock", "SSL代理", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda343
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m173lambda$openOverflow$164$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "bulb", "自动高亮", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda344
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m175lambda$openOverflow$166$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "remote", "二级代理", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda345
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m177lambda$openOverflow$168$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "access", "访问控制", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda346
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m179lambda$openOverflow$170$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "report", "报告服务器", "", true, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda347
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m181lambda$openOverflow$172$comyuezyucaptureMainActivity(consumer);
            }
        }));
        col.addView(this.ui.menuRowInline(this, "grid", "更多操作", "", true, () -> consumer.accept((Runnable) () -> moreMenu())));
        LinearLayout col2 = this.ui.col(this);
        col2.addView(col);
        col2.addView(space(10));
        AlertDialog create = dialogBuilder().setView(scrollWrap(col2)).create();
        alertDialogArr[0] = create;
        create.show();
        Window window = create.getWindow();
        if (window != null) {
            WindowManager.LayoutParams attributes = window.getAttributes();
            attributes.width = Math.min(this.ui.dp(this, 190.0f), (int) (getResources().getDisplayMetrics().widthPixels * 0.62d));
            attributes.height = (int) (getResources().getDisplayMetrics().heightPixels * 0.92d);
            attributes.gravity = 8388661;
            attributes.y = this.ui.dp(this, 40.0f);
            attributes.x = this.ui.dp(this, 10.0f);
            window.setAttributes(attributes);
            window.setBackgroundDrawable(new ColorDrawable(0));
        }
    }

    static /* synthetic */ void lambda$openOverflow$145(AlertDialog[] alertDialogArr, Runnable runnable) {
        if (alertDialogArr[0] != null) {
            alertDialogArr[0].dismiss();
        }
        runnable.run();
    }

    /* renamed from: lambda$openOverflow$146$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m155lambda$openOverflow$146$comyuezyucaptureMainActivity() {
        gotoPage("filter");
    }

    /* renamed from: lambda$openOverflow$147$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m156lambda$openOverflow$147$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda114
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m155lambda$openOverflow$146$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$148$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m157lambda$openOverflow$148$comyuezyucaptureMainActivity() {
        this.searchOpen = true;
        renderHome(true);
    }

    /* renamed from: lambda$openOverflow$149$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m158lambda$openOverflow$149$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda228
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m157lambda$openOverflow$148$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$150$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m159lambda$openOverflow$150$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept((Runnable) this::sortDialog);
    }

    /* renamed from: lambda$openOverflow$151$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m160lambda$openOverflow$151$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda280
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.shareHar();
            }
        });
    }

    /* renamed from: lambda$openOverflow$152$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m161lambda$openOverflow$152$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda100
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.exportHar();
            }
        });
    }

    /* renamed from: lambda$openOverflow$154$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m163lambda$openOverflow$154$comyuezyucaptureMainActivity(Consumer consumer, final Store.Settings settings) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda299
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m162lambda$openOverflow$153$comyuezyucaptureMainActivity(settings);
            }
        });
    }

    /* renamed from: lambda$openOverflow$153$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m162lambda$openOverflow$153$comyuezyucaptureMainActivity(Store.Settings settings) {
        settings.previewCompact = !settings.previewCompact;
        this.state.saveSettings();
        renderHome(true);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(settings.previewCompact ? "预览模式：紧凑行高" : "预览模式：标准行高");
    }

    /* renamed from: lambda$openOverflow$156$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m165lambda$openOverflow$156$comyuezyucaptureMainActivity(Consumer consumer, final Store.Settings settings) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda367
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m164lambda$openOverflow$155$comyuezyucaptureMainActivity(settings);
            }
        });
    }

    /* renamed from: lambda$openOverflow$155$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m164lambda$openOverflow$155$comyuezyucaptureMainActivity(Store.Settings settings) {
        settings.groupByDomain = !settings.groupByDomain;
        this.state.saveSettings();
        renderHome(true);
    }

    /* renamed from: lambda$openOverflow$157$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m166lambda$openOverflow$157$comyuezyucaptureMainActivity() {
        gotoPage("apps");
    }

    /* renamed from: lambda$openOverflow$158$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m167lambda$openOverflow$158$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda637
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m166lambda$openOverflow$157$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$159$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m168lambda$openOverflow$159$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept((Runnable) this::portDialog);
    }

    /* renamed from: lambda$openOverflow$160$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m169lambda$openOverflow$160$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept((Runnable) this::modeDialog);
    }

    /* renamed from: lambda$openOverflow$161$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m170lambda$openOverflow$161$comyuezyucaptureMainActivity() {
        gotoPage("enhance");
    }

    /* renamed from: lambda$openOverflow$162$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m171lambda$openOverflow$162$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda147
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m170lambda$openOverflow$161$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$163$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m172lambda$openOverflow$163$comyuezyucaptureMainActivity() {
        gotoPage("ssl");
    }

    /* renamed from: lambda$openOverflow$164$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m173lambda$openOverflow$164$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda632
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m172lambda$openOverflow$163$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$165$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m174lambda$openOverflow$165$comyuezyucaptureMainActivity() {
        gotoPage("highlight");
    }

    /* renamed from: lambda$openOverflow$166$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m175lambda$openOverflow$166$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda113
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m174lambda$openOverflow$165$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$167$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m176lambda$openOverflow$167$comyuezyucaptureMainActivity() {
        gotoPage("upstream");
    }

    /* renamed from: lambda$openOverflow$168$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m177lambda$openOverflow$168$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda447
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m176lambda$openOverflow$167$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$169$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m178lambda$openOverflow$169$comyuezyucaptureMainActivity() {
        gotoPage("access");
    }

    /* renamed from: lambda$openOverflow$170$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m179lambda$openOverflow$170$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda133
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m178lambda$openOverflow$169$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$171$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m180lambda$openOverflow$171$comyuezyucaptureMainActivity() {
        gotoPage("report");
    }

    /* renamed from: lambda$openOverflow$172$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m181lambda$openOverflow$172$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda363
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m180lambda$openOverflow$171$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$openOverflow$173$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m182lambda$openOverflow$173$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda604
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.toggleRecordPaused();
            }
        });
    }

    /* renamed from: lambda$openOverflow$174$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m183lambda$openOverflow$174$comyuezyucaptureMainActivity() {
        gotoPage("ssl");
    }

    /* renamed from: lambda$openOverflow$175$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m184lambda$openOverflow$175$comyuezyucaptureMainActivity(Consumer consumer) {
        consumer.accept(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda453
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m183lambda$openOverflow$174$comyuezyucaptureMainActivity();
            }
        });
    }

    void shareHar() {
        if (this.viewRecords.isEmpty()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("当前筛选结果为空，没有可分享的记录");
        } else {
            shareHarRecords(this.viewRecords, "yucapture.har");
        }
    }

    void shareSingleHar(Record record) {
        shareHarRecords(Collections.singletonList(record), "yucapture-" + record.id + ".har");
    }

    void shareHarRecords(List<Record> list, final String str) {
        ArrayList arrayList = new ArrayList(list);
        boolean z = this.state.store.settings.maskData;
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在生成 HAR…");
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda476
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m551lambda$shareHarRecords$178$comyuezyucaptureMainActivity(str, arrayList, z);
            }
        }).start();
    }

    /* renamed from: lambda$shareHarRecords$178$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m551lambda$shareHarRecords$178$comyuezyucaptureMainActivity(String str, List list, boolean z) {
        try {
            File file = new File(getCacheDir(), "share");
            file.mkdirs();
            final File file2 = new File(file, System.currentTimeMillis() + "-" + str);
            FileOutputStream fileOutputStream = new FileOutputStream(file2);
            try {
                BufferedWriter bufferedWriter = new BufferedWriter(new OutputStreamWriter(fileOutputStream, StandardCharsets.UTF_8));
                try {
                    Export.writeHar(bufferedWriter, list, z);
                    bufferedWriter.close();
                    fileOutputStream.close();
                    postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda438
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.this.m549lambda$shareHarRecords$176$comyuezyucaptureMainActivity(file2);
                        }
                    });
                } finally {
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda439
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m550lambda$shareHarRecords$177$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$shareHarRecords$176$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m549lambda$shareHarRecords$176$comyuezyucaptureMainActivity(File file) {
        try {
            Uri uriFor = ShareProvider.uriFor(this, getPackageName() + ".fileprovider", file);
            Intent intent = new Intent("android.intent.action.SEND");
            intent.setType("application/json");
            intent.putExtra("android.intent.extra.STREAM", uriFor);
            intent.addFlags(1);
            startActivity(Intent.createChooser(intent, "分享 HAR"));
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("分享失败：" + errText(e));
        }
    }

    /* renamed from: lambda$shareHarRecords$177$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m550lambda$shareHarRecords$177$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("HAR 生成失败：" + errText(exc));
    }

    void exportHar() {
        if (this.viewRecords.isEmpty()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("当前筛选结果为空，没有可导出的记录");
        } else {
            exportHarRecords(this.viewRecords, "yucapture.har");
        }
    }

    void exportSingleHar(Record record) {
        exportHarRecords(Collections.singletonList(record), "yucapture-" + record.id + ".har");
    }

    void exportHarRecords(List<Record> list, String str) {
        this.pendingHarRecords = new ArrayList(list);
        Intent intent = new Intent("android.intent.action.CREATE_DOCUMENT");
        intent.setType("application/json");
        intent.putExtra("android.intent.extra.TITLE", str);
        startActivityForResult(intent, 12);
    }

    void portDialog() {
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 20.0f), 0);
        TextView tv = this.ui.tv(this, "代理端口", 13.0f, this.ui.sub, false);
        tv.setPadding(0, 0, 0, this.ui.dp(this, 6.0f));
        col.addView(tv);
        final EditText input = this.ui.input(this, "9000", String.valueOf(this.state.store.settings.proxyPort));
        input.setInputType(2);
        input.setGravity(17);
        col.addView(input);
        TextView tv2 = this.ui.tv(this, "1024-65535，重启抓包生效；端口被占用时自动顺延。", 12.0f, this.ui.sub, false);
        tv2.setPadding(0, this.ui.dp(this, 8.0f), 0, 0);
        col.addView(tv2);
        dialogBuilder().setTitle("修改端口号").setView(col).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("确定", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda96
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m185lambda$portDialog$179$comyuezyucaptureMainActivity(input, dialogInterface, i);
            }
        }).show();
    }

    /* renamed from: lambda$portDialog$179$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m185lambda$portDialog$179$comyuezyucaptureMainActivity(EditText editText, DialogInterface dialogInterface, int i) {
        try {
            int parseInt = Integer.parseInt(editText.getText().toString().trim());
            if (parseInt < 1024 || parseInt > 65535) {
                throw new NumberFormatException();
            }
            this.state.store.settings.proxyPort = parseInt;
            this.state.saveSettings();
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("端口已设为 " + parseInt);
            if (this.page.equals("settings")) {
                renderSettings();
            }
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("端口无效");
        }
    }

    void modeDialog() {
        int i = !"VPN".equals(this.state.mode) ? 1 : 0;
        dialogBuilder().setTitle("记录模式").setSingleChoiceItems(new String[]{"VPN（本机抓包）", "代理（局域网设备填代理抓包）"}, i, new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda312
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i2) {
                MainActivity.this.m73lambda$modeDialog$180$comyuezyucaptureMainActivity(dialogInterface, i2);
            }
        }).show();
    }

    /* renamed from: lambda$modeDialog$180$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m73lambda$modeDialog$180$comyuezyucaptureMainActivity(DialogInterface dialogInterface, int i) {
        this.state.mode = i == 0 ? "VPN" : "代理";
        this.state.saveSettings();
        dialogInterface.dismiss();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("记录模式：" + this.state.mode + (this.state.capturing ? "（重启抓包生效）" : ""));
    }

    void renderFilter() {
        this.page = "filter";
        this.pageBox.removeAllViews();
        LinearLayout linearLayout = topBar("筛选", null);
        linearLayout.addView(iconBtn("back", this.ui.text, this::goBack));
        addTitle(linearLayout, "筛选", null);
        this.pageBox.addView(linearLayout);
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 24.0f));
        this.pageBox.addView(scroll(col));
        filterGroup(col, "会话", new String[]{"HTTP", "HTTPS", "WebSocket", "SSE"}, this.filter.sessions);
        filterGroup(col, "协议", new String[]{"HTTP1", "HTTP2"}, this.filter.protocols);
        LinearLayout col2 = this.ui.col(this);
        col.addView(filterTitle("类型"));
        col2.addView(chipFlow(new String[][]{new String[]{"json", "JSON"}, new String[]{"xml", "XML"}, new String[]{"css", "CSS"}, new String[]{"text", "文本"}, new String[]{"html", "HTML"}, new String[]{"JS", "JS"}, new String[]{"img", "图片"}, new String[]{"media", "媒体"}, new String[]{"file", "二进制"}, new String[]{"grpc", "gRPC"}, new String[]{"link", "直通"}}, this.filter.types));
        col.addView(col2);
        col.addView(filterTitle("状态码"));
        LinearLayout row = this.ui.row(this);
        String[] strArr = {"1xx", "2xx", "3xx", "4xx", "5xx"};
        for (int i = 1; i <= 5; i++) {
            if (i == 5) {
                col.addView(row);
                row = this.ui.row(this);
            }
            TextView bigChip = bigChip(strArr[i - 1], this.filter.codeBuckets.contains(Integer.valueOf(i)));
            final int cap5771i = i;
            bigChip.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda170
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m387lambda$renderFilter$181$comyuezyucaptureMainActivity(cap5771i, view);
                }
            });
            row.addView(bigChip);
        }
        col.addView(row);
        col.addView(filterTitle("方法"));
        String[][] strArr2 = (String[][]) Array.newInstance((Class<?>) String.class, 8, 2);
        String[] strArr3 = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT"};
        for (int i2 = 0; i2 < 8; i2++) {
            strArr2[i2] = new String[]{strArr3[i2], strArr3[i2]};
        }
        col.addView(chipFlow(strArr2, this.filter.methods));
        LinearLayout row2 = this.ui.row(this);
        row2.setPadding(0, this.ui.dp(this, 16.0f), 0, 0);
        row2.addView(this.ui.tv(this, "仅看失败", 14.5f, this.ui.text, false));
        Space space = new Space(this);
        space.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1.0f));
        row2.addView(space);
        Switch switchView = this.ui.switchView(this, this.filter.onlyFailed);
        switchView.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda171
            @Override // android.widget.CompoundButton.OnCheckedChangeListener
            public final void onCheckedChanged(CompoundButton compoundButton, boolean z) {
                MainActivity.this.m388lambda$renderFilter$182$comyuezyucaptureMainActivity(compoundButton, z);
            }
        });
        row2.addView(switchView);
        col.addView(row2);
        TextView tv = this.ui.tv(this, "重置筛选", 14.5f, this.ui.accent, false);
        tv.setPadding(0, this.ui.dp(this, 18.0f), 0, this.ui.dp(this, 6.0f));
        tv.setClickable(true);
        tv.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda172
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m389lambda$renderFilter$183$comyuezyucaptureMainActivity(view);
            }
        });
        col.addView(tv);
        col.addView(space(18));
    }

    /* renamed from: lambda$renderFilter$181$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m387lambda$renderFilter$181$comyuezyucaptureMainActivity(int i, View view) {
        if (this.filter.codeBuckets.contains(Integer.valueOf(i))) {
            this.filter.codeBuckets.remove(Integer.valueOf(i));
        } else {
            this.filter.codeBuckets.add(Integer.valueOf(i));
        }
        renderFilter();
    }

    /* renamed from: lambda$renderFilter$182$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m388lambda$renderFilter$182$comyuezyucaptureMainActivity(CompoundButton compoundButton, boolean z) {
        this.filter.onlyFailed = z;
    }

    /* renamed from: lambda$renderFilter$183$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m389lambda$renderFilter$183$comyuezyucaptureMainActivity(View view) {
        this.filter = new Query.Filter();
        renderFilter();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("筛选已重置");
    }

    TextView filterTitle(String str) {
        TextView tv = this.ui.tv(this, str, 15.0f, this.ui.accent, true);
        tv.setPadding(0, this.ui.dp(this, 16.0f), 0, this.ui.dp(this, 10.0f));
        return tv;
    }

    TextView bigChip(String str, boolean z) {
        Ui ui = this.ui;
        boolean z2 = this.ui.dark;
        TextView tv = ui.tv(this, str, 14.0f, z ? z2 ? -14606047 : -1 : z2 ? -4342339 : this.ui.sub, z);
        android.graphics.drawable.GradientDrawable gd=new android.graphics.drawable.GradientDrawable();gd.setColor(z?this.ui.accent:0);gd.setCornerRadius(this.ui.dp(this,4.0f));if(!z)gd.setStroke(Math.max(2,this.ui.dp(this,1.0f)),this.ui.line);tv.setBackground(gd);
        tv.setPadding(this.ui.dp(this, 18.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 18.0f), this.ui.dp(this, 10.0f));
        tv.setGravity(17);
        tv.setSingleLine(true);
        LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(-2, -2);
        layoutParams.setMargins(0, this.ui.dp(this, 2.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 8.0f));
        tv.setLayoutParams(layoutParams);
        tv.setClickable(true);
        return tv;
    }

    View chipFlow(String[][] strArr, final Set<String> set) {
        LinearLayout col = this.ui.col(this);
        LinearLayout row = this.ui.row(this);
        int dp = getResources().getDisplayMetrics().widthPixels - this.ui.dp(this, 24.0f);
        int i = 0;
        for (final String[] strArr2 : strArr) {
            TextView bigChip = bigChip(strArr2[1], set.contains(strArr2[0]));
            bigChip.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda70
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m17lambda$chipFlow$184$comyuezyucaptureMainActivity(set, strArr2, view);
                }
            });
            bigChip.measure(View.MeasureSpec.makeMeasureSpec(0, 0), View.MeasureSpec.makeMeasureSpec(0, 0));
            int measuredWidth = bigChip.getMeasuredWidth() + this.ui.dp(this, 10.0f);
            if (i > 0 && i + measuredWidth > dp) {
                col.addView(row);
                row = this.ui.row(this);
                i = 0;
            }
            row.addView(bigChip);
            i += measuredWidth;
        }
        if (row.getChildCount() > 0) {
            col.addView(row);
        }
        return col;
    }

    /* renamed from: lambda$chipFlow$184$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m17lambda$chipFlow$184$comyuezyucaptureMainActivity(Set set, String[] strArr, View view) {
        if (set.contains(strArr[0])) {
            set.remove(strArr[0]);
        } else {
            set.add(strArr[0]);
        }
        renderFilter();
    }

    void filterGroup(LinearLayout linearLayout, String str, String[] strArr, Set<String> set) {
        linearLayout.addView(filterTitle(str));
        String[][] strArr2 = (String[][]) Array.newInstance((Class<?>) String.class, strArr.length, 2);
        for (int i = 0; i < strArr.length; i++) {
            strArr2[i] = new String[]{strArr[i], strArr[i]};
        }
        linearLayout.addView(chipFlow(strArr2, set));
    }

    LinearLayout flowRow() {
        LinearLayout row = this.ui.row(this);
        row.setPadding(0, this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 4.0f));
        return row;
    }

    void sortDialog() {
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 24.0f), this.ui.dp(this, 8.0f));
        final String[] strArr = {this.state.store.settings.sortField};
        LinearLayout row = this.ui.row(this);
        row.setPadding(0, this.ui.dp(this, 10.0f), 0, this.ui.dp(this, 10.0f));
        final TextView tv = this.ui.tv(this, strArr[0], 15.0f, this.ui.text, false);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        row.addView(new IconView(this, "tri-fill", this.ui.sub, 16.0f));
        row.setClickable(true);
        row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda370
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m553lambda$sortDialog$186$comyuezyucaptureMainActivity(strArr, tv, view);
            }
        });
        col.addView(row);
        col.addView(this.ui.hairline(this));
        LinearLayout row2 = this.ui.row(this);
        row2.setPadding(0, this.ui.dp(this, 12.0f), 0, this.ui.dp(this, 4.0f));
        final boolean[] zArr = {this.state.store.settings.sortReverse};
        final FrameLayout frameLayout = new FrameLayout(this);
        int dp = this.ui.dp(this, 20.0f);
        frameLayout.setLayoutParams(new LinearLayout.LayoutParams(dp, dp));
        frameLayout.setBackground(this.ui.round(this, zArr[0] ? this.ui.accent : 0, zArr[0] ? 0 : this.ui.sub, 3.0f));
        final IconView iconView = new IconView(this, "check-plain", -1, 15.0f);
        iconView.setVisibility(zArr[0] ? 0 : 8);
        frameLayout.addView(iconView, new FrameLayout.LayoutParams(this.ui.dp(this, 15.0f), this.ui.dp(this, 15.0f), 17));
        row2.addView(frameLayout);
        row2.addView(this.ui.tv(this, "  逆序", 15.0f, this.ui.text, false));
        row2.setClickable(true);
        row2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda371
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m554lambda$sortDialog$187$comyuezyucaptureMainActivity(zArr, frameLayout, iconView, view);
            }
        });
        col.addView(row2);
        dialogBuilder().setTitle("排序").setView(col).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("应用", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda372
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m555lambda$sortDialog$188$comyuezyucaptureMainActivity(strArr, zArr, dialogInterface, i);
            }
        }).show();
    }

    /* renamed from: lambda$sortDialog$186$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m553lambda$sortDialog$186$comyuezyucaptureMainActivity(final String[] strArr, final TextView textView, View view) {
        menuItems(Query.SORT_FIELDS, i -> lambda$sortDialog$185(strArr, textView, null, i));
    }

    static /* synthetic */ void lambda$sortDialog$185(String[] strArr, TextView textView, DialogInterface dialogInterface, int i) {
        strArr[0] = Query.SORT_FIELDS[i];
        textView.setText(strArr[0]);
    }

    /* renamed from: lambda$sortDialog$187$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m554lambda$sortDialog$187$comyuezyucaptureMainActivity(boolean[] zArr, FrameLayout frameLayout, IconView iconView, View view) {
        zArr[0] = !zArr[0];
        frameLayout.setBackground(this.ui.round(this, zArr[0] ? this.ui.accent : 0, zArr[0] ? 0 : this.ui.sub, 3.0f));
        iconView.setVisibility(zArr[0] ? 0 : 8);
    }

    /* renamed from: lambda$sortDialog$188$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m555lambda$sortDialog$188$comyuezyucaptureMainActivity(String[] strArr, boolean[] zArr, DialogInterface dialogInterface, int i) {
        this.state.store.settings.sortField = strArr[0];
        this.state.store.settings.sortReverse = zArr[0];
        this.state.saveSettings();
        if (this.page.equals("favorites")) {
            renderFavorites();
        } else {
            renderHome(true);
        }
    }

    AlertDialog.Builder dialogBuilder() {
        return new AlertDialog.Builder(new android.view.ContextThemeWrapper(this, this.ui.dark ? android.R.style.Theme_Material_Dialog_Alert : android.R.style.Theme_Material_Light_Dialog_Alert)) { // from class: com.yuez.yucapture.MainActivity.4
            @Override // android.app.AlertDialog.Builder
            public AlertDialog show() {
                AlertDialog show = super.show();
                MainActivity.this.styleDialog(show);
                return show;
            }

            @Override // android.app.AlertDialog.Builder
            public AlertDialog create() {
                AlertDialog create = super.create();
                MainActivity.this.styleDialog(create);
                return create;
            }
        };
    }

    void styleDialog(AlertDialog alertDialog) {
        try {
            if (alertDialog.getWindow() != null) {
                alertDialog.getWindow().setBackgroundDrawable(this.ui.round(this, this.ui.surface, 0, 8.0f));
            }
            Button button = alertDialog.getButton(-1);
            if (button != null) {
                button.setTextColor(this.ui.accent);
            }
            Button button2 = alertDialog.getButton(-2);
            if (button2 != null) {
                button2.setTextColor(this.ui.accent);
            }
            Button button3 = alertDialog.getButton(-3);
            if (button3 != null) {
                button3.setTextColor(this.ui.accent);
            }
        } catch (Exception e) {
        }
    }

    void confirm(String str, String str2, final Runnable runnable) {
        dialogBuilder().setTitle(str).setMessage(str2).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("确定", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda475
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                runnable.run();
            }
        }).show();
    }

    void inputDialog(String str, String str2, final Consumer<String> consumer) {
        final EditText input = this.ui.input(this, "", str2);
        if (str.contains("粘贴") || str.contains("导入报文") || str.contains("cURL") || str.contains("JSON") || str.contains("环境变量") || str.contains("Cookie") || str.contains("域名")) {
            input.setSingleLine(false);
            input.setMinLines(6);
            input.setMaxLines(12);
            input.setGravity(48);
            input.setInputType(131073);
        } else {
            input.setSingleLine(true);
        }
        if (str.contains("密码") || str.contains("令牌")) {
            input.setInputType(129);
        }
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 20.0f), 0);
        col.addView(input);
        dialogBuilder().setTitle(str).setView(col).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("确定", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda499
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                consumer.accept(input.getText().toString());
            }
        }).show();
    }

    void inputDialogValid(String str, String str2, final Function<String, String> function) {
        final EditText input = this.ui.input(this, "", str2);
        input.setSingleLine(true);
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 20.0f), 0);
        col.addView(input);
        final AlertDialog create = dialogBuilder().setTitle(str).setView(col).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("确定", (DialogInterface.OnClickListener) null).create();
        create.setOnShowListener(new DialogInterface.OnShowListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda241
            @Override // android.content.DialogInterface.OnShowListener
            public final void onShow(DialogInterface dialogInterface) {
                MainActivity.this.m70lambda$inputDialogValid$192$comyuezyucaptureMainActivity(create, function, input, dialogInterface);
            }
        });
        create.show();
    }

    /* renamed from: lambda$inputDialogValid$192$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m70lambda$inputDialogValid$192$comyuezyucaptureMainActivity(final AlertDialog alertDialog, final Function function, final EditText editText, DialogInterface dialogInterface) {
        alertDialog.getButton(-1).setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda102
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m69lambda$inputDialogValid$191$comyuezyucaptureMainActivity(function, editText, alertDialog, view);
            }
        });
    }

    /* renamed from: lambda$inputDialogValid$191$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m69lambda$inputDialogValid$191$comyuezyucaptureMainActivity(Function function, EditText editText, AlertDialog alertDialog, View view) {
        String str = (String) function.apply(editText.getText().toString());
        if (str != null) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity(str);
        } else {
            alertDialog.dismiss();
        }
    }

    void openDetail(Record record) {
        if (this.page.equals("home")) {
            saveHomeScroll();
        }
        if (!this.page.equals("detail")) {
            this.pageStack.push(this.page);
        }
        if (!record.read) {
            record.read = true;
            if (this.historyRecords == null && this.state.store.currentSessionId != 0) {
                new Thread(this.state.store.sessionSaver(this.state.historyDir)).start();
            }
            if (record.favorite) {
                saveFavoriteCached(record);
            }
        }
        this.detail = record;
        this.detailFingerprint = "";
        this.detailResp = false;
        this.detailTab = this.state.store.settings.rawMode ? "原始" : "总览";
        this.bodyHex = false;
        this.bodyExpanded = false;
        renderDetail();
    }

    /* JADX WARN: Can't fix incorrect switch cases order, some code will duplicate */
    void renderDetail() {
        char c;
        float f;
        Record record = null;
        int i;
        int i2;
        String[] strArr;
        String str;
        LinearLayout linearLayout;
        int i3;
        for (int i4 = 0; i4 < this.pageBox.getChildCount(); i4++) {
            View childAt = this.pageBox.getChildAt(i4);
            if (childAt instanceof ScrollView) {
                this.detailScrollY = ((ScrollView) childAt).getScrollY();
            }
        }
        this.page = "detail";
        this.pageBox.removeAllViews();
        Record record2 = this.detail;
        LinearLayout linearLayout2 = topBar("请求 & 响应", null);
        linearLayout2.addView(iconBtn("back", this.ui.text, this::goBack));
        addTitle(linearLayout2, record2.method+" "+record2.host, (record2.statusCode>0?record2.statusCode+" · ":"")+record2.state+(record2.resent?" · 重发":""));
        final Record cap6150record2 = record2;
        linearLayout2.addView(iconBtn("share", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda326
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m341lambda$renderDetail$193$comyuezyucaptureMainActivity(cap6150record2);
            }
        }));
        final Record cap6156record2 = record2;
        linearLayout2.addView(iconBtn(record2.favorite ? "star" : "bookmark", record2.favorite ? this.ui.warn : this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda327
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m342lambda$renderDetail$194$comyuezyucaptureMainActivity(cap6156record2);
            }
        }));
        final Record cap6162record2 = record2;
        linearLayout2.addView(iconBtn("dots", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda328
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m343lambda$renderDetail$195$comyuezyucaptureMainActivity(cap6162record2);
            }
        }));
        this.pageBox.addView(linearLayout2);
        String str2 = "请求头";
        String str3 = "Cookies";
        String[] strArr2 = {"总览", "原始", "参数", "请求头", "请求体", "Cookies"};
        String str4 = "响应头";
        String[] strArr3 = {"原始", "响应头", "响应体"};
        final HashSet hashSet = new HashSet(Arrays.asList(this.state.store.settings.hiddenDetailTabs.split(",")));
        String[] strArr4 = (String[]) Arrays.stream(strArr2).filter(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda329
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$renderDetail$196(hashSet, (String) obj);
            }
        }).toArray(new IntFunction() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda330
            @Override // java.util.function.IntFunction
            public final Object apply(int i5) {
                return MainActivity.lambda$renderDetail$197(i5);
            }
        });
        String[] strArr5 = (String[]) Arrays.stream(strArr3).filter(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda331
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$renderDetail$198(hashSet, (String) obj);
            }
        }).toArray(new IntFunction() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda332
            @Override // java.util.function.IntFunction
            public final Object apply(int i5) {
                return MainActivity.lambda$renderDetail$199(i5);
            }
        });
        if (strArr4.length != 0) {
            strArr2 = strArr4;
        }
        if (strArr5.length != 0) {
            strArr3 = strArr5;
        }
        String[] strArr6 = this.detailResp ? strArr3 : strArr2;
        if (!Arrays.asList(strArr6).contains(this.detailTab)) {
            this.detailTab = strArr6[0];
        }
        HorizontalScrollView horizontalScrollView = new HorizontalScrollView(this);
        horizontalScrollView.setBackgroundColor(this.ui.bg);
        horizontalScrollView.setHorizontalScrollBarEnabled(false);
        LinearLayout row = this.ui.row(this);
        Object obj = "请求体";
        row.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 2.0f), this.ui.dp(this, 4.0f), 0);
        int length = strArr6.length;
        int i5 = 0;
        while (i5 < length) {
            final String str5 = strArr6[i5];
            if (str5.equals("参数")) {
                i2 = i5;
                strArr = strArr6;
                str = str5 + "(" + allParams(record2).size() + ")";
            } else {
                i2 = i5;
                strArr = strArr6;
                str = str5;
            }
            if (str5.equals(str2)) {
                str = str5 + "(" + reqHeadersWithPseudo(record2).size() + ")";
            }
            if (str5.equals(str4)) {
                str = str5 + "(" + respHeadersWithPseudo(record2).size() + ")";
            }
            if (str5.equals(str3)) {
                str = str5 + "(" + cookies(record2).size() + ")";
            }
            boolean equals = str5.equals(this.detailTab);
            LinearLayout col = this.ui.col(this);
            Ui ui = this.ui;
            if (equals) {
                linearLayout = col;
                i3 = this.ui.text;
            } else {
                linearLayout = col;
                i3 = this.ui.sub;
            }
            LinearLayout linearLayout3 = linearLayout;
            int i6 = length;
            String str6 = str4;
            String str7 = str;
            String str8 = str3;
            Object obj2 = obj;
            int i7 = i2;
            Record record3 = record2;
            String str9 = str2;
            TextView tv = ui.tv(this, str7, 13.5f, equals?this.ui.accentText:i3, equals);
            tv.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 7.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 7.0f));
            if(equals)tv.setBackground(this.ui.round(this,this.ui.accentSoft,0,8.0f));
            linearLayout3.addView(tv);
            View view = new View(this);
            view.setBackgroundColor(0);
            view.setLayoutParams(new LinearLayout.LayoutParams(-1, this.ui.dp(this, 2.0f)));
            linearLayout3.addView(view);
            linearLayout3.setClickable(true);
            linearLayout3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda333
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    MainActivity.this.m344lambda$renderDetail$200$comyuezyucaptureMainActivity(str5, view2);
                }
            });
            row.addView(linearLayout3);
            i5 = i7 + 1;
            str2 = str9;
            str4 = str6;
            record2 = record3;
            length = i6;
            strArr6 = strArr;
            obj = obj2;
            str3 = str8;
        }
        String str10 = str4;
        String str11 = str3;
        Record record4 = record2;
        Object obj3 = obj;
        String str12 = str2;
        horizontalScrollView.addView(row);
        this.pageBox.addView(horizontalScrollView);
        LinearLayout col2 = this.ui.col(this);
        col2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 20.0f));
        String str13 = this.detailTab;
        switch (str13.hashCode()) {
            case -1678124433:
                if (str13.equals(str11)) {
                    c = 7;
                    break;
                }
                c = 65535;
                break;
            case 686604:
                if (str13.equals("原始")) {
                    c = 1;
                    break;
                }
                c = 65535;
                break;
            case 690670:
                if (str13.equals("参数")) {
                    c = 2;
                    break;
                }
                c = 65535;
                break;
            case 798957:
                if (str13.equals("总览")) {
                    c = 0;
                    break;
                }
                c = 65535;
                break;
            case 21633228:
                if (str13.equals("响应体")) {
                    c = 6;
                    break;
                }
                c = 65535;
                break;
            case 21635757:
                if (str13.equals(str10)) {
                    c = 4;
                    break;
                }
                c = 65535;
                break;
            case 35313032:
                if (str13.equals(obj3)) {
                    c = 5;
                    break;
                }
                c = 65535;
                break;
            case 35315561:
                if (str13.equals(str12)) {
                    c = 3;
                    break;
                }
                c = 65535;
                break;
            default:
                c = 65535;
                break;
        }
        switch (c) {
            case 0:
                f = 8.0f;
                record = record4;
                detailOverview(col2, record);
                break;
            case 1:
                f = 8.0f;
                record = record4;
                detailRaw(col2, record, this.detailResp);
                break;
            case 2:
                f = 8.0f;
                record = record4;
                detailKvTable(col2, "参数列表", allParams(record));
                break;
            case 3:
                f = 8.0f;
                record = record4;
                detailKvTable(col2, "请求头列表", reqHeadersWithPseudo(record));
                break;
            case 4:
                f = 8.0f;
                record = record4;
                detailKvTable(col2, "响应头列表", respHeadersWithPseudo(record));
                if (record.respTrailers != null && !record.respTrailers.isEmpty()) {
                    detailKvTable(col2, "Trailers（尾部头）", record.respTrailers);
                    break;
                }
                break;
            case 5:
                f = 8.0f;
                record = record4;
                if (record.reqBodyTruncated) {
                    col2.addView(this.ui.tv(this, "请求体过大：此处仅保留前 " + Query.humanSize(record.reqBody.length) + "，完整请求体共 " + Query.humanSize(record.reqBodyTotal) + "（已完整转发）", 12.5f, this.ui.accent, false));
                }
                detailBody(col2, record.reqBody, headerOf(record.reqHeaders, "Content-Type"), record.url);
                break;
            case 6:
                record = record4;
                if (record.respBodyTruncated) {
                    f = 8.0f;
                    col2.addView(this.ui.tv(this, "大 Body 流式转发：此处仅保留前 " + Query.humanSize(record.respBody.length) + "，完整响应共 " + Query.humanSize(record.respBodyTotal) + "（已完整转发给应用）", 12.5f, this.ui.accent, false));
                } else {
                    f = 8.0f;
                }
                detailBody(col2, record.respBody, record.contentType(), record.url);
                break;
            case 7:
                record = record4;
                detailKvTable(col2, "Cookies 列表", cookies(record));
                f = 8.0f;
                break;
            default:
                f = 8.0f;
                record = record4;
                break;
        }
        final ScrollView scroll = scroll(col2);
        this.pageBox.addView(scroll);
        String str14 = (this.detailResp ? "R" : "Q") + this.detailTab;
        if (!str14.equals(this.detailScrollKey) || this.detailScrollY <= 0) {
            this.detailScrollY = 0;
        } else {
            scroll.post(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda334
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m345lambda$renderDetail$201$comyuezyucaptureMainActivity(scroll);
                }
            });
        }
        this.detailScrollKey = str14;
        LinearLayout row2 = this.ui.row(this);
        row2.setBackgroundColor(this.ui.bar);
        row2.setPadding(this.ui.dp(this, 10.0f), this.ui.dp(this, f), this.ui.dp(this, 10.0f), this.ui.dp(this, 10.0f));
        LinearLayout row3 = this.ui.row(this);
        row3.setGravity(17);
        row3.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row3.setPadding(0, this.ui.dp(this, f), 0, this.ui.dp(this, f));
        row3.addView(new IconView(this, "chev-up", !this.detailResp ? this.ui.accent : this.ui.sub, 18.0f));
        row3.addView(this.ui.tv(this, " 请求", 14.5f, !this.detailResp ? this.ui.accent : this.ui.sub, !this.detailResp));
        row3.setClickable(true);
        row3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda324
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m346lambda$renderDetail$202$comyuezyucaptureMainActivity(view2);
            }
        });
        LinearLayout row4 = this.ui.row(this);
        row4.setGravity(17);
        row4.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row4.setPadding(0, this.ui.dp(this, f), 0, this.ui.dp(this, f));
        row4.addView(new IconView(this, "chev", this.detailResp ? this.ui.accent : this.ui.sub, 18.0f));
        row4.addView(this.ui.tv(this, " 响应", 14.5f, this.detailResp ? this.ui.accent : this.ui.sub, this.detailResp));
        if (record.statusCode > 0) {
            if (record.statusCode < 200 || record.statusCode >= 300) {
                i = record.statusCode >= 400 ? -5036514 : -7705344;
            } else {
                i = -13730510;
            }
            TextView tv2 = this.ui.tv(this, " " + ("h2".equals(record.protocol) ? "h2 " : "") + record.statusCode + " ", 12.0f, -1, true);
            tv2.setBackground(this.ui.round(this, i, 0, 9.0f));
            LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(-2, -2);
            layoutParams.leftMargin = this.ui.dp(this, f);
            tv2.setLayoutParams(layoutParams);
            row4.addView(tv2);
        }
        row4.setClickable(true);
        row4.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda325
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m347lambda$renderDetail$203$comyuezyucaptureMainActivity(view2);
            }
        });
        row2.addView(row3);
        row2.addView(row4);
        this.pageBox.addView(row2);
    }

    /* renamed from: lambda$renderDetail$193$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m341lambda$renderDetail$193$comyuezyucaptureMainActivity(Record record) {
        Intent intent = new Intent("android.intent.action.SEND");
        intent.setType("text/plain");
        intent.putExtra("android.intent.extra.TEXT", Export.curl(record));
        startActivity(Intent.createChooser(intent, "分享 cURL"));
    }

    /* renamed from: lambda$renderDetail$194$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m342lambda$renderDetail$194$comyuezyucaptureMainActivity(Record record) {
        record.favorite = !record.favorite;
        if (record.favorite) {
            saveFavoriteCached(record);
        } else {
            removeFavoriteCached(record);
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(record.favorite ? "已收藏" : "已取消收藏");
        renderDetail();
    }

    static /* synthetic */ boolean lambda$renderDetail$196(Set set, String str) {
        return !set.contains(str);
    }

    static /* synthetic */ String[] lambda$renderDetail$197(int i) {
        return new String[i];
    }

    static /* synthetic */ boolean lambda$renderDetail$198(Set set, String str) {
        return !set.contains(str);
    }

    static /* synthetic */ String[] lambda$renderDetail$199(int i) {
        return new String[i];
    }

    /* renamed from: lambda$renderDetail$200$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m344lambda$renderDetail$200$comyuezyucaptureMainActivity(String str, View view) {
        this.detailTab = str;
        this.bodyExpanded = false;
        renderDetail();
    }

    /* renamed from: lambda$renderDetail$201$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m345lambda$renderDetail$201$comyuezyucaptureMainActivity(ScrollView scrollView) {
        scrollView.scrollTo(0, this.detailScrollY);
    }

    /* renamed from: lambda$renderDetail$202$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m346lambda$renderDetail$202$comyuezyucaptureMainActivity(View view) {
        String str;
        if (this.detailResp) {
            this.lastRespTab = this.detailTab;
        }
        this.detailResp = false;
        if (this.lastRespTab.equals("响应体")) {
            str = "请求体";
        } else if (this.lastRespTab.equals("响应头")) {
            str = "请求头";
        } else {
            str = this.lastRespTab.equals("原始") ? "原始" : this.lastReqTab;
        }
        this.detailTab = str;
        renderDetail();
    }

    /* renamed from: lambda$renderDetail$203$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m347lambda$renderDetail$203$comyuezyucaptureMainActivity(View view) {
        String str;
        if (!this.detailResp) {
            this.lastReqTab = this.detailTab;
        }
        this.detailResp = true;
        if (this.lastReqTab.equals("请求体")) {
            str = "响应体";
        } else if (this.lastReqTab.equals("请求头")) {
            str = "响应头";
        } else {
            str = this.lastReqTab.equals("原始") ? "原始" : this.lastRespTab;
        }
        this.detailTab = str;
        renderDetail();
    }

    String headerOf(List<String[]> list, String str) {
        for (String[] strArr : list) {
            if (strArr[0].equalsIgnoreCase(str)) {
                return strArr[1];
            }
        }
        return "";
    }

    List<String[]> queryParams(String str) {
        ArrayList arrayList = new ArrayList();
        int indexOf = str.indexOf(35);
        if (indexOf >= 0) {
            str = str.substring(0, indexOf);
        }
        int indexOf2 = str.indexOf(63);
        if (indexOf2 >= 0) {
            for (String str2 : str.substring(indexOf2 + 1).split("&")) {
                if (!str2.isEmpty()) {
                    int indexOf3 = str2.indexOf(61);
                    arrayList.add(new String[]{Export.urlDecode(indexOf3 >= 0 ? str2.substring(0, indexOf3) : str2), Export.urlDecode(indexOf3 >= 0 ? str2.substring(indexOf3 + 1) : "")});
                }
            }
        }
        return arrayList;
    }

    List<String[]> allParams(Record record) {
        List<String[]> queryParams = queryParams(record.url);
        if (headerOf(record.reqHeaders, "Content-Type").toLowerCase(Locale.ROOT).contains("application/x-www-form-urlencoded") && record.reqBody.length > 0) {
            for (String str : new String(record.reqBody, StandardCharsets.UTF_8).split("&")) {
                if (!str.isEmpty()) {
                    int indexOf = str.indexOf(61);
                    queryParams.add(new String[]{"(表单) " + Export.urlDecode(indexOf >= 0 ? str.substring(0, indexOf) : str), Export.urlDecode(indexOf >= 0 ? str.substring(indexOf + 1) : "")});
                }
            }
        }
        return queryParams;
    }

    List<String[]> cookies(Record record) {
        ArrayList arrayList = new ArrayList();
        for (String[] strArr : record.reqHeaders) {
            if (strArr[0].equalsIgnoreCase("Cookie")) {
                for (String str : strArr[1].split(";")) {
                    int indexOf = str.indexOf(61);
                    if (indexOf > 0) {
                        arrayList.add(new String[]{str.substring(0, indexOf).trim(), str.substring(indexOf + 1).trim()});
                    }
                }
            }
        }
        for (String[] strArr2 : record.respHeaders) {
            if (strArr2[0].equalsIgnoreCase("Set-Cookie")) {
                String str2 = strArr2[1];
                int indexOf2 = str2.indexOf(59);
                if (indexOf2 >= 0) {
                    str2 = str2.substring(0, indexOf2);
                }
                int indexOf3 = str2.indexOf(61);
                if (indexOf3 > 0) {
                    arrayList.add(new String[]{"Set-Cookie: " + str2.substring(0, indexOf3).trim(), str2.substring(indexOf3 + 1).trim()});
                }
            }
        }
        return arrayList;
    }

    void kv(LinearLayout linearLayout, final String str, String str2) {
        final String str3 = (str2 == null || str2.isEmpty()) ? "—" : str2;
        LinearLayout row = this.ui.row(this);
        row.setPadding(0, this.ui.dp(this, 5.0f), 0, this.ui.dp(this, 5.0f));
        TextView tv = this.ui.tv(this, str, 13.5f, this.ui.sub, false);
        tv.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, getResources().getDisplayMetrics().widthPixels < this.ui.dp(this, 360.0f) ? 84 : 96), -2));
        row.addView(tv);
        TextView tv2 = this.ui.tv(this, str3, 13.5f, this.ui.text, false);
        tv2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv2);
        row.setClickable(true);
        row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda282
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m72lambda$kv$205$comyuezyucaptureMainActivity(str, str3, view);
            }
        });
        linearLayout.addView(row);
    }

    /* renamed from: lambda$kv$205$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m72lambda$kv$205$comyuezyucaptureMainActivity(final String str, String str2, View view) {
        LinearLayout col = this.ui.col(this);
        float f = 12.0f;
        col.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 20.0f), this.ui.dp(this, 24.0f), this.ui.dp(this, 12.0f));
        col.addView(this.ui.tv(this, "名称", 13.0f, this.ui.sub, false));
        col.addView(this.ui.tv(this, str, 16.0f, this.ui.text, false));
        col.addView(space(12));
        col.addView(this.ui.tv(this, "值", 13.0f, this.ui.sub, false));
        TextView tv = this.ui.tv(this, str2, 16.0f, this.ui.text, false);
        tv.setTextIsSelectable(true);
        col.addView(tv);
        col.addView(space(16));
        LinearLayout row = this.ui.row(this);
        final AlertDialog[] alertDialogArr = new AlertDialog[1];
        String[] strArr = {"取消", "复制"};
        int i = 0;
        while (i < 2) {
            final String str3 = strArr[i];
            TextView tv2 = this.ui.tv(this, str3, 16.0f, this.ui.accentText, true);
            tv2.setGravity(17);
            tv2.setPadding(0, this.ui.dp(this, f), 0, this.ui.dp(this, f));
            tv2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            tv2.setClickable(true);
            tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda646
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    MainActivity.this.m71lambda$kv$204$comyuezyucaptureMainActivity(alertDialogArr, str3, str, str2, view2);
                }
            });
            row.addView(tv2);
            i++;
            f = 12.0f;
        }
        col.addView(row);
        AlertDialog create = dialogBuilder().setView(col).create();
        alertDialogArr[0] = create;
        create.show();
    }

    /* renamed from: lambda$kv$204$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m71lambda$kv$204$comyuezyucaptureMainActivity(AlertDialog[] alertDialogArr, String str, String str2, String str3, View view) {
        if (alertDialogArr[0] != null) {
            alertDialogArr[0].dismiss();
        }
        if (str.equals("复制")) {
            copy(str2, str3);
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已复制");
        }
    }

    LinearLayout groupTitle(LinearLayout linearLayout, final String str) {
        boolean contains = this.foldedGroups.contains(str);
        LinearLayout row = this.ui.row(this);
        row.setBackgroundColor(this.ui.chip);
        row.setPadding(this.ui.dp(this, 10.0f), this.ui.dp(this, 7.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 7.0f));
        LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(-1, -2);
        layoutParams.topMargin = this.ui.dp(this, 14.0f);
        layoutParams.bottomMargin = this.ui.dp(this, 4.0f);
        row.setLayoutParams(layoutParams);
        TextView tv = this.ui.tv(this, str, 13.0f, this.ui.text, true);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        row.addView(new IconView(this, contains ? "chev" : "chev-up", this.ui.sub, 18.0f));
        row.setClickable(true);
        row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda164
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m68lambda$groupTitle$206$comyuezyucaptureMainActivity(str, view);
            }
        });
        linearLayout.addView(row);
        LinearLayout col = this.ui.col(this);
        if (!contains) {
            linearLayout.addView(col);
        }
        return col;
    }

    /* renamed from: lambda$groupTitle$206$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m68lambda$groupTitle$206$comyuezyucaptureMainActivity(String str, View view) {
        if (this.foldedGroups.contains(str)) {
            this.foldedGroups.remove(str);
        } else {
            this.foldedGroups.add(str);
        }
        renderDetail();
    }

    LinearLayout dialogGroup(LinearLayout linearLayout, String str) {
        LinearLayout row = this.ui.row(this);
        row.setBackgroundColor(this.ui.chip);
        row.setPadding(this.ui.dp(this, 10.0f), this.ui.dp(this, 7.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 7.0f));
        LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(-1, -2);
        layoutParams.topMargin = this.ui.dp(this, 14.0f);
        layoutParams.bottomMargin = this.ui.dp(this, 4.0f);
        row.setLayoutParams(layoutParams);
        TextView tv = this.ui.tv(this, str, 13.0f, this.ui.text, true);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        final IconView iconView = new IconView(this, "chev-up", this.ui.sub, 18.0f);
        row.addView(iconView);
        final LinearLayout col = this.ui.col(this);
        row.setClickable(true);
        row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda556
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.lambda$dialogGroup$207(col, iconView, view);
            }
        });
        linearLayout.addView(row);
        linearLayout.addView(col);
        return col;
    }

    static /* synthetic */ void lambda$dialogGroup$207(LinearLayout linearLayout, IconView iconView, View view) {
        boolean z = linearLayout.getVisibility() != 0;
        linearLayout.setVisibility(z ? 0 : 8);
        iconView.setName(z ? "chev-up" : "chev");
    }

    void certInfoDialog(final Record record) {
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 20.0f), this.ui.dp(this, 16.0f));
        LinearLayout dialogGroup = dialogGroup(col, "主题");
        kv(dialogGroup, "名称", record.certSubject);
        kv(dialogGroup, "常用名称", dnField(record.certSubject, "CN"));
        kv(dialogGroup, "组织", dnField(record.certSubject, "O"));
        kv(dialogGroup, "国家", dnField(record.certSubject, "C"));
        LinearLayout dialogGroup2 = dialogGroup(col, "签发者");
        kv(dialogGroup2, "名称", record.certIssuer);
        kv(dialogGroup2, "常用名称", dnField(record.certIssuer, "CN"));
        kv(dialogGroup2, "组织", dnField(record.certIssuer, "O"));
        kv(dialogGroup2, "国家", dnField(record.certIssuer, "C"));
        LinearLayout dialogGroup3 = dialogGroup(col, "详情");
        kv(dialogGroup3, "版本", record.certVersion);
        kv(dialogGroup3, "序列号", record.certSerial);
        kv(dialogGroup3, "签名算法", record.certSigAlg);
        kv(dialogGroup3, "SHA-1 指纹", record.certSha1);
        kv(dialogGroup3, "SHA-256 指纹", record.certSha256);
        kv(dialogGroup3, "在此之前无效", record.certNotBefore.isEmpty() ? record.certValidity : record.certNotBefore);
        kv(dialogGroup3, "在此之后无效", record.certNotAfter);
        LinearLayout col2 = this.ui.col(this);
        LinearLayout row = this.ui.row(this);
        TextView tv = this.ui.tv(this, "证书信息", 19.0f, this.ui.text, true);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), 0);
        row.addView(tv);
        row.addView(iconBtn("copy", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda546
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m16lambda$certInfoDialog$208$comyuezyucaptureMainActivity(record);
            }
        }));
        col2.addView(row);
        col2.addView(scrollWrap(col));
        dialogBuilder().setView(col2).show();
    }

    /* renamed from: lambda$certInfoDialog$208$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m16lambda$certInfoDialog$208$comyuezyucaptureMainActivity(Record record) {
        copy("cert-info", "主题: " + record.certSubject + "\n签发者: " + record.certIssuer + "\n版本: " + record.certVersion + "\n序列号: " + record.certSerial + "\n签名算法: " + record.certSigAlg + "\nSHA-1: " + record.certSha1 + "\nSHA-256: " + record.certSha256 + "\n有效期: " + record.certValidity);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("证书信息已复制，可粘贴保存");
    }

    String fmtTime(long j) {
        return j > 0 ? this.fullTimeFmt.format(new Date(j)) : "—";
    }

    void detailOverview(LinearLayout linearLayout, final Record record) {
        StringBuilder append;
        long j;
        LinearLayout row = this.ui.row(this);
        TextView tv = this.ui.tv(this, record.url, 15.0f, this.ui.text, false);
        try {
            SpannableString spannableString = new SpannableString(record.url);
            int indexOf = record.url.indexOf("://");
            if (indexOf > 0) {
                spannableString.setSpan(new ForegroundColorSpan(this.ui.dark ? -6501275 : -13730510), 0, indexOf, 0);
                int i = indexOf + 3;
                int indexOf2 = record.url.indexOf(47, i);
                if (indexOf2 < 0) {
                    indexOf2 = record.url.length();
                }
                spannableString.setSpan(new ForegroundColorSpan(this.ui.dark ? -1023342 : -4056997), i, indexOf2, 0);
                tv.setText(spannableString);
            }
        } catch (Exception e) {
        }
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        tv.setMaxLines(6);tv.setEllipsize(android.text.TextUtils.TruncateAt.END);
        tv.setClickable(true);
        tv.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda543
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m50lambda$detailOverview$209$comyuezyucaptureMainActivity(record, view);
            }
        });
        row.addView(tv);
        row.addView(iconBtn("copy", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda544
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m51lambda$detailOverview$210$comyuezyucaptureMainActivity(record);
            }
        }));
        linearLayout.addView(row);
        if (!record.note.isEmpty()) {
            kv(linearLayout, "说明", record.note);
            int qi=record.note.indexOf("[QR] ");
            if(qi>=0){
                String qc=record.note.substring(qi+5).split(";")[0].trim();
                boolean[][] qm=com.yuez.yucapture.core.Qr.encode(qc);
                if(qm!=null){
                    int qn=qm.length,qsc=8,qq=4;
                    android.graphics.Bitmap qb=android.graphics.Bitmap.createBitmap((qn+qq*2)*qsc,(qn+qq*2)*qsc,android.graphics.Bitmap.Config.ARGB_8888);
                    qb.eraseColor(0xFFFFFFFF);
                    for(int y=0;y<qn;y++)for(int x=0;x<qn;x++)if(qm[y][x])
                        for(int dy=0;dy<qsc;dy++)for(int dx=0;dx<qsc;dx++)qb.setPixel((x+qq)*qsc+dx,(y+qq)*qsc+dy,0xFF000000);
                    android.widget.ImageView qiv=new android.widget.ImageView(this);
                    qiv.setImageBitmap(qb);
                    int qdp=this.ui.dp(this,180.0f);
                    LinearLayout.LayoutParams qlp=new LinearLayout.LayoutParams(qdp,qdp);
                    qlp.setMargins(0,this.ui.dp(this,8.0f),0,this.ui.dp(this,4.0f));
                    qiv.setLayoutParams(qlp);
                    final String qcf=qc;
                    qiv.setOnClickListener(new View.OnClickListener(){public void onClick(View v){showQr(qcf);}});
                    linearLayout.addView(qiv);
                    linearLayout.addView(this.ui.tv(this,"console.qr："+qc+"（点图放大）",12.0f,this.ui.sub,false));
                }
            }
        }
        if (!record.remark.isEmpty()) {
            kv(linearLayout, "备注", record.remark);
        }
        if (record.rewriteHits != null && !record.rewriteHits.isEmpty()) {
            kv(linearLayout, "重写命中", record.rewriteHits);
        }
        kv(linearLayout, "状态", record.state);
        kv(linearLayout, "方法", record.method);
        kv(linearLayout, "协议", record.protocol);
        kv(linearLayout, "Code", record.statusCode > 0 ? String.valueOf(record.statusCode) : "-");
        if (record.respTrailers != null) {
            for (String[] strArr : record.respTrailers) {
                if (strArr[0].equalsIgnoreCase("grpc-status")) {
                    kv(linearLayout, "gRPC 状态", strArr[1]);
                }
                if (strArr[0].equalsIgnoreCase("grpc-message") && !strArr[1].isEmpty()) {
                    kv(linearLayout, "gRPC 消息", strArr[1]);
                }
            }
        }
        kv(linearLayout, "服务器地址", record.serverAddr);
        kv(linearLayout, "Keep Alive", keepAliveText(record));
        if (record.streamId > 0) {
            append = new StringBuilder().append("#");
            j = record.streamId;
        } else {
            append = new StringBuilder().append("#");
            j = record.id;
        }
        kv(linearLayout, "流", append.append(j).toString());
        kv(linearLayout, "Content Type", record.contentType().isEmpty() ? "-" : record.contentType());
        kv(linearLayout, "代理协议", record.proxyProtocol);
        LinearLayout groupTitle = groupTitle(linearLayout, "应用程序");
        kv(groupTitle, "名称", record.appName);
        kv(groupTitle, "包名", record.appId);
        LinearLayout groupTitle2 = groupTitle(linearLayout, "连接");
        kv(groupTitle2, "ID", "#" + record.id);
        kv(groupTitle2, "流ID", record.streamId > 0 ? String.valueOf(record.streamId) : "—");
        kv(groupTitle2, "连接ID", record.connectionId > 0 ? String.valueOf(record.connectionId) : "—");
        kv(groupTitle2, "前端地址", record.clientAddr);
        kv(groupTitle2, "后端地址", record.serverAddr);
        kv(groupTitle2, "客户端IP", record.clientIp());
        kv(groupTitle2, "客户端端口", portOf(record.clientAddr));
        kv(groupTitle2, "服务器IP", record.serverIp());
        kv(groupTitle2, "服务端端口", portOf(record.serverAddr));
        if (!record.tlsVersion.isEmpty() || record.scheme.equals("https")) {
            LinearLayout groupTitle3 = groupTitle(linearLayout, "TLS");
            kv(groupTitle3, "版本", record.tlsVersion);
            kv(groupTitle3, "SNI", record.tlsSni.isEmpty() ? "—" : record.tlsSni);
            kv(groupTitle3, "ALPN", record.tlsAlpn.isEmpty() ? "—" : record.tlsAlpn);
            kv(groupTitle3, "加密算法", record.tlsCipher);
            if (!record.certSubject.isEmpty()) {
                LinearLayout groupTitle4 = groupTitle(linearLayout, "服务端证书");
                kv(groupTitle4, "主题", record.certSubject);
                kv(groupTitle4, "签发者", record.certIssuer);
                kv(groupTitle4, "有效期", record.certValidity);
                kv(groupTitle4, "SHA-1 指纹", record.certSha1);
                kv(groupTitle4, "SHA-256 指纹", record.certSha256);
                kv(groupTitle4, "序列号", record.certSerial);
                TextView tv2 = this.ui.tv(this, "查看证书信息", 15.0f, this.ui.accentText, true);
                tv2.setPadding(0, this.ui.dp(this, 10.0f), 0, this.ui.dp(this, 10.0f));
                tv2.setClickable(true);
                tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda545
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view) {
                        MainActivity.this.m52lambda$detailOverview$211$comyuezyucaptureMainActivity(record, view);
                    }
                });
                groupTitle4.addView(tv2);
            }
        }
        LinearLayout groupTitle5 = groupTitle(linearLayout, "时间");
        kv(groupTitle5, "请求开始", fmtTime(record.reqStart));
        kv(groupTitle5, "请求结束", fmtTime(record.reqEnd));
        kv(groupTitle5, "响应开始", fmtTime(record.respStart));
        kv(groupTitle5, "响应结束", fmtTime(record.respEnd));
        kv(groupTitle5, "请求时长", record.reqDurationMs() > 0 ? record.reqDurationMs() + " ms" : "—");
        kv(groupTitle5, "等待时长", record.waitMs() > 0 ? record.waitMs() + " ms" : "—");
        kv(groupTitle5, "响应时长", record.respDurationMs() > 0 ? record.respDurationMs() + " ms" : "—");
        kv(groupTitle5, "总时长", record.durationMs() > 0 ? record.durationMs() + " ms" : "—");
        LinearLayout groupTitle6 = groupTitle(linearLayout, "大小");
        kv(groupTitle6, "请求头大小", record.reqHeaderSize() > 0 ? Query.humanSize(record.reqHeaderSize()) : "—");
        kv(groupTitle6, "请求体", Query.humanSize(record.reqBody.length));
        kv(groupTitle6, "请求总大小", Query.humanSize(record.reqRawSize));
        kv(groupTitle6, "响应头大小", record.respHeaderSize() > 0 ? Query.humanSize(record.respHeaderSize()) : "—");
        kv(groupTitle6, "响应体", Query.humanSize(record.respBody.length));
        kv(groupTitle6, "响应总大小", Query.humanSize(record.respRawSize));
    }

    /* renamed from: lambda$detailOverview$209$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m50lambda$detailOverview$209$comyuezyucaptureMainActivity(Record record, View view) {
        urlDetailDialog(record);
    }

    /* renamed from: lambda$detailOverview$210$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m51lambda$detailOverview$210$comyuezyucaptureMainActivity(Record record) {
        copy("url", record.url);
    }

    /* renamed from: lambda$detailOverview$211$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m52lambda$detailOverview$211$comyuezyucaptureMainActivity(Record record, View view) {
        certInfoDialog(record);
    }

    String portOf(String str) {
        int lastIndexOf;
        if (str == null || str.isEmpty() || (lastIndexOf = str.lastIndexOf(58)) < 0) {
            return "—";
        }
        String replaceAll = str.substring(lastIndexOf + 1).replaceAll("[^0-9]", "");
        return replaceAll.isEmpty() ? "—" : replaceAll;
    }

    void urlDetailDialog(final Record record) {
        String str;
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 20.0f), this.ui.dp(this, 16.0f));
        TextView tv = this.ui.tv(this, record.url, 16.0f, this.ui.text, false);
        tv.setTextIsSelectable(true);
        col.addView(tv);
        col.addView(space(10));
        try {
            URI uri = new URI(record.url);
            kv(col, "协议", uri.getScheme());
            kv(col, "主机", uri.getHost());
            if (uri.getPort() > 0) {
                str = String.valueOf(uri.getPort());
            } else {
                str = "https".equals(uri.getScheme()) ? "443" : "80";
            }
            kv(col, "端口", str);
            kv(col, "路径", uri.getRawPath());
            kv(col, "查询", uri.getRawQuery());
            kv(col, "片段", uri.getRawFragment());
        } catch (Exception e) {
            kv(col, "解析", "URL 格式无效");
        }
        LinearLayout col2 = this.ui.col(this);
        LinearLayout row = this.ui.row(this);
        TextView tv2 = this.ui.tv(this, "URL", 19.0f, this.ui.text, true);
        tv2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), 0);
        row.addView(tv2);
        row.addView(iconBtn("copy", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda530
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m570lambda$urlDetailDialog$212$comyuezyucaptureMainActivity(record);
            }
        }));
        col2.addView(row);
        col2.addView(scrollWrap(col));
        dialogBuilder().setView(col2).show();
    }

    /* renamed from: lambda$urlDetailDialog$212$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m570lambda$urlDetailDialog$212$comyuezyucaptureMainActivity(Record record) {
        copy("url", record.url);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("URL 已复制");
    }

    String keepAliveText(Record record) {
        String str;
        Boolean reqKeepAlive = record.reqKeepAlive();
        Boolean respKeepAlive = record.respKeepAlive();
        String str2 = "—";
        if (reqKeepAlive == null && respKeepAlive == null) {
            return "—";
        }
        if (reqKeepAlive == null) {
            str = "—";
        } else {
            str = reqKeepAlive.booleanValue() ? "是" : "否";
        }
        if (respKeepAlive != null) {
            str2 = respKeepAlive.booleanValue() ? "是" : "否";
        }
        return ((reqKeepAlive == null || reqKeepAlive.booleanValue()) && (respKeepAlive == null || respKeepAlive.booleanValue()) ? "是" : "否") + "（请求 " + str + " · 响应 " + str2 + "）";
    }

    List<String[]> reqHeadersWithPseudo(Record record) {
        ArrayList arrayList = new ArrayList();
        if ("h2".equals(record.protocol)) {
            arrayList.add(new String[]{":method", record.method});
            arrayList.add(new String[]{":authority", record.host});
            arrayList.add(new String[]{":path", record.path()});
            arrayList.add(new String[]{":scheme", record.scheme});
        }
        arrayList.addAll(record.reqHeaders);
        return arrayList;
    }

    List<String[]> respHeadersWithPseudo(Record record) {
        ArrayList arrayList = new ArrayList();
        if ("h2".equals(record.protocol) && record.statusCode > 0) {
            arrayList.add(new String[]{":status", String.valueOf(record.statusCode)});
        }
        arrayList.addAll(record.respHeaders);
        return arrayList;
    }

    String foldLines(String str) {
        String[] split = str.split("\n", -1);
        StringBuilder sb = new StringBuilder();
        boolean z = false;
        for (int i = 0; i < split.length; i++) {
            String str2 = split[i];
            int i2 = 0;
            while (i2 < str2.length() && str2.charAt(i2) == ' ') {
                i2++;
            }
            String trim = str2.trim();
            if (!this.bodyFold || i2 < 4) {
                sb.append("").append((trim.endsWith("{") || trim.endsWith("[")) ? this.bodyFold ? "▸ " : "▾ " : "  ").append(str2).append('\n');
                z = false;
            } else if (!z) {
                sb.append("      ▸ ...\n");
                z = true;
            }
        }
        return sb.toString();
    }

    String rawText(Record record, boolean z, boolean full) {
        String str = "/";
        StringBuilder sb = new StringBuilder();
        if (z) {
            if (record.statusCode > 0 || !record.respHeaders.isEmpty()) {
                sb.append(record.protocol.equals("h2") ? "HTTP/2 " : "HTTP/1.1 ").append(record.statusCode).append(' ').append(record.statusText).append('\n');
            } else {
                sb.append("无响应数据（").append(record.state).append("）\n");
                if (!record.note.isEmpty()) sb.append(record.note).append('\n');
            }
            sb.append(headersText(respHeadersWithPseudo(record))).append('\n');
            sb.append(full ? bodyText(record.respBody) : bodyTextHead(record.respBody, null, 131072));
            if (record.respTrailers != null && !record.respTrailers.isEmpty()) sb.append("\n[Trailers]\n").append(headersText(record.respTrailers));
        } else {
            try {
                URI create = URI.create(record.url);
                if (create.getRawPath() != null && !create.getRawPath().isEmpty()) str = create.getRawPath();
                if (create.getRawQuery() != null) str = str + "?" + create.getRawQuery();
            } catch (Exception e) {
            }
            sb.append(record.method).append(' ').append(str).append(record.protocol.equals("h2") ? " HTTP/2\n" : " HTTP/1.1\n");
            sb.append(headersText(reqHeadersWithPseudo(record))).append('\n');
            sb.append(full ? bodyText(record.reqBody) : bodyTextHead(record.reqBody, null, 131072));
        }
        return sb.toString();
    }

    void detailRaw(LinearLayout linearLayout, Record record, boolean z) {
        byte[] rawBody = z ? record.respBody : record.reqBody;
        String sb2 = rawText(record, z, this.bodyExpanded || rawBody == null || rawBody.length <= 524288);
        LinearLayout row = this.ui.row(this);
        TextView chipView = this.ui.chipView(this, "Text", !this.rawHex);
        chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda304
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m53lambda$detailRaw$213$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView);
        TextView chipView2 = this.ui.chipView(this, "Hex", this.rawHex);
        chipView2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda305
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m54lambda$detailRaw$214$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView2);
        row.addView(iconBtn("search", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda306
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m56lambda$detailRaw$216$comyuezyucaptureMainActivity(rawText(record, z, true));
            }
        }));
        row.addView(iconBtn("wrap", this.rawWrap ? this.ui.accent : this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda307
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m57lambda$detailRaw$217$comyuezyucaptureMainActivity();
            }
        }));
        row.addView(iconBtn("copy", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda308
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m58lambda$detailRaw$218$comyuezyucaptureMainActivity(rawText(record, z, true));
            }
        }));
        row.addView(iconBtn("download", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda309
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m59lambda$detailRaw$219$comyuezyucaptureMainActivity(rawText(record, z, true));
            }
        }));
        int i = 0;
        if (rawBody != null && rawBody.length > 200000 && !this.bodyExpanded) {
            TextView chipView3 = this.ui.chipView(this, "展开全部", false);
            chipView3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda310
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m60lambda$detailRaw$220$comyuezyucaptureMainActivity(view);
                }
            });
            row.addView(chipView3);
        }
        linearLayout.addView(row);
        if (!this.rawHex) {
            if (!this.bodyExpanded && sb2.length() > 200000) {
                sb2 = sb2.substring(0, 200000) + "\n...（过长已截断，点展开全部；复制上限 400K，超限请导出 HAR）";
            }
            TextView monoCode = monoCode(withLineNumbers(sb2));
            monoCode.setHorizontallyScrolling(!this.rawWrap);
            if (!this.rawSearch.isEmpty() && sb2.length() < 300000) {
                SpannableStringBuilder spannableStringBuilder = new SpannableStringBuilder(monoCode.getText());
                String lowerCase = spannableStringBuilder.toString().toLowerCase(Locale.ROOT);
                String lowerCase2 = this.rawSearch.toLowerCase(Locale.ROOT);
                while (true) {
                    int indexOf = lowerCase.indexOf(lowerCase2, i);
                    if (indexOf < 0) {
                        break;
                    }
                    spannableStringBuilder.setSpan(new BackgroundColorSpan(-7705344), indexOf, lowerCase2.length() + indexOf, 33);
                    i = lowerCase2.length() + indexOf;
                }
                monoCode.setText(spannableStringBuilder);
            }
            linearLayout.addView(monoCode);
            return;
        }
        linearLayout.addView(monoText(Query.hexDump(z ? record.respBody : record.reqBody, this.bodyExpanded ? PKIFailureInfo.signerNotTrusted : PKIFailureInfo.notAuthorized)));
    }

    /* renamed from: lambda$detailRaw$213$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m53lambda$detailRaw$213$comyuezyucaptureMainActivity(View view) {
        this.rawHex = false;
        renderDetail();
    }

    /* renamed from: lambda$detailRaw$214$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m54lambda$detailRaw$214$comyuezyucaptureMainActivity(View view) {
        this.rawHex = true;
        renderDetail();
    }

    /* renamed from: lambda$detailRaw$216$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m56lambda$detailRaw$216$comyuezyucaptureMainActivity(final String str) {
        inputDialog("搜索报文", this.rawSearch, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda621
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m55lambda$detailRaw$215$comyuezyucaptureMainActivity(str, (String) obj);
            }
        });
    }

    /* renamed from: lambda$detailRaw$215$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m55lambda$detailRaw$215$comyuezyucaptureMainActivity(String str, String str2) {
        this.rawSearch = str2.trim();
        renderDetail();
        if (!this.rawSearch.isEmpty()) {
            int i = 0;
            int i2 = 0;
            while (true) {
                int indexOf = str.toLowerCase(Locale.ROOT).indexOf(this.rawSearch.toLowerCase(Locale.ROOT), i);
                if (indexOf >= 0) {
                    i2++;
                    i = indexOf + this.rawSearch.length();
                } else {
                    m574lambda$writeToUri$85$comyuezyucaptureMainActivity("找到 " + i2 + " 处「" + this.rawSearch + "」");
                    return;
                }
            }
        }
    }

    /* renamed from: lambda$detailRaw$217$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m57lambda$detailRaw$217$comyuezyucaptureMainActivity() {
        this.rawWrap = !this.rawWrap;
        renderDetail();
    }

    /* renamed from: lambda$detailRaw$218$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m58lambda$detailRaw$218$comyuezyucaptureMainActivity(String str) {
        copy("raw", str);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("报文已复制");
    }

    /* renamed from: lambda$detailRaw$219$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m59lambda$detailRaw$219$comyuezyucaptureMainActivity(String str) {
        saveTextFile("yucapture-raw.txt", str);
    }

    /* renamed from: lambda$detailRaw$220$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m60lambda$detailRaw$220$comyuezyucaptureMainActivity(View view) {
        this.bodyExpanded = true;
        renderDetail();
    }

    String prettyPreview(Record record) {
        String raw = record.respBody != null && record.respBody.length > 524288 ? bodyTextHead(record.respBody, null, 131072) : bodyText(record.respBody);
        if (raw == null || raw.isEmpty()) return raw;
        if (raw.length() > 524288) return raw.substring(0, 60000) + "\n\n…（预览截断，完整内容见详情响应体）";
        String ct = "";
        for (String[] h : record.respHeaders) {
            if (h[0].equalsIgnoreCase("Content-Type")) ct = h[1].toLowerCase(java.util.Locale.ROOT);
        }
        String pretty = null;
        if (ct.contains("event-stream")) pretty = Query.sseEvents(raw);
        if (pretty == null) pretty = Query.prettyJson(raw);
        if (pretty == null && (ct.contains("css") || ct.contains("javascript"))) pretty = Query.prettyCss(raw);
        if (pretty == null && raw.trim().startsWith("<")) {
            pretty = Query.prettyXml(raw);
            if (pretty == null) pretty = Query.prettyHtml(raw);
        }
        return pretty != null ? pretty : raw;
    }

    String bodyText(byte[] bArr) {
        return bodyText(bArr, null);
    }

    String bodyText(byte[] bArr, String str) {
        if (bArr.length == 0) {
            return "";
        }
        Charset charset = StandardCharsets.UTF_8;
        if (bArr.length >= 2 && bArr[0] == -1 && bArr[1] == -2) {
            charset = StandardCharsets.UTF_16LE;
        } else if (bArr.length >= 2 && bArr[0] == -2 && bArr[1] == -1) {
            charset = StandardCharsets.UTF_16BE;
        } else if (str != null) {
            Matcher matcher = Pattern.compile("charset\\s*=\\s*\"?([A-Za-z0-9._-]+)").matcher(str.toLowerCase(Locale.ROOT));
            if (matcher.find()) {
                try {
                    charset = Charset.forName(matcher.group(1));
                } catch (Exception e) {
                }
            }
        }
        String str2 = new String(bArr, charset);
        if (str2.startsWith("\ufeff")) {
            str2 = str2.substring(1);
        }
        int i = 0;
        for (int i2 = 0; i2 < Math.min(str2.length(), 512); i2++) {
            char charAt = str2.charAt(i2);
            if (charAt < '\t' || (charAt > '\r' && charAt < ' ')) {
                i++;
            }
        }
        return i > 8 ? "[二进制数据 " + bArr.length + " 字节，切换 Hex 查看]" : str2;
    }

    String bodyTextHead(byte[] bArr, String str, int maxBytes) {
        if (bArr == null || bArr.length <= maxBytes) return bodyText(bArr == null ? new byte[0] : bArr, str);
        return bodyText(java.util.Arrays.copyOf(bArr, maxBytes), str);
    }

    TextView monoText(String str) {
        TextView textView = new TextView(this);
        textView.setText(str);
        textView.setTextSize(this.state.store.settings.displayScale * 12.5f);
        textView.setTextColor(this.ui.text);
        textView.setTypeface(Typeface.MONOSPACE);
        textView.setTextIsSelectable(true);
        textView.setHighlightColor(0x66F5A623);
        textView.setLineSpacing(0.0f, 1.3f);
        return textView;
    }

    TextView monoJson(String str) {
        int i;
        TextView monoText = monoText("");
        if (str.length() > 80000) {
            monoText.setText(str);
            return monoText;
        }
        SpannableStringBuilder spannableStringBuilder = new SpannableStringBuilder(str);
        int i2 = this.ui.dark ? -6497026 : -16494171;
        int i3 = this.ui.dark ? -3239560 : -6089451;
        int i4 = this.ui.dark ? -4862296 : -16153000;
        int i5 = this.ui.dark ? -11100970 : -16776961;
        try {
            Matcher matcher = Pattern.compile("\"(?:\\\\.|[^\"\\\\])*\"(\\s*:)?|-?\\b\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?\\b|\\b(?:true|false|null)\\b").matcher(str);
            while (matcher.find()) {
                String group = matcher.group();
                if (group.startsWith("\"")) {
                    i = matcher.group(1) != null ? i2 : i3;
                } else if (group.equals("true") || group.equals("false") || group.equals("null")) {
                    i = i5;
                } else {
                    i = i4;
                }
                spannableStringBuilder.setSpan(new ForegroundColorSpan(i), matcher.start(), matcher.end(), 33);
            }
            monoText.setText(spannableStringBuilder);
            return monoText;
        } catch (Exception e) {
            monoText.setText(str);
            return monoText;
        }
    }

    TextView monoCode(String str) {
        int i;
        TextView monoText = monoText("");
        if (str.length() > 80000 || !this.state.store.settings.codeColor) {
            monoText.setText(str);
            return monoText;
        }
        SpannableStringBuilder spannableStringBuilder = new SpannableStringBuilder(str);
        int i2 = this.ui.dark ? -3239560 : -6089451;
        int i3 = this.ui.dark ? -4862296 : -16153000;
        int i4 = this.ui.dark ? -11100970 : -16776961;
        int i5 = this.ui.dark ? -11613776 : -14254183;
        int i6 = this.ui.dark ? -9791147 : -16744448;
        int i7 = this.ui.dark ? -6497026 : -16494171;
        try {
            Matcher matcher = Pattern.compile("/\\*[\\s\\S]*?\\*/|//[^\\n]*|(?m)^[ \\t]*#[^\\n]*|<!--[\\s\\S]*?-->|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|`(?:\\\\.|[^`\\\\])*`|</?[A-Za-z][\\w:-]*|\\$[A-Za-z_]\\w*|@[A-Za-z_]\\w*|\\b(?:function|return|var|let|const|if|else|for|while|new|class|import|export|from|await|async|typeof|null|undefined|true|false|this|def|print|None|True|False|public|private|static|void|int|package|func|go|defer|fn|mut|impl|struct|enum|using|namespace|echo|require|puts|end|then|do|val|object|fun|suspend|override|extends|implements|throws|try|catch|finally|switch|case|break|continue|yield|lambda|pass|with|as|in|is|not|and|or|global|local|echo|curl|final|abstract|interface|protected|long|double|float|bool|char|byte|short|unsigned|signed|sizeof|typedef|union|volatile|register|extern|inline|virtual|friend|template|typename|namespace|constexpr|noexcept|override|sealed|internal|open|data|when|guard|defer|async|await|yield|match|where|foreach|lock|unsafe|fixed|checked|unchecked|stackalloc|delegate|event|operator|implicit|explicit|ref|out|params|sealed|readonly|volatile|unsafe|async|await|yield|lock|fixed|checked|unchecked|stackalloc|delegate|event|operator|implicit|explicit|ref|out|params)\\b|-?\\b\\d+(?:\\.\\d+)?(?:px|em|rem|%|ms|s|vh|vw)?\\b|[A-Za-z-]+(?=\\s*:)").matcher(str);
            while (matcher.find()) {
                String group = matcher.group();
                if (group.startsWith("/*") || group.startsWith("//") || group.startsWith("#") || group.startsWith("<!--")) {
                    i = i6;
                } else if (group.startsWith("\"") || group.startsWith("'") || group.startsWith("`")) {
                    i = i2;
                } else if (group.startsWith("<")) {
                    i = i5;
                } else if (Character.isDigit(group.charAt(0)) || group.startsWith("-")) {
                    i = i3;
                } else if (str.substring(matcher.end()).startsWith(":") || str.substring(matcher.end()).startsWith(" :")) {
                    i = i7;
                } else {
                    i = i4;
                }
                spannableStringBuilder.setSpan(new ForegroundColorSpan(i), matcher.start(), matcher.end(), 33);
            }
            monoText.setText(spannableStringBuilder);
            return monoText;
        } catch (Exception e) {
            monoText.setText(str);
            return monoText;
        }
    }

    void detailKvTable(LinearLayout linearLayout, final String str, final List<String[]> list) {
        LinearLayout row = this.ui.row(this);
        TextView tv = this.ui.tv(this, str, 14.0f, this.ui.text, true);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        TextView chipView = this.ui.chipView(this, "复制", false);
        chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda137
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m45lambda$detailKvTable$221$comyuezyucaptureMainActivity(str, list, view);
            }
        });
        row.addView(chipView);
        row.addView(iconBtn("sort", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda138
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m46lambda$detailKvTable$223$comyuezyucaptureMainActivity(list, str);
            }
        }));
        row.addView(iconBtn("file", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda139
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m47lambda$detailKvTable$224$comyuezyucaptureMainActivity(str, list);
            }
        }));
        TextView chipView2 = this.ui.chipView(this, "JSON", false);
        chipView2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda140
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m48lambda$detailKvTable$226$comyuezyucaptureMainActivity(list, view);
            }
        });
        row.addView(chipView2);
        linearLayout.addView(row);
        if (list.isEmpty()) {
            TextView tv2 = this.ui.tv(this, "无任何数据", 13.5f, this.ui.sub, false);
            tv2.setGravity(17);
            tv2.setPadding(0, this.ui.dp(this, 40.0f), 0, 0);
            linearLayout.addView(tv2);
            return;
        }
        if (!this.state.store.settings.tableMode) {
            StringBuilder sb = new StringBuilder();
            for (String[] strArr : list) {
                sb.append(strArr[0]).append(": ").append(strArr[1]).append('\n');
            }
            linearLayout.addView(monoText(sb.toString()));
            return;
        }
        for (final String[] strArr2 : list) {
            LinearLayout row2 = this.ui.row(this);
            row2.setPadding(this.ui.dp(this, 8.0f), this.ui.dp(this, 7.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 7.0f));
            row2.setBackground(this.ui.round(this, this.ui.surface, this.ui.line, 4.0f));
            LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(-1, -2);
            layoutParams.bottomMargin = this.ui.dp(this, 6.0f);
            row2.setLayoutParams(layoutParams);
            TextView tv3 = this.ui.tv(this, strArr2[0], 12.5f, this.ui.accent, false);
            tv3.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, getResources().getDisplayMetrics().widthPixels < this.ui.dp(this, 360.0f) ? 88.0f : 128.0f), -2));
            tv3.setTextIsSelectable(true);
            row2.addView(tv3);
            TextView tv4 = this.ui.tv(this, strArr2[1], 12.5f, this.ui.text, false);
            tv4.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            tv4.setTextIsSelectable(true);
            row2.addView(tv4);
            row2.setOnLongClickListener(new View.OnLongClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda141
                @Override // android.view.View.OnLongClickListener
                public final boolean onLongClick(View view) {
                    return MainActivity.this.m49lambda$detailKvTable$227$comyuezyucaptureMainActivity(strArr2, view);
                }
            });
            linearLayout.addView(row2);
        }
    }

    /* renamed from: lambda$detailKvTable$221$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m45lambda$detailKvTable$221$comyuezyucaptureMainActivity(String str, List list, View view) {
        copy(str, headersText(list));
    }

    /* renamed from: lambda$detailKvTable$223$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m46lambda$detailKvTable$223$comyuezyucaptureMainActivity(List list, String str) {
        ArrayList arrayList = new ArrayList(list);
        arrayList.sort(Comparator.comparing(new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda162
            @Override // java.util.function.Function
            public final Object apply(Object obj) {
                String lowerCase;
                lowerCase = ((String[]) obj)[0].toLowerCase(Locale.ROOT);
                return lowerCase;
            }
        }));
        copy(str, headersText(arrayList));
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已按名称排序复制");
    }

    /* renamed from: lambda$detailKvTable$224$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m47lambda$detailKvTable$224$comyuezyucaptureMainActivity(String str, List list) {
        saveTextFile("yucapture-" + str + ".txt", headersText(list));
    }

    /* renamed from: lambda$detailKvTable$226$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m48lambda$detailKvTable$226$comyuezyucaptureMainActivity(List list, View view) {
        LinkedHashMap linkedHashMap = new LinkedHashMap();
        Iterator it = list.iterator();
        while (it.hasNext()) {
            String[] strArr = (String[]) it.next();
            ((List) linkedHashMap.computeIfAbsent(strArr[0], new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda53
                @Override // java.util.function.Function
                public final Object apply(Object obj) {
                    return MainActivity.lambda$detailKvTable$225((String) obj);
                }
            })).add(strArr[1]);
        }
        StringBuilder sb = new StringBuilder("{\n");
        boolean z = true;
        for (Map.Entry entry : (java.util.Set<Map.Entry>) linkedHashMap.entrySet()) {
            if (!z) {
                sb.append(",\n");
            }
            sb.append("  ").append(Rules.jq((String) entry.getKey())).append(": ");
            if (((List) entry.getValue()).size() == 1) {
                sb.append(Rules.jq((String) ((List) entry.getValue()).get(0)));
            } else {
                sb.append("[");
                for (int i = 0; i < ((List) entry.getValue()).size(); i++) {
                    if (i > 0) {
                        sb.append(", ");
                    }
                    sb.append(Rules.jq((String) ((List) entry.getValue()).get(i)));
                }
                sb.append("]");
            }
            z = false;
        }
        sb.append("\n}");
        copy("json", sb.toString());
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("JSON 已复制（重复键合并为数组）");
    }

    static /* synthetic */ List lambda$detailKvTable$225(String str) {
        return new ArrayList();
    }

    /* renamed from: lambda$detailKvTable$227$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m49lambda$detailKvTable$227$comyuezyucaptureMainActivity(String[] strArr, View view) {
        copy(strArr[0], strArr[1]);
        return true;
    }

    /* JADX WARN: Removed duplicated region for block: B:182:0x0462  */
    /* JADX WARN: Removed duplicated region for block: B:61:0x037e  */
    /* JADX WARN: Removed duplicated region for block: B:87:0x0534  */
    /* JADX WARN: Removed duplicated region for block: B:99:0x05a1  */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    void playMedia(byte[] data, String ct) {
        try {
            String ext = ct.contains("webm") ? ".webm" : ct.contains("mp3") || ct.contains("mpeg") ? ".mp3"
                    : ct.contains("wav") ? ".wav" : ct.contains("ogg") ? ".ogg" : ".mp4";
            java.io.File f = new java.io.File(getCacheDir(), "yc-media" + ext);
            try (java.io.FileOutputStream fos = new java.io.FileOutputStream(f)) { fos.write(data); }
            android.widget.VideoView vv = new android.widget.VideoView(this);
            vv.setVideoPath(f.getAbsolutePath());
            android.widget.MediaController mc = new android.widget.MediaController(this);
            mc.setAnchorView(vv);
            vv.setMediaController(mc);
            vv.setLayoutParams(new LinearLayout.LayoutParams(-1, this.ui.dp(this, 260.0f)));
            new android.app.AlertDialog.Builder(this).setView(vv)
                    .setPositiveButton("关闭", (d, w) -> vv.stopPlayback())
                    .setOnDismissListener(d -> vv.stopPlayback()).show();
            vv.start();
        } catch (Exception e) {
            android.widget.Toast.makeText(this, "播放失败: " + e.getMessage(), 0).show();
        }
    }

    void detailBody(LinearLayout linearLayout, final byte[] bArr, String str, String str2) {
        if (this.detail != null) {
            String ct0 = str == null ? "" : str.toLowerCase(Locale.ROOT);
            boolean streaming = ct0.contains("event-stream") || ct0.startsWith("application/grpc") || "WebSocket".equals(this.detail.protocol) || !"完成".equals(this.detail.state);
            if (streaming) {
                LinearLayout srow = this.ui.row(this);
                String kind = ct0.contains("event-stream") ? "SSE" : ct0.startsWith("application/grpc") ? "gRPC" : "WebSocket".equals(this.detail.protocol) ? "WebSocket" : "流式";
                long dur = this.detail.durationMs();
                TextView st = this.ui.tv(this, kind + " · " + ("完成".equals(this.detail.state) ? "已结束" : this.detail.state) + " · " + Query.humanSize(bArr.length) + (dur > 0 ? " · " + dur + "ms" : ""), 13.0f, this.ui.accentText, true);
                srow.addView(st);
                Space ssp = new Space(this); ssp.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1.0f)); srow.addView(ssp);
                TextView pauseChip = this.ui.chipView(this, this.streamPaused ? "继续刷新" : "暂停刷新", this.streamPaused);
                pauseChip.setOnClickListener(v -> { this.streamPaused = !this.streamPaused; this.detailFingerprint = ""; renderDetail(); });
                srow.addView(pauseChip);
                linearLayout.addView(srow);
            }
        }
        boolean z;
        String str3;
        String str4;
        int i;
        CharSequence charSequence;
        String str5;
        char c;
        int i2;
        float f;
        float f2;
        boolean contains;
        String str6;
        String str7;
        String str8;
        BitmapFactory.Options options = null;
        String str9;
        char c2;
        int i3;
        float f3;
        Bitmap bitmap = null;
        TextView tv = null;
        if (bArr.length == 0) {
            TextView tv2 = this.ui.tv(this, "无任何数据", 13.5f, this.ui.sub, false);
            tv2.setGravity(17);
            tv2.setPadding(0, this.ui.dp(this, 40.0f), 0, 0);
            linearLayout.addView(tv2);
            return;
        }
        String mediaCt = str == null ? "" : str.toLowerCase(Locale.ROOT);
        String mediaUrl = str2 == null ? "" : str2.toLowerCase(Locale.ROOT);
        if (mediaCt.startsWith("video/") || mediaCt.startsWith("audio/")
                || mediaUrl.contains(".mp4") || mediaUrl.contains(".webm")
                || mediaUrl.contains(".mp3") || mediaUrl.contains(".wav")) {
            TextView playBtn = this.ui.tv(this, "▶ 播放媒体（" + Query.humanSize(bArr.length) + "）", 15.0f, this.ui.accentText, true);
            playBtn.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f));
            playBtn.setOnClickListener(v -> playMedia(bArr, mediaCt));
            linearLayout.addView(playBtn);
        }
        LinearLayout row = this.ui.row(this);
        final String lowerCase = str == null ? "" : str.toLowerCase(Locale.ROOT);
        String lowerCase2 = str2 == null ? "" : str2.toLowerCase(Locale.ROOT);
        int indexOf = lowerCase2.indexOf(63);
        if (indexOf >= 0) {
            lowerCase2 = lowerCase2.substring(0, indexOf);
        }
        String str10 = lowerCase2;
        boolean isBinary = isBinary(bArr);
        String bodyText = isBinary ? "[二进制数据 " + bArr.length + " 字节，切换 Hex 查看]" : (bArr.length > 524288 && !this.bodyExpanded ? bodyTextHead(bArr, str, 131072) : bodyText(bArr, str));
        Bitmap bitmap2 = null;
        if (isBinary || (bArr.length > 524288 && !this.bodyExpanded)) {
            z = false;
            str3 = null;
        } else {
            String prettyJson = lowerCase.contains("event-stream") ? Query.sseEvents(bodyText) : Query.prettyJson(bodyText);
            if (prettyJson != null) {
                str3 = prettyJson;
                z = false;
            } else if (lowerCase.contains("css") || lowerCase.contains("javascript")) {
                String prettyCss = Query.prettyCss(bodyText);
                z = prettyCss != null;
                str3 = prettyCss;
            } else if (bodyText.trim().startsWith("<")) {
                String prettyXml = Query.prettyXml(bodyText);
                if (prettyXml == null) prettyXml = Query.prettyHtml(bodyText);
                z = prettyXml != null;
                str3 = prettyXml;
            } else {
                str3 = null;
                z = false;
            }
        }
        if (bArr.length <= 524288 || this.bodyExpanded) {
            str4 = str3;
            i = 524288;
            charSequence = "html";
        } else {
            Ui ui = this.ui;
            String str11 = "Body 较大（" + Query.humanSize(bArr.length) + "），先显示前 30K 字符，展开上限 400K。";
            int i4 = this.ui.warnText;
            str4 = str3;
            i = PKIFailureInfo.signerNotTrusted;
            charSequence = "html";
            TextView tv3 = ui.tv(this, str11, 12.5f, i4, false);
            tv3.setPadding(0, this.ui.dp(this, 4.0f), 0, this.ui.dp(this, 4.0f));
            linearLayout.addView(tv3);
        }
        String str12 = "XML";
        final String str13 = str4;
        if (str13 != null) {
            if (!z) {
                str12 = lowerCase.contains("event-stream") ? "SSE" : "JSON";
            } else if (lowerCase.contains("css") || str10.endsWith(".css")) {
                str12 = "CSS";
            } else if (lowerCase.contains("javascript") || str10.endsWith(".js")) {
                str12 = "JS";
            } else if (lowerCase.contains(charSequence) || str10.endsWith(".html") || str10.endsWith(".htm")) {
                str12 = "HTML";
            }
        } else if (lowerCase.contains("css") || str10.endsWith(".css")) {
            str12 = "CSS";
        } else if (lowerCase.contains("javascript") || str10.endsWith(".js")) {
            str12 = "JS";
        } else if (lowerCase.contains(charSequence) || str10.endsWith(".html")) {
            str12 = "HTML";
        } else if (lowerCase.contains("json") || str10.endsWith(".json")) {
            str12 = "JSON";
        } else if (!lowerCase.contains("xml") && !str10.endsWith(".xml")) {
            str12 = isBinary(bArr) ? "摘要" : "文本";
        }
        String sniffed = this.detail.typeKind();
        if (("JS".equals(str12) || "CSS".equals(str12)) && ("json".equals(sniffed) || "html".equals(sniffed) || "xml".equals(sniffed))) str12 = sniffed.toUpperCase(java.util.Locale.ROOT);
        TextView chipView = this.ui.chipView(this, str12, !this.bodyHex && !this.bodyRaw);
        chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda62
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m37lambda$detailBody$228$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView);
        TextView chipView2 = this.ui.chipView(this, "Hex", this.bodyHex);
        chipView2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda63
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m38lambda$detailBody$229$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView2);
        TextView chipRaw = this.ui.chipView(this, "Raw", this.bodyRaw);
        chipRaw.setOnClickListener(view -> { this.bodyRaw = !this.bodyRaw; if (this.bodyRaw) this.bodyHex = false; renderDetail(); });
        row.addView(chipRaw);
        final boolean isBinary2 = isBinary(bArr);
        TextView chipView3 = this.ui.chipView(this, isBinary2 ? "复制 Base64" : "复制", false);
        final String str14 = bodyText;
        chipView3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda64
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m39lambda$detailBody$230$comyuezyucaptureMainActivity(isBinary2, bArr, str13, str14, view);
            }
        });
        row.addView(chipView3);
        row.addView(iconBtn("download", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda65
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m40lambda$detailBody$231$comyuezyucaptureMainActivity(lowerCase, isBinary2, bArr);
            }
        }));
        final String cap7644bodyText = bodyText;
        row.addView(iconBtn("search", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda66
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m42lambda$detailBody$233$comyuezyucaptureMainActivity(bodyText(bArr, lowerCase));
            }
        }));
        TextView tv4 = this.ui.tv(this, Query.humanSize(bArr.length), 12.0f, this.ui.sub, false);
        tv4.setSingleLine(true);
        tv4.setPadding(this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 8.0f), 0);
        if (!isBinary2) row.addView(tv4);
        int i5 = 200000;
        if (bArr.length > 200000 && !this.bodyExpanded) {
            TextView chipView4 = this.ui.chipView(this, "展开全部", false);
            chipView4.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda67
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m43lambda$detailBody$234$comyuezyucaptureMainActivity(view);
                }
            });
            row.addView(chipView4);
        }
        linearLayout.addView(row);
        float f4 = 6.0f;
        if (this.bodyHex) {
            str5 = bodyText;
            c = 1;
            i2 = 30000;
            f = 6.0f;
        } else if (lowerCase.startsWith("image/") || str10.matches(".*\\.(png|jpe?g|gif|webp|bmp|avif)$")) {
            try {
                options = new BitmapFactory.Options();
                char c3 = 1;
                try {
                    options.inJustDecodeBounds = true;
                    BitmapFactory.decodeByteArray(bArr, 0, bArr.length, options);
                    BitmapFactory.Options options2 = new BitmapFactory.Options();
                    int i6 = 1;
                    while (true) {
                        if (options.outWidth / i6 > 2048) {
                            str9 = bodyText;
                            c2 = 1;
                            i3 = i5;
                            f3 = f4;
                        } else {
                            if (options.outHeight / i6 <= 2048) {
                                break;
                            }
                            str9 = bodyText;
                            c2 = 1;
                            i3 = i5;
                            f3 = f4;
                        }
                        i6 *= 2;
                        f4 = f3;
                        c3 = c2;
                        i5 = i3;
                        bodyText = str9;
                    }
                    options2.inSampleSize = i6;
                    if (options.outWidth > 0 && options.outHeight > 0) {
                        bitmap2 = BitmapFactory.decodeByteArray(bArr, 0, bArr.length, options2);
                    }
                    bitmap = bitmap2;
                } catch (Exception e) {
                    c = c3;
                    str5 = bodyText;
                }
            } catch (Exception e2) {
                str5 = bodyText;
                c = 1;
            }
            if (bitmap != null) {
                str5 = bodyText;
                i2 = i5;
                try {
                    tv = this.ui.tv(this, "图片 " + options.outWidth + " × " + options.outHeight + " · " + Query.humanSize(bArr.length), 12.5f, this.ui.sub, false);
                    f = 6.0f;
                } catch (Exception e3) {
                    f = 6.0f;
                }
                try {
                    tv.setPadding(0, this.ui.dp(this, 6.0f), 0, this.ui.dp(this, 6.0f));
                    linearLayout.addView(tv);
                    ImageView imageView = new ImageView(this);
                    imageView.setImageBitmap(bitmap);
                    c = 1;
                    try {
                        imageView.setAdjustViewBounds(true);
                        imageView.setScaleType(ImageView.ScaleType.FIT_CENTER);
                        int min = Math.min(this.ui.dp(this, 360.0f), getResources().getDisplayMetrics().widthPixels - this.ui.dp(this, 32.0f));
                        imageView.setMaxWidth(min);
                        imageView.setMaxHeight(this.ui.dp(this, 360.0f));
                        LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(min, -2);
                        layoutParams.gravity = 1;
                        imageView.setLayoutParams(layoutParams);
                        linearLayout.addView(imageView);
                        return;
                    } catch (Exception e4) {
                    }
                } catch (Exception e5) {
                    c = 1;
                    if (!this.bodyHex) {
                    }
                    contains = lowerCase.trim().startsWith("application/grpc");
                    int i7 = PKIFailureInfo.notAuthorized;
                    if (contains) {
                    }
                    if (!this.bodyHex) {
                    }
                }
            } else {
                str5 = bodyText;
                c = 1;
                i2 = i5;
                f = f4;
            }
        } else {
            str5 = bodyText;
            c = 1;
            i2 = 30000;
            f = 6.0f;
        }
        if (!this.bodyHex) {
            f2 = f;
        } else if (isBinary2 || lowerCase.contains("svg") || str10.endsWith(".svg")) {
            if (lowerCase.contains("svg") || str10.endsWith(".svg")) {
                str8 = "SVG 矢量图（下方为 XML 源码）";
            } else if (lowerCase.startsWith("font/") || lowerCase.contains("woff") || str10.matches(".*\\.(woff2?|ttf|otf)$")) {
                str8 = "字体文件";
            } else if (lowerCase.contains("wasm") || str10.endsWith(".wasm")) {
                str8 = "WebAssembly 模块";
            } else if (lowerCase.startsWith("video/") || str10.matches(".*\\.(mp4|webm|mov)$")) {
                str8 = "视频文件";
            } else if (lowerCase.startsWith("audio/") || str10.matches(".*\\.(mp3|wav|ogg|m4a)$")) {
                str8 = "音频文件";
            } else {
                str8 = (lowerCase.contains("zip") || lowerCase.contains("gzip") || str10.matches(".*\\.(zip|gz|tar|7z|rar)$")) ? "压缩包" : "二进制数据";
            }
            f2 = f;
            TextView tv5 = this.ui.tv(this, str8 + " · " + Query.humanSize(bArr.length) + "，可切 Hex 或复制 Base64。", 12.5f, this.ui.warnText, false);
            tv5.setPadding(0, this.ui.dp(this, f2), 0, this.ui.dp(this, f2));
            linearLayout.addView(tv5);
        } else {
            f2 = f;
        }
        contains = lowerCase.trim().startsWith("application/grpc");
        int i72 = PKIFailureInfo.notAuthorized;
        if (!contains || this.bodyHex) {
            if (this.bodyHex) {
                if (this.bodyExpanded) {
                    i72 = i;
                }
                if (bArr.length > i72) {
                    TextView tv6 = this.ui.tv(this, "Hex 先显示前 " + Query.humanSize(i72) + "，共 " + Query.humanSize(bArr.length) + (this.bodyExpanded ? "（已展开上限）" : "，点上方「展开全部」看更多"), 12.5f, this.ui.warnText, false);
                    tv6.setPadding(0, this.ui.dp(this, f2), 0, this.ui.dp(this, f2));
                    linearLayout.addView(tv6);
                }
                linearLayout.addView(monoText(Query.hexDump(bArr, i72)));
                return;
            }
            if (this.bodyRaw) {
                int cap17 = this.bodyExpanded ? 400000 : i2;
                String raw17 = str5.length() <= cap17 ? str5 : str5.substring(0, cap17) + "\n...（过长已截断，点上方「展开全部」或复制得全文）";
                linearLayout.addView(monoText(raw17));
                return;
            }
            if (str13 != null) {
                int cap15 = this.bodyExpanded ? 400000 : i2;
                String str15 = str13.length() <= cap15 ? str13 : str13.substring(0, cap15) + "\n...（过长已截断，点上方「展开全部」）";
                TextView chipView5 = this.ui.chipView(this, this.bodyFold ? "▸ 展开" : "▾ 折叠", this.bodyFold);
                chipView5.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda68
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view) {
                        MainActivity.this.m44lambda$detailBody$235$comyuezyucaptureMainActivity(view);
                    }
                });
                linearLayout.addView(chipView5);
                String foldLines = foldLines(str15);
                linearLayout.addView((z || !this.state.store.settings.codeColor) ? monoCode(foldLines) : monoJson(foldLines));
                return;
            }
            if (!lowerCase.contains("x-www-form-urlencoded")) {
                str6 = str5;
            } else {
                ArrayList arrayList = new ArrayList();
                str6 = str5;
                for (String str16 : str6.split("&")) {
                    int indexOf2 = str16.indexOf(61);
                    if (indexOf2 > 0) {
                        arrayList.add(new String[]{Export.urlDecode(str16.substring(0, indexOf2)), Export.urlDecode(str16.substring(indexOf2 + 1))});
                    }
                }
                if (!arrayList.isEmpty()) {
                    detailKvTable(linearLayout, "表单参数", arrayList);
                    return;
                }
            }
            int cap17b = this.bodyExpanded ? 400000 : i2;
            String str17 = str6.length() <= cap17b ? str6 : str6.substring(0, cap17b) + "\n...（过长已截断，点上方「展开全部」或复制得全文）";
            linearLayout.addView(isBinary2 ? monoText(str17) : monoCode(str17));
            return;
        }
        if (bArr.length < 5) {
            str7 = "";
        } else {
            str7 = "帧头：压缩标志=" + (bArr[0] & 255) + "，消息长度=" + (((bArr[c] & 255) << 24) | ((bArr[2] & 255) << 16) | ((bArr[3] & 255) << 8) | (255 & bArr[4])) + " 字节（共 " + bArr.length + " 字节）。";
        }
        TextView tv7 = this.ui.tv(this, "gRPC (protobuf)：" + str7 + "下方为通用 wire 解码（无 schema，字段号/类型/值）+ Hex。reflection 命名解码未做。", 12.5f, this.ui.warnText, false);
        tv7.setPadding(0, this.ui.dp(this, f2), 0, this.ui.dp(this, 8.0f));
        linearLayout.addView(tv7);
        String decode = Proto.decode(bArr, PKIFailureInfo.notAuthorized);
        if (!decode.isEmpty()) {
            linearLayout.addView(monoText(decode));
        }
        linearLayout.addView(monoText(Query.hexDump(bArr, this.bodyExpanded ? i : 65536)));
    }

    /* renamed from: lambda$detailBody$228$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m37lambda$detailBody$228$comyuezyucaptureMainActivity(View view) {
        this.bodyHex = false;
        this.bodyRaw = false;
        renderDetail();
    }

    /* renamed from: lambda$detailBody$229$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m38lambda$detailBody$229$comyuezyucaptureMainActivity(View view) {
        this.bodyHex = true;
        this.bodyRaw = false;
        renderDetail();
    }

    /* renamed from: lambda$detailBody$230$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m39lambda$detailBody$230$comyuezyucaptureMainActivity(boolean z, byte[] bArr, String str, String str2, View view) {
        if (z) {
            str = Base64.encodeToString(bArr, 2);
        } else if (str == null) {
            str = bodyText(bArr);
        }
        copy("body", str);
    }

    /* renamed from: lambda$detailBody$231$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m40lambda$detailBody$231$comyuezyucaptureMainActivity(String str, boolean z, byte[] bArr) {
        String str2;
        if (str.contains("png")) {
            str2 = ".png";
        } else if (str.contains("jpeg")) {
            str2 = ".jpg";
        } else if (str.contains("gif")) {
            str2 = ".gif";
        } else if (str.contains("json")) {
            str2 = ".json";
        } else if (str.contains("xml")) {
            str2 = ".xml";
        } else if (str.contains("html")) {
            str2 = ".html";
        } else if (str.contains("css")) {
            str2 = ".css";
        } else if (str.contains("javascript")) {
            str2 = ".js";
        } else {
            str2 = str.contains("zip") ? ".zip" : z ? ".bin" : ".txt";
        }
        saveBytesFile("yucapture-body" + str2, bArr);
    }

    /* renamed from: lambda$detailBody$233$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m42lambda$detailBody$233$comyuezyucaptureMainActivity(final String str) {
        inputDialog("搜索响应体", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda59
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m41lambda$detailBody$232$comyuezyucaptureMainActivity(str, (String) obj);
            }
        });
    }

    /* renamed from: lambda$detailBody$232$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m41lambda$detailBody$232$comyuezyucaptureMainActivity(String str, String str2) {
        String trim = str2.trim();
        if (trim.isEmpty()) {
            return;
        }
        int i = 0;
        int i2 = 0;
        while (true) {
            int indexOf = str.toLowerCase(Locale.ROOT).indexOf(trim.toLowerCase(Locale.ROOT), i);
            if (indexOf < 0) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("找到 " + i2 + " 处「" + trim + "」");
                return;
            } else {
                i2++;
                i = indexOf + trim.length();
            }
        }
    }

    /* renamed from: lambda$detailBody$234$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m43lambda$detailBody$234$comyuezyucaptureMainActivity(View view) {
        this.bodyExpanded = true;
        renderDetail();
    }

    /* renamed from: lambda$detailBody$235$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m44lambda$detailBody$235$comyuezyucaptureMainActivity(View view) {
        this.bodyFold = !this.bodyFold;
        renderDetail();
    }

    LinearLayout pageScaffold(String str, String str2) {
        if (this.currentScaffoldScroll != null && this.scaffoldPage != null) {
            this.pageScrollY.put(this.scaffoldPage, Integer.valueOf(this.currentScaffoldScroll.getScrollY()));
        }
        this.pageBox.removeAllViews();
        LinearLayout linearLayout = topBar(str, null);
        this.scaffoldBar = linearLayout;
        linearLayout.addView(iconBtn("back", this.ui.text, this::goBack));
        addTitle(linearLayout, str, str2);
        this.pageBox.addView(linearLayout);
        LinearLayout col = this.ui.col(this);
        col.setPadding(0, 0, 0, this.ui.dp(this, 24.0f));
        final ScrollView scroll = scroll(col);
        this.currentScaffoldScroll = scroll;
        this.scaffoldPage = this.page;
        this.pageBox.addView(scroll);
        final Integer num = this.pageScrollY.get(this.page);
        if (num != null && num.intValue() > 0) {
            scroll.getViewTreeObserver().addOnGlobalLayoutListener(new ViewTreeObserver.OnGlobalLayoutListener() { // from class: com.yuez.yucapture.MainActivity.5
                @Override // android.view.ViewTreeObserver.OnGlobalLayoutListener
                public void onGlobalLayout() {
                    scroll.getViewTreeObserver().removeOnGlobalLayoutListener(this);
                    scroll.scrollTo(0, num.intValue());
                }
            });
        }
        return col;
    }

    /* renamed from: lambda$new$236$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m77lambda$new$236$comyuezyucaptureMainActivity() {
        this.state.saveSettings();
    }

    TextWatcher draftWatcher(final Consumer<String> consumer) {
        return new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.6
            @Override // android.text.TextWatcher
            public void beforeTextChanged(CharSequence charSequence, int i, int i2, int i3) {
            }

            @Override // android.text.TextWatcher
            public void onTextChanged(CharSequence charSequence, int i, int i2, int i3) {
            }

            @Override // android.text.TextWatcher
            public void afterTextChanged(Editable editable) {
                consumer.accept(editable.toString());
            }
        };
    }

    /* renamed from: lambda$postAlive$237$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m186lambda$postAlive$237$comyuezyucaptureMainActivity(Runnable runnable) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        runnable.run();
    }

    void postAlive(final Runnable runnable) {
        this.handler.post(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda233
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m186lambda$postAlive$237$comyuezyucaptureMainActivity(runnable);
            }
        });
    }

    void postIfPage(final String str, final Runnable runnable) {
        this.handler.post(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda500
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m187lambda$postIfPage$238$comyuezyucaptureMainActivity(str, runnable);
            }
        });
    }

    /* renamed from: lambda$postIfPage$238$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m187lambda$postIfPage$238$comyuezyucaptureMainActivity(String str, Runnable runnable) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (str == null || str.equals(this.page)) {
            runnable.run();
        }
    }

    void gotoPage(String str) {
        if (this.page.equals("home")) {
            saveHomeScroll();
        }
        if (!str.equals(this.page)) {
            if (this.pageStack.contains(str)) {
                while (!this.pageStack.isEmpty() && !this.pageStack.peek().equals(str)) {
                    this.pageStack.pop();
                }
                if (!this.pageStack.isEmpty()) {
                    this.pageStack.pop();
                }
            } else {
                this.pageStack.push(this.page);
            }
        }
        this.pageScrollY.remove(str);
        renderPage(str);
    }

    /* renamed from: com.yuez.yucapture.MainActivity$7, reason: invalid class name */
    class AnonymousClass7 extends BroadcastReceiver {
        AnonymousClass7() {
        }

        @Override // android.content.BroadcastReceiver
        public void onReceive(Context context, Intent intent) {
            if (MainActivity.PIP_TOGGLE.equals(intent.getAction())) {
                MainActivity.this.toggleCapture();
                MainActivity.this.handler.postDelayed(new Runnable() { // from class: com.yuez.yucapture.MainActivity$7$$ExternalSyntheticLambda0
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.AnonymousClass7.this.m578lambda$onReceive$0$comyuezyucaptureMainActivity$7();
                    }
                }, 600L);
            } else if (MainActivity.PIP_CLEAR.equals(intent.getAction())) {
                MainActivity.this.state.store.clear();
                MainActivity.this.updatePipList();
            }
        }

        /* renamed from: lambda$onReceive$0$com-yuez-yucapture-MainActivity$7, reason: not valid java name */
        /* synthetic */ void m578lambda$onReceive$0$comyuezyucaptureMainActivity$7() {
            MainActivity.this.updatePipParams();
            MainActivity.this.updatePipList();
        }
    }

    void registerPipReceiver() {
        this.pipReceiver = new AnonymousClass7();
        IntentFilter intentFilter = new IntentFilter();
        intentFilter.addAction(PIP_TOGGLE);
        intentFilter.addAction(PIP_CLEAR);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(this.pipReceiver, intentFilter, 4);
        } else {
            registerReceiver(this.pipReceiver, intentFilter, getPackageName() + ".permission.PIP", null);
        }
    }

    PictureInPictureParams pipParams() {
        ArrayList arrayList = new ArrayList();
        try {
            // 图标随状态真切换：抓包中=暂停图标，已停止=开始图标（文字同步）
            int identifier = this.state.capturing ? R.drawable.ic_media_pause : R.drawable.ic_media_play;
            int identifier2 = getResources().getIdentifier("pip_clear", "drawable", getPackageName());
            if (identifier2 == 0) {
                identifier2 = R.drawable.ic_menu_delete;
            }
            arrayList.add(new RemoteAction(Icon.createWithResource(this, identifier), this.state.capturing ? "暂停" : "开始", this.state.capturing ? "暂停抓包" : "开始抓包", PendingIntent.getBroadcast(this, 1, new Intent(PIP_TOGGLE).setPackage(getPackageName()), 201326592)));
            arrayList.add(new RemoteAction(Icon.createWithResource(this, identifier2), "清除", "清除记录", PendingIntent.getBroadcast(this, 2, new Intent(PIP_CLEAR).setPackage(getPackageName()), 201326592)));
        } catch (Exception e) {
        }
        return new PictureInPictureParams.Builder().setAspectRatio(new Rational(111, 197)).setActions(arrayList).build();
    }

    void updatePipParams() {
        if (this.inPip) {
            try {
                setPictureInPictureParams(pipParams());
            } catch (Exception e) {
            }
        }
    }

    @Override // android.app.Activity
    protected void onUserLeaveHint() {
        super.onUserLeaveHint();
        if (this.state != null && this.state.capturing && this.state.store.settings.pipOn) {
            try {
                enterPictureInPictureMode(pipParams());
            } catch (Exception e) {
            }
        }
    }

    @Override // android.app.Activity
    public void onPictureInPictureModeChanged(boolean z, Configuration configuration) {
        super.onPictureInPictureModeChanged(z, configuration);
        this.inPip = z;
        if (!z) {
            if (this.pipView != null) {
                this.root.removeView(this.pipView);
                this.pipView = null;
                this.pipList = null;
                this.pipAdapter = null;
            }
            this.pageBox.setVisibility(0);
            refreshCurrentPage();
            return;
        }
        renderPip();
    }

    void renderPip() {
        this.pageBox.setVisibility(8);
        if (this.pipView != null) {
            this.root.removeView(this.pipView);
        }
        FrameLayout frameLayout = new FrameLayout(this);
        frameLayout.setBackgroundColor(-13948117);
        this.pipItems.clear();
        this.pipList = new ListView(this);
        this.pipList.setVerticalScrollBarEnabled(false);
        this.pipList.setDivider(new ColorDrawable(-12961222));
        this.pipList.setDividerHeight(Math.max(1, this.ui.dp(this, 0.5f)));
        this.pipList.setBackgroundColor(-13948117);
        this.pipList.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 2.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 2.0f));
        this.pipList.setClipToPadding(false);
        this.pipAdapter = new BaseAdapter() { // from class: com.yuez.yucapture.MainActivity.8
            @Override // android.widget.Adapter
            public int getCount() {
                return MainActivity.this.pipItems.size();
            }

            @Override // android.widget.Adapter
            public Object getItem(int i) {
                return MainActivity.this.pipItems.get(i);
            }

            @Override // android.widget.Adapter
            public long getItemId(int i) {
                return i;
            }

            @Override // android.widget.Adapter
            public View getView(int i, View view, ViewGroup viewGroup) {
                TextView textView = view instanceof TextView ? (TextView) view : new TextView(MainActivity.this);
                textView.setText(MainActivity.this.pipItems.get(i));
                textView.setTextColor(-2565928);
                textView.setTextSize(7.5f);
                textView.setSingleLine(true);
                textView.setEllipsize(TextUtils.TruncateAt.END);
                textView.setPadding(MainActivity.this.ui.dp(MainActivity.this, 2.0f), MainActivity.this.ui.dp(MainActivity.this, 3.0f), MainActivity.this.ui.dp(MainActivity.this, 2.0f), MainActivity.this.ui.dp(MainActivity.this, 3.0f));
                return textView;
            }
        };
        this.pipList.setAdapter((ListAdapter) this.pipAdapter);
        frameLayout.addView(this.pipList, new FrameLayout.LayoutParams(-1, -1));
        this.pipEmpty = new TextView(this);
        this.pipEmpty.setTextColor(-7368817);
        this.pipEmpty.setTextSize(11.0f);
        this.pipEmpty.setGravity(17);
        frameLayout.addView(this.pipEmpty, new FrameLayout.LayoutParams(-1, -1, 17));
        this.pipView = frameLayout;
        this.root.addView(frameLayout, new FrameLayout.LayoutParams(-1, -1));
        updatePipList();
        updatePipParams();
    }

    void updatePipList() {
        ArrayList arrayList;
        String str;
        if (!this.inPip || this.pipAdapter == null) {
            return;
        }
        synchronized (this.state.store.records) {
            arrayList = new ArrayList(this.state.store.records);
        }
        this.pipItems.clear();
        for (Record record : (java.util.List<Record>) arrayList.subList(Math.max(0, arrayList.size() - 30), arrayList.size())) {
            if (record.url == null || record.url.isEmpty()) {
                str = (record.scheme == null ? "https" : record.scheme) + "://" + record.host;
            } else {
                str = record.url;
            }
            this.pipItems.add(str);
        }
        this.pipAdapter.notifyDataSetChanged();
        boolean isEmpty = this.pipItems.isEmpty();
        this.pipEmpty.setVisibility(isEmpty ? 0 : 8);
        this.pipEmpty.setText(!this.state.capturing ? "已停止" : this.state.store.recordPaused ? "已暂停记录" : "记录中...");
        if (this.pipCapturingShown != this.state.capturing) {
            this.pipCapturingShown = this.state.capturing;
            updatePipParams();
        }
        this.pipList.setVisibility(isEmpty ? 8 : 0);
        if (!isEmpty) {
            this.pipList.post(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda519
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m569lambda$updatePipList$239$comyuezyucaptureMainActivity();
                }
            });
        }
    }

    /* renamed from: lambda$updatePipList$239$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m569lambda$updatePipList$239$comyuezyucaptureMainActivity() {
        this.pipList.setSelection(this.pipItems.size() - 1);
    }

    void goBack() {
        if (this.page.equals("codeGen")) {
            if (this.detail != null) { this.page = "detail"; renderDetail(); }
            else { this.page = "home"; renderHome(true); }
            return;
        }
        if (this.page.equals("ruleEdit")) {
            if (this.ruleEditTarget != null) this.ruleEditTarget.enabled = this.ruleEditOriginalEnabled;
            this.ruleEditTarget = null;
            renderPage("rules".equals(this.ruleEditOrigin) ? "rules" : "home");
            return;
        }
        if (this.page.equals("api") && this.apiDetail) {
            this.apiDetail = false;
            this.apiComposerOpen = false;
            renderApi();
            return;
        }
        if (this.page.equals("home") && this.searchOpen) {
            this.searchOpen = false;
            this.filter.text = "";
            renderHome(true);
        } else if (this.page.equals("home") && this.historyRecords != null) {
            this.historyRecords = null;
            this.historySessionId = 0L;
            renderHome(true);
        } else if (!this.pageStack.isEmpty()) {
            renderPage(this.pageStack.pop());
        } else if (!this.page.equals("home")) {
            this.page = "home";
            renderHome(true);
        }
    }

    @Override public void onBackPressed() {
        if (this.page.equals("ruleEdit")) {
            if (this.ruleEditTarget != null) this.ruleEditTarget.enabled = this.ruleEditOriginalEnabled;
            this.ruleEditTarget = null;
            renderPage("rules".equals(this.ruleEditOrigin) ? "rules" : "home");
            return;
        }
        if (this.page.equals("api") && this.apiDetail) {
            this.apiDetail = false;
            this.apiComposerOpen = false;
            renderApi();
            return;
        }
        if (this.page.equals("home") && this.searchOpen) {
            this.searchOpen = false;
            this.filter.text = "";
            renderHome(true);
            return;
        }
        if (this.page.equals("home") && this.historyRecords != null) {
            this.historyRecords = null;
            this.historySessionId = 0L;
            renderHome(true);
            return;
        }
        if (!this.pageStack.isEmpty()) {
            renderPage(this.pageStack.pop());
            return;
        }
        if (this.page.equals("home")) {
            if (this.state != null && this.state.capturing && this.state.store.settings.pipOn) {
                try {
                    enterPictureInPictureMode(pipParams());
                    return;
                } catch (Exception e) {
                    super.onBackPressed();
                    return;
                }
            }
            super.onBackPressed();
            return;
        }
        this.page = "home";
        renderHome(true);
    }

    int pruneHistory() {
        int i = this.state.store.settings.historyCacheDays;
        int i2 = 0;
        if (i <= 0) {
            return 0;
        }
        long currentTimeMillis = System.currentTimeMillis() - (i * 86400000);
        for (Store.SessionInfo sessionInfo : this.state.store.listSessions(this.state.historyDir)) {
            if (!sessionInfo.starred && sessionInfo.id < currentTimeMillis) {
                this.state.store.deleteSession(this.state.historyDir, sessionInfo.id);
                i2++;
            }
        }
        return i2;
    }

    void renderHistoryCache() {
        LinearLayout pageScaffold = pageScaffold("缓存设置", "");
        TextView tv = this.ui.tv(this, "缓存时间", 14.0f, this.ui.sub, false);
        tv.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
        pageScaffold.addView(tv);
        int[] iArr = {3, 7, 30, 0};
        String[] strArr = {"3天", "7天", "30天", "永远"};
        for (int i = 0; i < 4; i++) {
            int i2 = iArr[i];
            LinearLayout row = this.ui.row(this);
            row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f));
            TextView tv2 = this.ui.tv(this, strArr[i], 15.5f, this.ui.text, false);
            tv2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            row.addView(tv2);
            if (this.state.store.settings.historyCacheDays == i2) {
                row.addView(new IconView(this, "check-plain", this.ui.accent, 20.0f));
            }
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda303
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m412lambda$renderHistoryCache$240$comyuezyucaptureMainActivity(i2, view);
                }
            });
            pageScaffold.addView(row);
        }
        TextView tv3 = this.ui.tv(this, "* 历史数据在本机保存超过所选时间后自动删除（收藏的会话不删）。", 13.0f, this.ui.sub, false);
        tv3.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), 0);
        pageScaffold.addView(tv3);
    }

    /* renamed from: lambda$renderHistoryCache$240$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m412lambda$renderHistoryCache$240$comyuezyucaptureMainActivity(int i, View view) {
        this.state.store.settings.historyCacheDays = i;
        this.state.saveSettings();
        int pruneHistory = pruneHistory();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(pruneHistory > 0 ? "已清理 " + pruneHistory + " 个过期历史会话" : "缓存时间已保存");
        renderHistoryCache();
    }

    void renderHistory() {
        pruneHistory();
        LinearLayout pageScaffold = pageScaffold("历史记录", this.state.store.listSessions(this.state.historyDir).size() + " 个会话");
        this.scaffoldBar.addView(iconBtn("compare", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda478
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.compareDialog();
            }
        }));
        this.scaffoldBar.addView(iconBtn("history", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda479
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m393lambda$renderHistory$241$comyuezyucaptureMainActivity();
            }
        }));
        this.scaffoldBar.addView(iconBtn("trash", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda480
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m395lambda$renderHistory$243$comyuezyucaptureMainActivity();
            }
        }));
        LinearLayout row = this.ui.row(this);
        final TextView tv = this.ui.tv(this, "调试", 15.0f, this.ui.text, true);
        final TextView tv2 = this.ui.tv(this, "接口", 15.0f, this.ui.sub, false);
        TextView[] textViewArr = {tv, tv2};
        for (int i = 0; i < 2; i++) {
            TextView textView = textViewArr[i];
            textView.setGravity(17);
            textView.setPadding(0, this.ui.dp(this, 9.0f), 0, this.ui.dp(this, 9.0f));
            textView.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            textView.setClickable(true);
            row.addView(textView);
        }
        pageScaffold.addView(row);
        LinearLayout row2 = this.ui.row(this);
        final View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(0, this.ui.dp(this, 2.5f), 1.0f));
        view.setBackgroundColor(this.ui.accent);
        final View view2 = new View(this);
        view2.setLayoutParams(new LinearLayout.LayoutParams(0, this.ui.dp(this, 2.5f), 1.0f));
        view2.setBackgroundColor(0);
        row2.addView(view);
        row2.addView(view2);
        pageScaffold.addView(row2);
        final LinearLayout col = this.ui.col(this);
        pageScaffold.addView(col);
        final int[] iArr = {0};
        final Runnable runnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda481
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m407lambda$renderHistory$255$comyuezyucaptureMainActivity(iArr, col, tv, tv2, view, view2);
            }
        };
        final Runnable runnable2 = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda482
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m411lambda$renderHistory$260$comyuezyucaptureMainActivity(iArr, col, tv2, tv, view2, view);
            }
        };
        tv.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda483
            @Override // android.view.View.OnClickListener
            public final void onClick(View view3) {
                runnable.run();
            }
        });
        tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda484
            @Override // android.view.View.OnClickListener
            public final void onClick(View view3) {
                runnable2.run();
            }
        });
        runnable.run();
    }

    /* renamed from: lambda$renderHistory$241$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m393lambda$renderHistory$241$comyuezyucaptureMainActivity() {
        gotoPage("historyCache");
    }

    /* renamed from: lambda$renderHistory$243$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m395lambda$renderHistory$243$comyuezyucaptureMainActivity() {
        confirm("清空历史", "删除全部未星标历史会话？星标与当前抓包会话保留，收藏不受影响。", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda609
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m394lambda$renderHistory$242$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderHistory$242$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m394lambda$renderHistory$242$comyuezyucaptureMainActivity() {
        for (Store.SessionInfo sessionInfo : this.state.store.listSessions(this.state.historyDir)) {
            if (!sessionInfo.starred && sessionInfo.id != this.state.store.currentSessionId) {
                this.state.store.deleteSession(this.state.historyDir, sessionInfo.id);
            }
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已清空未星标的历史会话");
        renderHistory();
    }

    /* renamed from: lambda$renderHistory$255$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m407lambda$renderHistory$255$comyuezyucaptureMainActivity(final int[] iArr, LinearLayout linearLayout, TextView textView, TextView textView2, View view, View view2) {
        StringBuilder sb;
        String sb2;
        int i = 0;
        iArr[0] = iArr[0] + 1;
        linearLayout.removeAllViews();
        textView.setTextColor(this.ui.text);
        textView2.setTextColor(this.ui.sub);
        view.setBackgroundColor(this.ui.accent);
        view2.setBackgroundColor(0);
        List<Store.SessionInfo> listSessions = this.state.store.listSessions(this.state.historyDir);
        if (listSessions.isEmpty()) {
            TextView tv = this.ui.tv(this, "", 14.0f, this.ui.sub, false);
            tv.setGravity(17);
            tv.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 160.0f), this.ui.dp(this, 24.0f), 0);
            linearLayout.addView(tv);
            return;
        }
        for (final Store.SessionInfo sessionInfo : listSessions) {
            LinearLayout row = this.ui.row(this);
            row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 12.0f));
            LinearLayout col = this.ui.col(this);
            col.setLayoutParams(new LinearLayout.LayoutParams(i, -2, 1.0f));
            col.addView(this.ui.tv(this, (sessionInfo.name == null || sessionInfo.name.isEmpty()) ? fmtTime(sessionInfo.id) : sessionInfo.name, 14.5f, this.ui.text, false));
            long j = sessionInfo.durationMs / 1000;
            if (j >= 3600) {
                sb2 = (j / 3600) + " 小时 " + ((j % 3600) / 60) + " 分";
            } else {
                if (j >= 60) {
                    sb = new StringBuilder().append(j / 60).append(" 分 ");
                    j %= 60;
                } else {
                    sb = new StringBuilder();
                }
                sb2 = sb.append(j).append(" 秒").toString();
            }
            col.addView(this.ui.tv(this, sessionInfo.count + " 条记录 · 持续 " + sb2, 12.5f, this.ui.sub, false));
            row.addView(col);
            row.addView(iconBtn("star", sessionInfo.starred ? this.ui.warn : this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda449
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m396lambda$renderHistory$244$comyuezyucaptureMainActivity(sessionInfo);
                }
            }));
            row.addView(iconBtn("trash", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda450
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m398lambda$renderHistory$246$comyuezyucaptureMainActivity(sessionInfo);
                }
            }));
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda451
                @Override // android.view.View.OnClickListener
                public final void onClick(View view3) {
                    MainActivity.this.m401lambda$renderHistory$249$comyuezyucaptureMainActivity(iArr, sessionInfo, view3);
                }
            });
            row.setOnLongClickListener(new View.OnLongClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda452
                @Override // android.view.View.OnLongClickListener
                public final boolean onLongClick(View view3) {
                    return MainActivity.this.m406lambda$renderHistory$254$comyuezyucaptureMainActivity(sessionInfo, view3);
                }
            });
            linearLayout.addView(row);
            linearLayout.addView(this.ui.hairline(this));
            i = 0;
        }
    }

    /* renamed from: lambda$renderHistory$244$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m396lambda$renderHistory$244$comyuezyucaptureMainActivity(Store.SessionInfo sessionInfo) {
        this.state.store.setStar(this.state.historyDir, sessionInfo.id, !sessionInfo.starred);
        renderHistory();
    }

    /* renamed from: lambda$renderHistory$246$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m398lambda$renderHistory$246$comyuezyucaptureMainActivity(final Store.SessionInfo sessionInfo) {
        confirm("删除会话", "删除这条历史会话？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda473
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m397lambda$renderHistory$245$comyuezyucaptureMainActivity(sessionInfo);
            }
        });
    }

    /* renamed from: lambda$renderHistory$245$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m397lambda$renderHistory$245$comyuezyucaptureMainActivity(Store.SessionInfo sessionInfo) {
        this.state.store.deleteSession(this.state.historyDir, sessionInfo.id);
        renderHistory();
    }

    /* renamed from: lambda$renderHistory$249$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m401lambda$renderHistory$249$comyuezyucaptureMainActivity(final int[] iArr, final Store.SessionInfo sessionInfo, View view) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在加载会话…");
        int i = iArr[0] + 1;
        iArr[0] = i;
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda486
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m400lambda$renderHistory$248$comyuezyucaptureMainActivity(sessionInfo, i, iArr);
            }
        }).start();
    }

    /* renamed from: lambda$renderHistory$248$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m400lambda$renderHistory$248$comyuezyucaptureMainActivity(final Store.SessionInfo sessionInfo, final int i, final int[] iArr) {
        final List<Record> loadSession = this.state.store.loadSession(this.state.historyDir, sessionInfo.id);
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda369
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m399lambda$renderHistory$247$comyuezyucaptureMainActivity(i, iArr, loadSession, sessionInfo);
            }
        });
    }

    /* renamed from: lambda$renderHistory$247$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m399lambda$renderHistory$247$comyuezyucaptureMainActivity(int i, int[] iArr, List list, Store.SessionInfo sessionInfo) {
        if (!this.page.equals("history") || i != iArr[0]) {
            return;
        }
        this.historyRecords = list;
        this.historySessionId = sessionInfo.id;
        gotoPage("historySession");
    }

    /* renamed from: lambda$renderHistory$254$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m406lambda$renderHistory$254$comyuezyucaptureMainActivity(final Store.SessionInfo sessionInfo, View view) {
        menuItems(new String[]{"导出", "分享", "重命名", sessionInfo.starred ? "取消星标" : "添加星标", "添加到", "删除"}, i -> m405lambda$renderHistory$253$comyuezyucaptureMainActivity(sessionInfo, null, i));
        return true;
    }

    /* renamed from: lambda$renderHistory$253$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m405lambda$renderHistory$253$comyuezyucaptureMainActivity(final Store.SessionInfo sessionInfo, DialogInterface dialogInterface, int i) {
        final List<Record> loadSession = this.state.store.loadSession(this.state.historyDir, sessionInfo.id);
        if (i == 0) {
            exportHarRecords(loadSession, "yucapture-history.har");
            return;
        }
        if (i == 1) {
            shareHarRecords(loadSession, "yucapture-history.har");
            return;
        }
        if (i != 2) {
            if (i == 3) {
                this.state.store.setStar(this.state.historyDir, sessionInfo.id, !sessionInfo.starred);
                renderHistory();
                return;
            } else if (i == 4) {
                menuItems(new String[]{"我的收藏", "API集合"}, i2 -> m403lambda$renderHistory$251$comyuezyucaptureMainActivity(loadSession, null, i2));
                return;
            } else if (sessionInfo.id == this.state.store.currentSessionId && this.state.capturing) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("当前抓包会话不能删除，请先停止抓包");
                return;
            } else {
                confirm("删除", "删除这条历史会话？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda222
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m404lambda$renderHistory$252$comyuezyucaptureMainActivity(sessionInfo);
                    }
                });
                return;
            }
        }
        inputDialog("重命名", sessionInfo.name != null ? sessionInfo.name : "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda220
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m402lambda$renderHistory$250$comyuezyucaptureMainActivity(sessionInfo, (String) obj);
            }
        });
    }

    /* renamed from: lambda$renderHistory$250$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m402lambda$renderHistory$250$comyuezyucaptureMainActivity(Store.SessionInfo sessionInfo, String str) {
        this.state.store.setSessionName(this.state.historyDir, sessionInfo.id, str);
        renderHistory();
    }

    /* renamed from: lambda$renderHistory$251$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m403lambda$renderHistory$251$comyuezyucaptureMainActivity(List list, DialogInterface dialogInterface, int i) {
        if (i == 0) {
            Iterator it = list.iterator();
            while (it.hasNext()) {
                Record record = (Record) it.next();
                record.favorite = true;
                saveFavoriteCached(record);
            }
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已添加 " + list.size() + " 条到我的收藏");
            return;
        }
        Iterator it2 = list.iterator();
        int i2 = 0;
        while (it2.hasNext()) {
            Record record2 = (Record) it2.next();
            if (record2.url != null && record2.url.startsWith("http")) {
                saveRecordToApi(record2);
                i2++;
            }
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已添加 " + i2 + " 条到API集合");
    }

    /* renamed from: lambda$renderHistory$252$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m404lambda$renderHistory$252$comyuezyucaptureMainActivity(Store.SessionInfo sessionInfo) {
        this.state.store.deleteSession(this.state.historyDir, sessionInfo.id);
        renderHistory();
    }

    /* renamed from: lambda$renderHistory$260$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m411lambda$renderHistory$260$comyuezyucaptureMainActivity(final int[] iArr, final LinearLayout linearLayout, TextView textView, TextView textView2, View view, View view2) {
        int i = iArr[0] + 1;
        iArr[0] = i;
        linearLayout.removeAllViews();
        textView.setTextColor(this.ui.text);
        textView2.setTextColor(this.ui.sub);
        view.setBackgroundColor(this.ui.accent);
        view2.setBackgroundColor(0);
        TextView tv = this.ui.tv(this, "正在加载接口记录…", 13.0f, this.ui.sub, false);
        tv.setGravity(17);
        tv.setPadding(0, this.ui.dp(this, 40.0f), 0, 0);
        linearLayout.addView(tv);
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda231
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m410lambda$renderHistory$259$comyuezyucaptureMainActivity(i, iArr, linearLayout);
            }
        }).start();
    }

    /* renamed from: lambda$renderHistory$259$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m410lambda$renderHistory$259$comyuezyucaptureMainActivity(final int i, final int[] iArr, final LinearLayout linearLayout) {
        ArrayList arrayList = new ArrayList();
        HashSet hashSet = new HashSet();
        Iterator<Store.SessionInfo> it = this.state.store.listSessions(this.state.historyDir).iterator();
        while (it.hasNext()) {
            for (Record record : this.state.store.loadSession(this.state.historyDir, it.next().id)) {
                if (hashSet.add(record.sessionId + ":" + record.id)) {
                    arrayList.add(record);
                }
            }
        }
        for (Record record2 : this.state.store.records) {
            if (hashSet.add(record2.sessionId + ":" + record2.id)) {
                arrayList.add(record2);
            }
        }
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda115
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m409lambda$renderHistory$258$comyuezyucaptureMainActivity(i, iArr, linearLayout, arrayList);
            }
        });
    }

    /* renamed from: lambda$renderHistory$258$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m409lambda$renderHistory$258$comyuezyucaptureMainActivity(int i, int[] iArr, LinearLayout linearLayout, List list) {
        if (!this.page.equals("history") || i != iArr[0]) {
            return;
        }
        linearLayout.removeAllViews();
        if (list.isEmpty()) {
            TextView tv = this.ui.tv(this, "", 14.0f, this.ui.sub, false);
            tv.setGravity(17);
            tv.setPadding(0, this.ui.dp(this, 48.0f), 0, 0);
            linearLayout.addView(tv);
            return;
        }
        list.sort(new Comparator() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda300
            @Override // java.util.Comparator
            public final int compare(Object obj, Object obj2) {
                int compare;
                compare = Long.compare(((Record) obj2).reqStart, ((Record) obj).reqStart);
                return compare;
            }
        });
        SimpleDateFormat simpleDateFormat = this.dayFmt;
        Iterator it = list.iterator();
        String str = "";
        int i2 = 0;
        while (it.hasNext()) {
            final Record record = (Record) it.next();
            int i3 = i2 + 1;
            if (i2 > 300) {
                break;
            }
            String format = simpleDateFormat.format(new Date(record.reqStart));
            if (!format.equals(str)) {
                TextView tv2 = this.ui.tv(this, relativeDay(record.reqStart), 12.5f, this.ui.sub, true);
                tv2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 4.0f));
                linearLayout.addView(tv2);
            } else {
                format = str;
            }
            LinearLayout row = this.ui.row(this);
            row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 9.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 9.0f));
            TextView tv3 = this.ui.tv(this, record.method, 12.5f, record.method.equals("GET") ? this.ui.good : record.method.equals("POST") ? this.ui.warnText : this.ui.accentText, true);
            tv3.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 64.0f), -2));
            row.addView(tv3);
            TextView tv4 = this.ui.tv(this, record.url, 13.0f, this.ui.text, false);
            tv4.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            tv4.setSingleLine(true);
            tv4.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(tv4);
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda301
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m408lambda$renderHistory$257$comyuezyucaptureMainActivity(record, view);
                }
            });
            linearLayout.addView(row);
            linearLayout.addView(this.ui.hairline(this));
            i2 = i3;
            str = format;
        }
        if (list.size() > 301) {
            TextView tv5 = this.ui.tv(this, "共 " + list.size() + " 条，仅显示最近 301 条；完整记录在各历史会话中查看。", 12.0f, this.ui.sub, false);
            tv5.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f));
            linearLayout.addView(tv5);
        }
    }

    /* renamed from: lambda$renderHistory$257$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m408lambda$renderHistory$257$comyuezyucaptureMainActivity(Record record, View view) {
        openDetail(record);
    }

    void renderHistorySession() {
        final List<Record> arrayList = this.historyRecords != null ? this.historyRecords : new ArrayList();
        LinearLayout pageScaffold = pageScaffold(fmtTime(this.historySessionId), "共 " + arrayList.size() + " 项");
        this.scaffoldBar.addView(iconBtn("share", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda397
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m413lambda$renderHistorySession$263$comyuezyucaptureMainActivity(arrayList);
            }
        }));
        this.scaffoldBar.addView(iconBtn("trash", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda398
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m415lambda$renderHistorySession$265$comyuezyucaptureMainActivity();
            }
        }));
        if (arrayList.isEmpty()) {
            TextView tv = this.ui.tv(this, "", 14.0f, this.ui.sub, false);
            tv.setGravity(17);
            tv.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 160.0f), this.ui.dp(this, 24.0f), 0);
            pageScaffold.addView(tv);
            return;
        }
        int i = 0;
        for (Record record : arrayList) {
            i++;
            if (i > 300) {
                TextView tv2 = this.ui.tv(this, "仅显示前 300 条，共 " + arrayList.size() + " 条", 13.0f, this.ui.sub, false);
                tv2.setGravity(17);
                tv2.setPadding(0, this.ui.dp(this, 16.0f), 0, this.ui.dp(this, 16.0f));
                pageScaffold.addView(tv2);
                return;
            }
            pageScaffold.addView(recordRow(record));
            pageScaffold.addView(this.ui.hairline(this));
        }
    }

    /* renamed from: lambda$renderHistorySession$263$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m413lambda$renderHistorySession$263$comyuezyucaptureMainActivity(List list) {
        if (!list.isEmpty()) {
            shareHarRecords(list, "yucapture-history.har");
        } else {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("没有记录可分享");
        }
    }

    /* renamed from: lambda$renderHistorySession$265$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m415lambda$renderHistorySession$265$comyuezyucaptureMainActivity() {
        confirm("删除会话", "删除这条历史会话？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda77
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m414lambda$renderHistorySession$264$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderHistorySession$264$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m414lambda$renderHistorySession$264$comyuezyucaptureMainActivity() {
        this.state.store.deleteSession(this.state.historyDir, this.historySessionId);
        this.historyRecords = null;
        this.historySessionId = 0L;
        goBack();
    }

    String relativeDay(long j) {
        long currentTimeMillis = (System.currentTimeMillis() - j) / 86400000;
        return currentTimeMillis <= 0 ? "今天" : currentTimeMillis == 1 ? "昨天" : currentTimeMillis < 30 ? currentTimeMillis + " 天前" : this.dayFmt.format(new Date(j));
    }

    boolean caInstalled() {
        boolean z;
        try {
            this.state.ensureCa();
            byte[] certDer = this.state.ca.certDer();
            String sha256 = sha256(certDer);
            long currentTimeMillis = System.currentTimeMillis();
            if (sha256.equals(this.caInstalledFp) && currentTimeMillis - this.caInstalledAt < 300000) {
                return this.caInstalledValue;
            }
            boolean z2 = true;
            try {
                TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                trustManagerFactory.init((KeyStore) null);
                z = false;
                for (TrustManager trustManager : trustManagerFactory.getTrustManagers()) {
                    try {
                        if (trustManager instanceof X509TrustManager) {
                            X509Certificate[] acceptedIssuers = ((X509TrustManager) trustManager).getAcceptedIssuers();
                            int length = acceptedIssuers.length;
                            int i = 0;
                            while (true) {
                                if (i >= length) {
                                    break;
                                }
                                if (Arrays.equals(acceptedIssuers[i].getEncoded(), certDer)) {
                                    z = true;
                                    break;
                                }
                                i++;
                            }
                        }
                        if (z) {
                            break;
                        }
                    } catch (Exception e) {
                    }
                }
            } catch (Exception e2) {
                z = false;
            }
            if (!z) {
                try {
                    KeyStore keyStore = KeyStore.getInstance("AndroidCAStore");
                    keyStore.load(null, null);
                    Enumeration<String> aliases = keyStore.aliases();
                    while (true) {
                        if (!aliases.hasMoreElements()) {
                            z2 = z;
                            break;
                        }
                        Certificate certificate = keyStore.getCertificate(aliases.nextElement());
                        if (certificate != null && Arrays.equals(certificate.getEncoded(), certDer)) {
                            break;
                        }
                    }
                    z = z2;
                } catch (Exception e3) {
                }
            }
            if (!z) {
                z = RootMode.systemCertInstalled(this.state);
            }
            if (!z) {
                z = sha256.equals(this.state.prefs().getString("sysCaFp", ""));
            }
            this.caInstalledFp = sha256;
            this.caInstalledValue = z;
            this.caInstalledAt = currentTimeMillis;
            return z;
        } catch (Exception e4) {
            return false;
        }
    }

    void probeSystemCaSu(final boolean z) {
        if (!this.sysCaProbeDone || z) {
            this.sysCaProbeDone = true;
            if (RootMode.suAvailable() || z) {
                long j = this.state.prefs().getLong("suProbeDeniedAt", 0L);
                if (z || System.currentTimeMillis() - j >= 86400000) {
                    new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda71
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.this.m190lambda$probeSystemCaSu$267$comyuezyucaptureMainActivity(z);
                        }
                    }).start();
                }
            }
        }
    }

    /* renamed from: lambda$probeSystemCaSu$267$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m190lambda$probeSystemCaSu$267$comyuezyucaptureMainActivity(boolean z) {
        String systemCertInstalledSu = RootMode.systemCertInstalledSu(this.state);
        try {
            String sha256 = sha256(this.state.ca.certDer());
            if (systemCertInstalledSu.equals("yes")) {
                this.state.prefs().edit().putString("sysCaFp", sha256).putLong("sysCaAt", System.currentTimeMillis()).apply();
            } else if (systemCertInstalledSu.equals("no")) {
                this.state.prefs().edit().remove("sysCaFp").apply();
            } else if (!z) {
                this.state.prefs().edit().putLong("suProbeDeniedAt", System.currentTimeMillis()).apply();
            }
        } catch (Exception e) {
        }
        this.caInstalledFp = null;
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda163
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m189lambda$probeSystemCaSu$266$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$probeSystemCaSu$266$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m189lambda$probeSystemCaSu$266$comyuezyucaptureMainActivity() {
        if (!this.page.equals("home")) {
            if (this.page.equals("cert") || this.page.equals("enhance") || this.page.equals("certInstall")) {
                refreshCurrentPage();
                return;
            }
            return;
        }
        renderHome(true);
    }

    String caDetectDiag() {
        boolean z;
        try {
            byte[] certDer = this.state.ca.certDer();
            int i = -1;
            try {
                TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                trustManagerFactory.init((KeyStore) null);
                z = false;
                for (TrustManager trustManager : trustManagerFactory.getTrustManagers()) {
                    try {
                        if (trustManager instanceof X509TrustManager) {
                            X509Certificate[] acceptedIssuers = ((X509TrustManager) trustManager).getAcceptedIssuers();
                            i = acceptedIssuers.length;
                            for (X509Certificate x509Certificate : acceptedIssuers) {
                                if (Arrays.equals(x509Certificate.getEncoded(), certDer)) {
                                    z = true;
                                }
                            }
                        }
                    } catch (Exception e) {
                    }
                }
            } catch (Exception e2) {
                z = false;
            }
            String substring = this.state.ca.systemCaFileName().substring(0, this.state.ca.systemCaFileName().length() - 2);
            boolean z2 = false;
            boolean z3 = false;
            for (int i2 = 0; i2 < 4; i2++) {
                if (new File("/apex/com.android.conscrypt/cacerts", substring + "." + i2).exists()) {
                    z2 = true;
                }
                if (new File("/system/etc/security/cacerts", substring + "." + i2).exists()) {
                    z3 = true;
                }
            }
            boolean equals = sha256(certDer).equals(this.state.prefs().getString("sysCaFp", ""));
            String str = "有";
            StringBuilder append = new StringBuilder().append("信任库实查：").append(z ? "已信任" : "未信任").append("（系统+用户共 ").append(i).append(" 个根）\n系统目录文件（本进程可见）：APEX ").append(z2 ? "有" : "无").append(" / system ");
            if (!z3) {
                str = "无";
            }
            return append.append(str).append("\nRoot 实查证明：").append(equals ? "系统库有本 CA（su 查得，跨重启保留）" : "无").append("\nsu 可见：").append(RootMode.suAvailable()).append("（KernelSU 对未授权应用隐藏模块挂载，本进程看不见不等于没装）").toString();
        } catch (Exception e3) {
            return "检测诊断失败：" + errText(e3);
        }
    }

    void renderCert() {
        String str;
        String str2 = "";
        LinearLayout pageScaffold = pageScaffold("证书", "只查装没装");
        if (this.state.ca.regeneratedAfterCorruption) {
            TextView tv = this.ui.tv(this, "检测到旧 CA 文件损坏，已自动重新生成新 CA（旧文件已备份为 .bak），旧证书已失效。", 13.0f, this.ui.bad, false);
            tv.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f));
            pageScaffold.addView(tv);
        }
        this.state.ensureCa();
        boolean caInstalled = caInstalled();
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f));
        col.addView(this.ui.tv(this, "根证书", 16.5f, this.ui.text, true));
        LinearLayout row = this.ui.row(this);
        row.setGravity(16);
        row.setPadding(0, this.ui.dp(this, 6.0f), 0, 0);
        String str3 = caInstalled ? "check-plain" : "x-circle";
        Ui ui = this.ui;
        IconView iconView = new IconView(this, str3, caInstalled ? ui.good : ui.bad, 18.0f);
        LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(this.ui.dp(this, 18.0f), this.ui.dp(this, 18.0f));
        layoutParams.rightMargin = this.ui.dp(this, 7.0f);
        iconView.setLayoutParams(layoutParams);
        row.addView(iconView);
        row.addView(this.ui.tv(this, caInstalled ? "证书已安装" : "证书未安装", 13.5f, caInstalled ? this.ui.good : this.ui.bad, false));
        col.addView(row);
        TextView intro = this.ui.tv(this, caInstalled ? "已装好，可以解密信任它的应用。" : "还没装，HTTPS 只能看到域名。", 13.0f, this.ui.sub, false);
        intro.setGravity(3);
        intro.setLineSpacing(this.ui.dp(this, 4.0f), 1.0f);
        intro.setPadding(0, this.ui.dp(this, 6.0f), 0, 0);
        col.addView(intro);
        col.setClickable(false);
        pageScaffold.addView(col);
        LinearLayout certBtns = this.ui.row(this);
        certBtns.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f));
        Button certCheckBtn = this.ui.button(this, "重新检查", true);
        certCheckBtn.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        certCheckBtn.setOnClickListener(v -> renderCert());
        certBtns.addView(certCheckBtn);
        pageScaffold.addView(certBtns);
        pageScaffold.addView(this.ui.sectionTitle(this, "证书管理"));
        pageScaffold.addView(this.ui.menuRow(this, "shield", "查看 CA 证书", "详情", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda125
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m283lambda$renderCert$270$comyuezyucaptureMainActivity();
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "refresh", "重新生成 CA", "需重装", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda126
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m288lambda$renderCert$275$comyuezyucaptureMainActivity();
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "download", "导入 CA (.p12)", "需密码", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda127
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m289lambda$renderCert$276$comyuezyucaptureMainActivity();
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "export", "导出公钥 (.crt)", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda129
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m291lambda$renderCert$278$comyuezyucaptureMainActivity();
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "export", "导出公钥 (.pem)", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda130
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m292lambda$renderCert$279$comyuezyucaptureMainActivity();
            }
        }));
        try {
            str2 = this.state.ca.systemCaFileName();
        } catch (Exception e) {
        }
        final String cap9130str2 = str2;
        pageScaffold.addView(this.ui.menuRow(this, "export", "导出系统格式 (.0)", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda131
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m293lambda$renderCert$280$comyuezyucaptureMainActivity(cap9130str2);
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "export", "导出 CA (.p12)", "含私钥", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda132
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m296lambda$renderCert$283$comyuezyucaptureMainActivity();
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "lock", "SSL 证书", "双向认证", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda119
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m297lambda$renderCert$284$comyuezyucaptureMainActivity();
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "share", "分享 CA 证书", ".crt", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda120
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.shareCert();
            }
        }));
        pageScaffold.addView(this.ui.sectionTitle(this, "Root 增强模式"));
        boolean suAvailable = RootMode.suAvailable();
        boolean systemCertInstalled = RootMode.systemCertInstalled(this.state);
        Ui ui2 = this.ui;
        if (suAvailable) {
            str = "Root 已检测到 · 系统证书" + (systemCertInstalled ? "已安装" : "未安装") + "。";
        } else {
            str = "未检测到 su · 系统证书未安装。";
        }
        TextView tv2 = ui2.tv(this, str, 13.0f, this.ui.sub, false);
        tv2.setGravity(3);
        tv2.setLineSpacing(this.ui.dp(this, 4.0f), 1.0f);
        tv2.setPadding(this.ui.dp(this, 16.0f), 0, this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f));
        pageScaffold.addView(tv2);
        pageScaffold.addView(this.ui.menuRow(this, "grid", "安装证书", "Root设备 / 开发者 / Magisk模块", () -> gotoPage("certInstall")));
    }

    /* renamed from: lambda$renderCert$270$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m283lambda$renderCert$270$comyuezyucaptureMainActivity() {
        gotoPage("caInfo");
    }

    /* renamed from: lambda$renderCert$275$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m288lambda$renderCert$275$comyuezyucaptureMainActivity() {
        confirm("重新生成根证书", "旧证书将失效，需要删除系统里旧的并重新安装新证书。继续？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda223
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m287lambda$renderCert$274$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderCert$274$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m287lambda$renderCert$274$comyuezyucaptureMainActivity() {
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda362
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m286lambda$renderCert$273$comyuezyucaptureMainActivity();
            }
        }).start();
    }

    /* renamed from: lambda$renderCert$271$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m284lambda$renderCert$271$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已重新生成，请重新安装");
        renderCert();
    }

    /* renamed from: lambda$renderCert$273$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m286lambda$renderCert$273$comyuezyucaptureMainActivity() {
        try {
            this.state.ca.regenerate();
            this.state.proxy.invalidateUpstreamFactory();
            this.state.store.sessionBypass.clear();
            postIfPage("cert", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda98
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m284lambda$renderCert$271$comyuezyucaptureMainActivity();
                }
            });
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda99
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m285lambda$renderCert$272$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$renderCert$272$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m285lambda$renderCert$272$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("失败：" + errText(exc));
    }

    /* renamed from: lambda$renderCert$276$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m289lambda$renderCert$276$comyuezyucaptureMainActivity() {
        Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
        intent.setType("*/*");
        startActivityForResult(intent, 16);
    }

    /* renamed from: lambda$renderCert$277$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m290lambda$renderCert$277$comyuezyucaptureMainActivity() {
        
    }

    /* renamed from: lambda$renderCert$278$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m291lambda$renderCert$278$comyuezyucaptureMainActivity() {
        exportCert("der", "YuCapture-CA.crt");
    }

    /* renamed from: lambda$renderCert$279$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m292lambda$renderCert$279$comyuezyucaptureMainActivity() {
        exportCert("pem", "YuCapture-CA.pem");
    }

    /* renamed from: lambda$renderCert$280$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m293lambda$renderCert$280$comyuezyucaptureMainActivity(String str) {
        exportCert("pem", str);
    }

    /* renamed from: lambda$renderCert$283$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m296lambda$renderCert$283$comyuezyucaptureMainActivity() {
        inputDialog("设置 p12 密码（导出含私钥，请妥善保管）", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda557
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m295lambda$renderCert$282$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderCert$282$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m295lambda$renderCert$282$comyuezyucaptureMainActivity(final String str) {
        if (str.length() < 4) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("密码至少 4 位");
        } else {
            inputDialog("再次输入 p12 密码确认", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda278
                @Override // java.util.function.Consumer
                public final void accept(Object obj) {
                    MainActivity.this.m294lambda$renderCert$281$comyuezyucaptureMainActivity(str, (String) obj);
                }
            });
        }
    }

    /* renamed from: lambda$renderCert$281$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m294lambda$renderCert$281$comyuezyucaptureMainActivity(String str, String str2) {
        if (!str.equals(str2)) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("两次密码不一致，未导出");
        } else {
            this.pendingP12Password = str;
            exportCert("p12", "YuCapture-CA.p12");
        }
    }

    /* renamed from: lambda$renderCert$284$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m297lambda$renderCert$284$comyuezyucaptureMainActivity() {
        gotoPage("sslcert");
    }

    /* renamed from: lambda$renderCert$288$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m301lambda$renderCert$288$comyuezyucaptureMainActivity() {
        confirm("Root 安装系统证书", "将请求 Root 授权，把 YuCapture CA 装入系统证书库。只装自己的 CA，可随时卸载恢复。继续？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda394
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m300lambda$renderCert$287$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderCert$287$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m300lambda$renderCert$287$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在请求 Root…");
        if (this.rootBusy.compareAndSet(false, true)) {
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda498
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m299lambda$renderCert$286$comyuezyucaptureMainActivity();
                }
            }).start();
        } else {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已有 Root 操作进行中");
        }
    }

    /* renamed from: lambda$renderCert$286$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m299lambda$renderCert$286$comyuezyucaptureMainActivity() {
        final RootMode.Result installSystemCert = RootMode.installSystemCert(this.state);
        this.rootBusy.set(false);
        if (installSystemCert.ok) {
            try {
                this.state.prefs().edit().putString("sysCaFp", sha256(this.state.ca.certDer())).apply();
                this.caInstalledFp = null;
            } catch (Exception e) {
            }
        }
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda361
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m298lambda$renderCert$285$comyuezyucaptureMainActivity(installSystemCert);
            }
        });
    }

    /* renamed from: lambda$renderCert$285$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m298lambda$renderCert$285$comyuezyucaptureMainActivity(RootMode.Result result) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(result.ok ? "系统证书安装成功，重启目标 App 后生效" : "安装失败：" + result.output);
        renderCert();
    }

    /* renamed from: lambda$renderCert$292$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m305lambda$renderCert$292$comyuezyucaptureMainActivity() {
        confirm("卸载系统证书", "移除 YuCapture 的系统 CA 并恢复原状？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda383
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m304lambda$renderCert$291$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderCert$291$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m304lambda$renderCert$291$comyuezyucaptureMainActivity() {
        if (this.rootBusy.compareAndSet(false, true)) {
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda610
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m303lambda$renderCert$290$comyuezyucaptureMainActivity();
                }
            }).start();
        } else {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已有 Root 操作进行中");
        }
    }

    /* renamed from: lambda$renderCert$290$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m303lambda$renderCert$290$comyuezyucaptureMainActivity() {
        final RootMode.Result removeSystemCert = RootMode.removeSystemCert(this.state);
        this.rootBusy.set(false);
        if (removeSystemCert.ok) {
            this.state.prefs().edit().remove("sysCaFp").apply();
            this.caInstalledFp = null;
        }
        postIfPage("cert", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda195
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m302lambda$renderCert$289$comyuezyucaptureMainActivity(removeSystemCert);
            }
        });
    }

    /* renamed from: lambda$renderCert$289$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m302lambda$renderCert$289$comyuezyucaptureMainActivity(RootMode.Result result) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(result.ok ? "已卸载恢复" : "卸载失败：" + result.output);
        renderCert();
    }

    String sha256(byte[] bArr) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bArr);
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format(Locale.ROOT, "%02X:", Byte.valueOf(b)));
        }
        return sb.substring(0, sb.length() - 1);
    }

    void installCert() {
        try {
            Intent createInstallIntent = KeyChain.createInstallIntent();
            createInstallIntent.putExtra("CERT", this.state.ca.certDer());
            createInstallIntent.putExtra("name", "YuCapture CA");
            startActivity(createInstallIntent);
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("无法打开系统安装，请导出 .crt 后到设置里安装");
            try {
                startActivity(new Intent("android.settings.SECURITY_SETTINGS"));
            } catch (Exception e2) {
            }
        }
    }

    void exportCert(String str, String str2) {
        String str3;
        this.pendingExportKind = str;
        Intent intent = new Intent("android.intent.action.CREATE_DOCUMENT");
        if (str.equals("p12")) {
            str3 = "application/x-pkcs12";
        } else {
            str3 = str.equals("pem") ? "application/x-pem-file" : "application/x-x509-ca-cert";
        }
        intent.setType(str3);
        intent.putExtra("android.intent.extra.TITLE", str2);
        startActivityForResult(intent, 13);
    }

    void exportMagisk() {
        this.pendingExportKind = "magisk";
        Intent intent = new Intent("android.intent.action.CREATE_DOCUMENT");
        intent.setType("application/zip");
        intent.putExtra("android.intent.extra.TITLE", "YuCapture-CA-Magisk.zip");
        startActivityForResult(intent, 13);
    }

    void shareCert() {
        try {
            File file = new File(getCacheDir(), "share");
            file.mkdirs();
            File file2 = new File(file, "YuCapture-CA-" + System.currentTimeMillis() + ".crt");
            FileOutputStream fileOutputStream = new FileOutputStream(file2);
            try {
                fileOutputStream.write(this.state.ca.certDer());
                fileOutputStream.close();
                Uri uriFor = ShareProvider.uriFor(this, getPackageName() + ".fileprovider", file2);
                Intent intent = new Intent("android.intent.action.SEND");
                intent.setType("application/x-x509-ca-cert");
                intent.putExtra("android.intent.extra.STREAM", uriFor);
                intent.addFlags(1);
                startActivity(Intent.createChooser(intent, "分享根证书"));
            } finally {
            }
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("分享失败：" + errText(e));
        }
    }

    String dnField(String str, String str2) {
        for (String str3 : str.split(",")) {
            int indexOf = str3.indexOf(61);
            if (indexOf > 0 && str3.substring(0, indexOf).trim().equals(str2)) {
                return str3.substring(indexOf + 1).trim();
            }
        }
        return "—";
    }

    void kvRow(LinearLayout linearLayout, String str, String str2) {
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 7.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 7.0f));
        TextView tv = this.ui.tv(this, str, 14.0f, this.ui.sub, false);
        tv.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 104.0f), -2));
        row.addView(tv);
        TextView tv2 = this.ui.tv(this, str2, 14.0f, this.ui.text, false);
        tv2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        tv2.setTextIsSelectable(true);
        row.addView(tv2);
        linearLayout.addView(row);
    }

    void renderCaInfo() {
        LinearLayout pageScaffold = pageScaffold("CA证书信息", "");
        this.state.ensureCa();
        try {
            X509Certificate cert = this.state.ca.cert();
            String name = cert.getSubjectX500Principal().getName();
            String name2 = cert.getIssuerX500Principal().getName();
            pageScaffold.addView(this.ui.sectionTitle(this, "主题名称"));
            kvRow(pageScaffold, "常用名称", dnField(name, "CN"));
            kvRow(pageScaffold, "国家或地区", dnField(name, "C"));
            kvRow(pageScaffold, "省/市/自治区", dnField(name, "ST"));
            kvRow(pageScaffold, "所在地", dnField(name, "L"));
            kvRow(pageScaffold, "组织", dnField(name, "O"));
            kvRow(pageScaffold, "组织单位", dnField(name, "OU"));
            pageScaffold.addView(this.ui.sectionTitle(this, "签发者"));
            kvRow(pageScaffold, "常用名称", dnField(name2, "CN"));
            kvRow(pageScaffold, "国家或地区", dnField(name2, "C"));
            kvRow(pageScaffold, "省/市/自治区", dnField(name2, "ST"));
            kvRow(pageScaffold, "所在地", dnField(name2, "L"));
            kvRow(pageScaffold, "组织", dnField(name2, "O"));
            kvRow(pageScaffold, "组织单位", dnField(name2, "OU"));
            pageScaffold.addView(this.ui.sectionTitle(this, "证书"));
            kvRow(pageScaffold, "版本", String.valueOf(cert.getVersion()));
            kvRow(pageScaffold, "序列号", cert.getSerialNumber().toString(16));
            kvRow(pageScaffold, "签名算法", cert.getSigAlgName());
            kvRow(pageScaffold, "生效时间", fmtTime(cert.getNotBefore().getTime()));
            kvRow(pageScaffold, "失效时间", fmtTime(cert.getNotAfter().getTime()));
            kvRow(pageScaffold, "公钥算法", cert.getPublicKey().getAlgorithm());
            kvRow(pageScaffold, "基本约束", cert.getBasicConstraints() >= 0 ? "CA:TRUE" : "CA:FALSE");
            kvRow(pageScaffold, "系统文件名", this.state.ca.systemCaFileName());
            final byte[] encoded = cert.getEncoded();
            MessageDigest messageDigest = MessageDigest.getInstance(McElieceCCA2KeyGenParameterSpec.SHA1);
            StringBuilder sb = new StringBuilder();
            for (byte b : messageDigest.digest(encoded)) {
                sb.append(String.format(Locale.ROOT, "%02X:", Byte.valueOf(b)));
            }
            kvRow(pageScaffold, "指纹SHA-1", sb.substring(0, sb.length() - 1));
            kvRow(pageScaffold, "指纹SHA-256", sha256(encoded));
            pageScaffold.addView(this.ui.sectionTitle(this, "安装检测"));
            TextView tv = this.ui.tv(this, caDetectDiag(), 13.0f, this.ui.sub, false);
            tv.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
            tv.setTextIsSelectable(true);
            pageScaffold.addView(tv);
            pageScaffold.addView(this.ui.menuRow(this, "copy", "复制 SHA-256 指纹", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda365
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m280lambda$renderCaInfo$293$comyuezyucaptureMainActivity(encoded);
                }
            }));
            TextView tv2 = this.ui.tv(this, "私钥保存在本机应用私有目录；仅主动导出 .p12 并设密码时导出。", 12.5f, this.ui.sub, false);
            tv2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 16.0f), 0);
            pageScaffold.addView(tv2);
        } catch (Exception e) {
            TextView tv3 = this.ui.tv(this, "读取证书失败：" + errText(e), 14.0f, this.ui.sub, false);
            tv3.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 16.0f), 0);
            pageScaffold.addView(tv3);
        }
    }

    /* renamed from: lambda$renderCaInfo$293$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m280lambda$renderCaInfo$293$comyuezyucaptureMainActivity(byte[] bArr) {
        try {
            copy("fp", sha256(bArr));
        } catch (Exception e) {
        }
    }

    View certIntro(String str) {
        LinearLayout row = this.ui.row(this);
        row.setGravity(48);
        IconView iconView = new IconView(this, "info", this.ui.sub, 20.0f);
        LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(this.ui.dp(this, 20.0f), this.ui.dp(this, 20.0f));
        layoutParams.rightMargin = this.ui.dp(this, 8.0f);
        layoutParams.topMargin = this.ui.dp(this, 2.0f);
        iconView.setLayoutParams(layoutParams);
        row.addView(iconView);
        TextView tv = this.ui.tv(this, str, 14.5f, this.ui.sub, false);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        return row;
    }


    void renderRootDev() {
        LinearLayout col = pageScaffold("Root / 开发者 / 模块", "");
        boolean su = RootMode.suAvailable();
        boolean sys = RootMode.systemCertInstalled(this.state);
        col.addView(this.ui.sectionTitle(this, "Root 增强状态"));
        col.addView(this.ui.menuRow(this, "key", "Root (su)", su ? "已检测到" : "未检测到", () -> renderRootDev()));
        col.addView(this.ui.menuRow(this, "shield", "系统证书", sys ? "已安装" : "未安装", () -> gotoPage("cert")));
        col.addView(this.ui.menuRow(this, "lock", "增强模式（HTTPS 解密）", this.state.store.settings.decrypt ? "已开" : "已关", () -> gotoPage("enhance")));
        col.addView(this.ui.menuRow(this, "refresh", "重新检测", "", () -> renderRootDev()));
        col.addView(this.ui.sectionTitle(this, "系统证书模块"));
        col.addView(this.ui.menuRow(this, "export", "导出系统证书模块 (.zip)", "共存版", () -> exportMagisk()));
        col.addView(this.ui.menuRow(this, "download", "安装模块（Root）", "重启生效", () -> confirm("安装系统证书模块", "通过 Root 写入模块目录，重启后生效，KernelSU/Magisk 弹窗请点允许。\n\n共存：开机合并全部 CA（含其他证书模块）、去重、失败回滚，不卡开机。旧模块作废，只刷共存版。\n\n恢复：异常时安全模式进管理器禁用本模块，或删 /data/adb/modules/yucapture-ca 后重启。继续？", () -> {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在请求 Root 授权…");
            new Thread(() -> {
                RootMode.Result r = RootMode.installModule(this.state);
                runOnUiThread(() -> { m574lambda$writeToUri$85$comyuezyucaptureMainActivity(r.ok ? "模块已写入，重启后生效" : "失败：" + r.output); renderRootDev(); });
            }).start();
        })));
        col.addView(this.ui.menuRow(this, "trash", "移除模块", "重启恢复", () -> confirm("移除模块", "移除 YuCapture CA 模块，重启后恢复？", () -> {
            new Thread(() -> {
                RootMode.Result r = RootMode.removeModule();
                runOnUiThread(() -> { m574lambda$writeToUri$85$comyuezyucaptureMainActivity(r.ok ? "模块已移除，重启后恢复" : "失败：" + r.output); renderRootDev(); });
            }).start();
        })));
        TextView note = this.ui.tv(this, "共存说明：模块开机合并系统与全部启用模块的 CA 后挂载，去重、失败静默回滚，可与其他证书模块共存；不能保证完全不被检测。证书页仍只查装没装，不恢复安装长文页。", 13.0f, this.ui.sub, false);
        note.setGravity(3);
        note.setLineSpacing(this.ui.dp(this, 4.0f), 1.0f);
        note.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f));
        col.addView(note);
        col.addView(this.ui.sectionTitle(this, "开发者端"));
        col.addView(this.ui.menuRow(this, "code", "开发者端 Dev 包", "含自检", () -> m574lambda$writeToUri$85$comyuezyucaptureMainActivity("开发者端为单独 Dev 包（com.yuez.yucapture.dev），客户端不含自检/开发工具")));
        TextView dev = this.ui.tv(this, "客户端 com.yuez.yucapture 无 AI 自检与开发工具；自检只在开发者端 Dev 包里真能跑。两包正式签名一致，可覆盖安装不用卸载旧版。", 13.0f, this.ui.sub, false);
        dev.setGravity(3);
        dev.setLineSpacing(this.ui.dp(this, 4.0f), 1.0f);
        dev.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f));
        col.addView(dev);
        col.addView(this.ui.menuRow(this, "file", "调试日志", "", () -> gotoPage("debuglog")));
    }


    TextView certBody(String txt, float sp, int color, boolean bold) {
        TextView t = this.ui.tv(this, txt, sp, color, bold);
        t.setGravity(3);
        t.setLineSpacing(this.ui.dp(this, 5.0f), 1.0f);
        t.setPadding(0, this.ui.dp(this, 6.0f), 0, this.ui.dp(this, 4.0f));
        return t;
    }

    TextView certRich(Object... parts) {
        SpannableStringBuilder sb = new SpannableStringBuilder();
        for (Object part : parts) {
            if (part instanceof String) { sb.append((String) part); continue; }
            Object[] seg = (Object[]) part;
            int st = sb.length();
            sb.append((String) seg[0]);
            sb.setSpan(new ForegroundColorSpan(this.ui.accentText), st, sb.length(), 33);
            if (seg.length > 1 && seg[1] instanceof Runnable) {
                final Runnable r = (Runnable) seg[1];
                sb.setSpan(new UnderlineSpan(), st, sb.length(), 33);
                sb.setSpan(new ClickableSpan() {
                    @Override public void onClick(View v) { r.run(); }
                    @Override public void updateDrawState(TextPaint ds) { ds.setUnderlineText(true); }
                }, st, sb.length(), 33);
            }
        }
        TextView t = this.ui.tv(this, "", 14.5f, this.ui.sub, false);
        t.setText(sb);
        t.setGravity(3);
        t.setLineSpacing(this.ui.dp(this, 5.0f), 1.0f);
        t.setPadding(0, this.ui.dp(this, 6.0f), 0, this.ui.dp(this, 4.0f));
        t.setMovementMethod(LinkMovementMethod.getInstance());
        t.setHighlightColor(0);
        return t;
    }

    void certBtnRow(LinearLayout col, String label, boolean primary, Runnable r) {
        Button b = this.ui.button(this, label, primary);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, this.ui.dp(this, 46.0f));
        lp.topMargin = this.ui.dp(this, 8.0f);
        b.setLayoutParams(lp);
        b.setOnClickListener(v -> r.run());
        col.addView(b);
    }

    void renderCertInstall(int tab) {
        this.certInstallTab = tab;
        this.state.ensureCa();
        LinearLayout col = pageScaffold("安装证书", "");
        String[] tabs = {"Root设备", "开发者", "Magisk模块"};
        LinearLayout bar = this.ui.row(this);
        bar.setPadding(this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 8.0f), 0);
        for (int i = 0; i < 3; i++) {
            final int idx = i;
            LinearLayout cell = this.ui.col(this);
            cell.setGravity(17);
            TextView t = this.ui.tv(this, tabs[i], 15.5f, i == tab ? this.ui.text : this.ui.sub, i == tab);
            t.setGravity(17);
            t.setPadding(0, this.ui.dp(this, 12.0f), 0, this.ui.dp(this, 10.0f));
            cell.addView(t);
            View under = new View(this);
            under.setBackgroundColor(i == tab ? this.ui.accent : 0);
            under.setLayoutParams(new LinearLayout.LayoutParams(-1, this.ui.dp(this, 3.0f)));
            cell.addView(under);
            cell.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            cell.setClickable(true);
            cell.setOnClickListener(v -> renderCertInstall(idx));
            bar.addView(cell);
        }
        col.addView(bar);
        col.addView(this.ui.hairline(this));
        LinearLayout body = this.ui.col(this);
        body.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f));
        col.addView(body);
        String hash = "";
        String caLine = "YuCapture CA";
        try {
            hash = this.state.ca.systemCaFileName();
            java.security.cert.X509Certificate cert = this.state.ca.cert();
            byte[] d = MessageDigest.getInstance("SHA-1").digest(cert.getEncoded());
            String fp = String.format(Locale.ROOT, "%02X%02X%02X%02X", d[0], d[1], d[2], d[3]);
            String date = new java.text.SimpleDateFormat("MMM dd, yyyy", Locale.US).format(cert.getNotBefore());
            caLine = "YuCapture CA (" + date + ", " + fp + ")";
        } catch (Exception e) { }
        final String hashF = hash;
        if (tab == 0) {
            body.addView(certIntro("适用于可以获取Root权限的设备，请选择下列合适的方式进行操作。"));
            body.addView(certBody("1. 一键 Root 安装（推荐）", 17.0f, this.ui.text, true));
            body.addView(certBody("YuCapture 没有电脑版，不用 adb 工具。在本机点下面按钮，授权 Root 后自动把 CA 安装到系统证书目录，可随时卸载恢复。", 14.5f, this.ui.sub, false));
            boolean su = RootMode.suAvailable();
            boolean sys = RootMode.systemCertInstalled(this.state);
            body.addView(certBody("当前状态：" + (su ? "已检测到 Root" : "未检测到 su") + " · 系统证书" + (sys ? "已安装" : "未安装"), 13.5f, sys ? this.ui.good : this.ui.sub, false));
            certBtnRow(body, "一键 Root 安装", true, () -> m310lambda$renderCertInstall$298$comyuezyucaptureMainActivity(null));
            certBtnRow(body, "卸载系统证书", false, () -> m305lambda$renderCert$292$comyuezyucaptureMainActivity());
            certBtnRow(body, "重新检测", false, () -> renderCertInstall(0));
            body.addView(certBody("2. 手动复制文件", 17.0f, this.ui.text, true));
            body.addView(certRich("2.1 下载证书 ", new Object[]{hashF, (Runnable) () -> exportCert("pem", hashF)},
                "，复制到系统 ", new Object[]{"/system/etc/security/cacerts"},
                " 目录，并保持文件权限和其他证书文件一致（644，属主 root:root）。"));
            body.addView(certRich("2.2 对于 Android 14 或以上版本设备，还需要额外复制到系统 ",
                new Object[]{"/apex/com.android.conscrypt/cacerts"},
                " 目录，并保持文件权限和其他证书文件一致。"));
            certBtnRow(body, "下载证书 " + hashF, false, () -> exportCert("pem", hashF));
            TextView note = certRich(new Object[]{"* "},
                "操作完成后，请在手机上打开：设置 -> 安全 -> 加密与凭据 -> 信任的凭据 -> 系统，检查证书 ",
                new Object[]{caLine}, " 是否在列表中。如果列表中找不到证书，则表示安装失败，请更换其他方式！");
            note.setTypeface(Typeface.DEFAULT, Typeface.ITALIC);
            body.addView(note);
        } else if (tab == 1) {
            body.addView(certIntro("适用于开发者调试的设备：把 CA 装为用户证书，或在自己的 App 里信任 YuCapture CA。"));
            body.addView(certBody("1. 安装为用户证书（推荐）", 17.0f, this.ui.text, true));
            body.addView(certBody("点下面按钮打开系统安装，证书名称填 YuCapture CA；也可以导出 .crt 后到 设置 -> 安全 -> 加密与凭据 -> 安装证书 里手动安装。", 14.5f, this.ui.sub, false));
            certBtnRow(body, "打开系统安装", true, () -> installCert());
            certBtnRow(body, "导出公钥 (.crt)", false, () -> exportCert("der", "YuCapture-CA.crt"));
            body.addView(certBody("2. 在自己的 App 里信任", 17.0f, this.ui.text, true));
            body.addView(certBody("把导出的 YuCapture-CA.crt 放进 res/raw，再在 network_security_config 里信任用户证书与该 CA，调试包即可被解密，正式包记得去掉。", 14.5f, this.ui.sub, false));
            final String xml = "<network-security-config>\n  <debug-overrides>\n    <trust-anchors>\n      <certificates src=\"@raw/yucapture_ca\"/>\n      <certificates src=\"user\"/>\n    </trust-anchors>\n  </debug-overrides>\n</network-security-config>";
            TextView code = certBody(xml, 12.5f, this.ui.text, false);
            code.setTypeface(Typeface.MONOSPACE);
            code.setTextIsSelectable(true);
            code.setBackground(this.ui.round(this, this.ui.chip, 0, 6.0f));
            code.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 10.0f));
            body.addView(code);
            certBtnRow(body, "复制配置代码", false, () -> copy("nsc", xml));
            body.addView(certBody("3. 浏览器导入", 17.0f, this.ui.text, true));
            body.addView(certBody("导出 .pem 后在浏览器证书设置里导入为受信任的根证书，只对该浏览器生效。", 14.5f, this.ui.sub, false));
            certBtnRow(body, "导出公钥 (.pem)", false, () -> exportCert("pem", "YuCapture-CA.pem"));
            TextView note = certRich(new Object[]{"* "},
                "用户证书只对信任它的应用生效：Android 7+ 第三方 App 默认不信任用户证书，只能看到域名/IP；要解密全部应用请用 Root设备 或 Magisk模块 方式装到系统。");
            note.setTypeface(Typeface.DEFAULT, Typeface.ITALIC);
            body.addView(note);
            body.addView(certBody("开发者端 Dev 包含自检，客户端不含自检/开发工具，两包正式签名一致可覆盖安装。", 13.0f, this.ui.sub, false));
        } else {
            body.addView(certIntro("适用于已安装 Magisk / KernelSU 的设备，刷入模块后开机自动把 CA 挂载到系统证书目录。"));
            body.addView(certBody("1. 下载模块", 17.0f, this.ui.text, true));
            body.addView(certBody("模块为共存版：开机合并系统与全部启用模块的 CA（含其他证书模块）后挂载，去重、失败静默回滚不卡开机。旧模块作废，只刷共存版。", 14.5f, this.ui.sub, false));
            body.addView(certBody("当前状态：" + (RootMode.moduleInstalled() ? "模块已写入（重启后生效）" : "模块未安装"), 13.5f, this.ui.sub, false));
            certBtnRow(body, "导出 Magisk 模块 (.zip)", true, () -> exportMagisk());
            body.addView(certBody("2. 刷入模块", 17.0f, this.ui.text, true));
            body.addView(certBody("2.1 打开 Magisk / KernelSU 管理器 -> 模块 -> 从本地安装，选择刚导出的 YuCapture-CA-Magisk.zip。\n2.2 刷入完成后重启手机。\n2.3 回到证书页点重新检查，确认系统证书已安装。", 14.5f, this.ui.sub, false));
            certBtnRow(body, "Root 直接安装模块", false, () -> confirm("安装系统证书模块", "通过 Root 写入模块目录，重启后生效，KernelSU/Magisk 弹窗请点允许。\n\n共存：开机合并全部 CA（含其他证书模块）、去重、失败回滚，不卡开机。旧模块作废，只刷共存版。\n\n恢复：异常时安全模式进管理器禁用本模块，或删 /data/adb/modules/yucapture-ca 后重启。继续？", () -> {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在请求 Root 授权…");
                new Thread(() -> {
                    RootMode.Result r = RootMode.installModule(this.state);
                    runOnUiThread(() -> { m574lambda$writeToUri$85$comyuezyucaptureMainActivity(r.ok ? "模块已写入，重启后生效" : "失败：" + r.output); renderCertInstall(2); });
                }).start();
            }));
            certBtnRow(body, "移除模块", false, () -> confirm("移除模块", "移除 YuCapture CA 模块，重启后恢复？", () -> {
                new Thread(() -> {
                    RootMode.Result r = RootMode.removeModule();
                    runOnUiThread(() -> { m574lambda$writeToUri$85$comyuezyucaptureMainActivity(r.ok ? "模块已移除，重启后恢复" : "失败：" + r.output); renderCertInstall(2); });
                }).start();
            }));
            TextView note = certRich(new Object[]{"* "},
                "操作完成后，请在手机上打开：设置 -> 安全 -> 加密与凭据 -> 信任的凭据 -> 系统，检查证书 ",
                new Object[]{caLine}, " 是否在列表中。刷模块不能保证完全不被检测、也不能保证不卡机：刷前确认能进安全模式禁用模块并做好备份，卡 Logo 超 10 分钟强制重启进安全模式禁用。");
            note.setTypeface(Typeface.DEFAULT, Typeface.ITALIC);
            body.addView(note);
        }
    }

    /* renamed from: lambda$renderCertInstall$294$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m306lambda$renderCertInstall$294$comyuezyucaptureMainActivity(int i, View view) {
        renderCertInstall(i);
    }

    /* renamed from: lambda$renderCertInstall$298$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m310lambda$renderCertInstall$298$comyuezyucaptureMainActivity(View view) {
        confirm("Root 安装系统证书", "将请求 Root 授权（KernelSU 弹窗请点允许），只装 YuCapture 自己的 CA，可卸载恢复。继续？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda560
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m309lambda$renderCertInstall$297$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$297$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m309lambda$renderCertInstall$297$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在请求 Root 授权…");
        if (this.rootBusy.compareAndSet(false, true)) {
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda148
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m308lambda$renderCertInstall$296$comyuezyucaptureMainActivity();
                }
            }).start();
        } else {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已有 Root 操作进行中");
        }
    }

    /* renamed from: lambda$renderCertInstall$296$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m308lambda$renderCertInstall$296$comyuezyucaptureMainActivity() {
        final RootMode.Result installSystemCert = RootMode.installSystemCert(this.state);
        this.rootBusy.set(false);
        if (installSystemCert.ok) {
            try {
                this.state.prefs().edit().putString("sysCaFp", sha256(this.state.ca.certDer())).apply();
                this.caInstalledFp = null;
            } catch (Exception e) {
            }
        }
        postIfPage("certInstall", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda134
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m307lambda$renderCertInstall$295$comyuezyucaptureMainActivity(installSystemCert);
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$295$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m307lambda$renderCertInstall$295$comyuezyucaptureMainActivity(RootMode.Result result) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(result.ok ? "安装成功，重启目标 App 后生效" : "失败：" + result.output);
        renderCertInstall(0);
    }

    /* renamed from: lambda$renderCertInstall$302$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m314lambda$renderCertInstall$302$comyuezyucaptureMainActivity(View view) {
        confirm("卸载系统证书", "移除 YuCapture 系统 CA 并恢复？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda586
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m313lambda$renderCertInstall$301$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$301$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m313lambda$renderCertInstall$301$comyuezyucaptureMainActivity() {
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda314
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m312lambda$renderCertInstall$300$comyuezyucaptureMainActivity();
            }
        }).start();
    }

    /* renamed from: lambda$renderCertInstall$300$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m312lambda$renderCertInstall$300$comyuezyucaptureMainActivity() {
        final RootMode.Result removeSystemCert = RootMode.removeSystemCert(this.state);
        if (removeSystemCert.ok) {
            this.state.prefs().edit().remove("sysCaFp").apply();
            this.caInstalledFp = null;
        }
        postIfPage("certInstall", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda284
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m311lambda$renderCertInstall$299$comyuezyucaptureMainActivity(removeSystemCert);
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$299$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m311lambda$renderCertInstall$299$comyuezyucaptureMainActivity(RootMode.Result result) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(result.ok ? "已卸载恢复" : "失败：" + result.output);
        renderCertInstall(0);
    }

    /* renamed from: lambda$renderCertInstall$303$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m315lambda$renderCertInstall$303$comyuezyucaptureMainActivity(View view) {
        installCert();
    }

    /* renamed from: lambda$renderCertInstall$304$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m316lambda$renderCertInstall$304$comyuezyucaptureMainActivity(View view) {
        exportCert("der", "YuCapture-CA.crt");
    }

    /* renamed from: lambda$renderCertInstall$305$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m317lambda$renderCertInstall$305$comyuezyucaptureMainActivity(View view) {
        try {
            startActivity(new Intent("android.settings.SECURITY_SETTINGS"));
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("无法打开设置");
        }
    }

    /* renamed from: lambda$renderCertInstall$306$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m318lambda$renderCertInstall$306$comyuezyucaptureMainActivity(View view) {
        exportMagisk();
    }

    /* renamed from: lambda$renderCertInstall$313$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m325lambda$renderCertInstall$313$comyuezyucaptureMainActivity(boolean z, CompoundButton compoundButton, boolean z2) {
        if (z2 == z) {
            return;
        }
        if (z2) {
            confirm("安装系统证书模块", "通过 Root 写入模块目录，重启后生效。可与其他证书模块共存：开机合并全部 CA、去重、失败回滚。\n\n风险与恢复：模块脚本全程 fail-safe，校验失败自动放弃挂载不卡开机。若异常：安全模式（Magisk 自动禁用模块；KernelSU 连按音量减）进管理器禁用本模块，或 Recovery 删除 /data/adb/modules/yucapture-ca，重启恢复。继续？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda144
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m321lambda$renderCertInstall$309$comyuezyucaptureMainActivity();
                }
            });
        } else {
            confirm("卸载模块", "移除 YuCapture CA 模块，重启后恢复？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda145
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m324lambda$renderCertInstall$312$comyuezyucaptureMainActivity();
                }
            });
        }
        compoundButton.setChecked(z);
    }

    /* renamed from: lambda$renderCertInstall$309$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m321lambda$renderCertInstall$309$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在请求 Root 授权…");
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda377
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m320lambda$renderCertInstall$308$comyuezyucaptureMainActivity();
            }
        }).start();
    }

    /* renamed from: lambda$renderCertInstall$308$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m320lambda$renderCertInstall$308$comyuezyucaptureMainActivity() {
        final RootMode.Result installModule = RootMode.installModule(this.state);
        if (installModule.ok) {
            this.moduleStateCache = "installed-enabled";
        }
        postIfPage("certInstall", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda396
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m319lambda$renderCertInstall$307$comyuezyucaptureMainActivity(installModule);
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$307$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m319lambda$renderCertInstall$307$comyuezyucaptureMainActivity(RootMode.Result result) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(result.ok ? "模块已写入，重启设备后生效" : "失败：" + result.output);
        renderCertInstall(2);
    }

    /* renamed from: lambda$renderCertInstall$312$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m324lambda$renderCertInstall$312$comyuezyucaptureMainActivity() {
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda442
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m323lambda$renderCertInstall$311$comyuezyucaptureMainActivity();
            }
        }).start();
    }

    /* renamed from: lambda$renderCertInstall$311$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m323lambda$renderCertInstall$311$comyuezyucaptureMainActivity() {
        final RootMode.Result removeModule = RootMode.removeModule();
        if (removeModule.ok) {
            this.moduleStateCache = "not-installed";
        }
        postIfPage("certInstall", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda317
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m322lambda$renderCertInstall$310$comyuezyucaptureMainActivity(removeModule);
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$310$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m322lambda$renderCertInstall$310$comyuezyucaptureMainActivity(RootMode.Result result) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(result.ok ? "模块已移除，重启后恢复" : "失败：" + result.output);
        renderCertInstall(2);
    }

    /* renamed from: lambda$renderCertInstall$317$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m329lambda$renderCertInstall$317$comyuezyucaptureMainActivity(boolean z, View view) {
        if (z) {
            confirm("移除模块", "移除 YuCapture CA 模块，重启后恢复？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda368
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m328lambda$renderCertInstall$316$comyuezyucaptureMainActivity();
                }
            });
        } else {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("模块未安装");
        }
    }

    /* renamed from: lambda$renderCertInstall$316$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m328lambda$renderCertInstall$316$comyuezyucaptureMainActivity() {
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda161
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m327lambda$renderCertInstall$315$comyuezyucaptureMainActivity();
            }
        }).start();
    }

    /* renamed from: lambda$renderCertInstall$315$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m327lambda$renderCertInstall$315$comyuezyucaptureMainActivity() {
        final RootMode.Result removeModule = RootMode.removeModule();
        if (removeModule.ok) {
            this.moduleStateCache = "not-installed";
        }
        postIfPage("certInstall", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda239
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m326lambda$renderCertInstall$314$comyuezyucaptureMainActivity(removeModule);
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$314$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m326lambda$renderCertInstall$314$comyuezyucaptureMainActivity(RootMode.Result result) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(result.ok ? "已移除，重启后恢复" : "失败：" + result.output);
        renderCertInstall(2);
    }

    /* renamed from: lambda$renderCertInstall$321$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m332lambda$renderCertInstall$321$comyuezyucaptureMainActivity(View view) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在请求 Root 授权实查…");
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda558
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m331lambda$renderCertInstall$320$comyuezyucaptureMainActivity();
            }
        }).start();
    }

    /* renamed from: lambda$renderCertInstall$320$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m331lambda$renderCertInstall$320$comyuezyucaptureMainActivity() {
        this.moduleStateCache = RootMode.moduleStateSu();
        this.conflictCache = RootMode.conflictModulesSu();
        probeSystemCaSu(true);
        postIfPage("certInstall", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda359
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m330lambda$renderCertInstall$319$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$319$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m330lambda$renderCertInstall$319$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("检测完成");
        renderCertInstall(2);
    }

    /* renamed from: lambda$renderCertInstall$325$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m336lambda$renderCertInstall$325$comyuezyucaptureMainActivity(View view) {
        confirm("安装系统证书模块", "通过 Root 写入模块目录，重启后生效，KernelSU 弹窗请点允许。可与其他证书模块共存：开机合并全部 CA、去重、失败回滚。\n\n风险与恢复：模块脚本全程 fail-safe，校验失败自动放弃挂载不卡开机。若异常：安全模式（Magisk 自动禁用模块；KernelSU 连按音量减）进管理器禁用本模块，或 Recovery 删除 /data/adb/modules/yucapture-ca，重启恢复。继续？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda81
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m335lambda$renderCertInstall$324$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$324$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m335lambda$renderCertInstall$324$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在请求 Root 授权…");
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda574
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m334lambda$renderCertInstall$323$comyuezyucaptureMainActivity();
            }
        }).start();
    }

    /* renamed from: lambda$renderCertInstall$323$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m334lambda$renderCertInstall$323$comyuezyucaptureMainActivity() {
        final RootMode.Result installModule = RootMode.installModule(this.state);
        if (installModule.ok) {
            this.moduleStateCache = "installed-enabled";
        }
        postIfPage("certInstall", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda287
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m333lambda$renderCertInstall$322$comyuezyucaptureMainActivity(installModule);
            }
        });
    }

    /* renamed from: lambda$renderCertInstall$322$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m333lambda$renderCertInstall$322$comyuezyucaptureMainActivity(RootMode.Result result) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(result.ok ? "模块已写入，重启设备后生效" : "失败：" + result.output);
        renderCertInstall(2);
    }

    /* JADX WARN: Removed duplicated region for block: B:22:0x01a4  */
    /* JADX WARN: Removed duplicated region for block: B:27:0x0218  */
    /* JADX WARN: Removed duplicated region for block: B:43:0x030f  */
    /* JADX WARN: Removed duplicated region for block: B:46:0x036f  */
    /* JADX WARN: Removed duplicated region for block: B:49:0x0568  */
    /* JADX WARN: Removed duplicated region for block: B:53:0x05bf  */
    /* JADX WARN: Removed duplicated region for block: B:57:0x05c3  */
    /* JADX WARN: Removed duplicated region for block: B:58:0x056c  */
    /* JADX WARN: Removed duplicated region for block: B:63:0x0372  */
    /* JADX WARN: Removed duplicated region for block: B:64:0x031d  */
    /* JADX WARN: Removed duplicated region for block: B:65:0x01a8  */
    /* JADX WARN: Removed duplicated region for block: B:8:0x00d1  */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    void renderSettings(){
        LinearLayout col=pageScaffold("设置","");
        Store.Settings s=state.store.settings;
        col.addView(ui.sectionTitle(this,"主题"));
        //  appearance block: title + current value + 3 icon choices
        LinearLayout themeRow=ui.col(this);
        themeRow.setPadding(ui.dp(this,16),ui.dp(this,8),ui.dp(this,16),ui.dp(this,4));
        LinearLayout themeCol=ui.col(this);
        
        themeCol.addView(ui.tv(this,"外观",15,ui.text,true));
        TextView themeSub=ui.tv(this,state.themeMode.equals("深色")?"暗色":state.themeMode.equals("浅色")?"亮色":"跟随系统",12.5f,ui.sub,false);themeSub.setPadding(0,ui.dp(this,6),0,0);themeCol.addView(themeSub);
        themeRow.addView(themeCol);
        LinearLayout themeBtns=ui.row(this);themeBtns.setPadding(0,ui.dp(this,14),0,ui.dp(this,4));themeRow.addView(themeBtns);
        String[][] themeOpts={{"跟随系统","phone"},{"浅色","sun"},{"深色","moon"}};
        for(String[] opt:themeOpts){
            boolean sel=state.themeMode.equals(opt[0]);
            FrameLayout btn=new FrameLayout(this);
            int bs=ui.dp(this,48);
            LinearLayout.LayoutParams blp=new LinearLayout.LayoutParams(bs,bs);
            blp.rightMargin=ui.dp(this,12);btn.setLayoutParams(blp);
            btn.setBackground(sel?ui.round(this,ui.chip,0,6):null);
            IconView iv=new IconView(this,opt[1],sel?ui.accent:ui.sub,20);
            btn.addView(iv,new FrameLayout.LayoutParams(ui.dp(this,20),ui.dp(this,20),Gravity.CENTER));
            btn.setContentDescription(opt[0]);
            btn.setClickable(true);
            btn.setOnClickListener(v->{
                state.themeMode=opt[0];state.saveSettings();
                ui=new Ui(this,state.themeMode);
                root.setBackgroundColor(ui.bg);applyBarColors();renderSettings();
            });
            themeBtns.addView(btn);
        }
        col.addView(themeRow);
        // accent colour dots grid
        LinearLayout accCol=ui.col(this);
        accCol.setPadding(ui.dp(this,16),ui.dp(this,10),ui.dp(this,16),ui.dp(this,2));
        accCol.addView(ui.tv(this,"强调色",15,ui.text,true));
        TextView accSub=ui.tv(this,"橙色".equals(s.accentName)?"默认":s.accentName.startsWith("#")?"自定义 "+s.accentName:s.accentName,12.5f,ui.sub,false);accSub.setPadding(0,ui.dp(this,6),0,0);accCol.addView(accSub);
        col.addView(accCol);
        LinearLayout dots=ui.row(this);
        dots.setPadding(ui.dp(this,12),ui.dp(this,10),ui.dp(this,12),ui.dp(this,2));
        int dotIdx=0;
        for(String name:Ui.ACCENT_NAMES){
            if(dotIdx>0&&dotIdx%7==0){col.addView(dots);dots=ui.row(this);
                dots.setPadding(ui.dp(this,12),ui.dp(this,6),ui.dp(this,12),ui.dp(this,14));}
            dotIdx++;
            boolean sel=name.equals(s.accentName);
            FrameLayout dot=new FrameLayout(this);
            int ds=ui.dp(this,36);
            LinearLayout.LayoutParams dlp=new LinearLayout.LayoutParams(ds,ds);
            dlp.rightMargin=ui.dp(this,12);dot.setLayoutParams(dlp);
            dot.setBackground(sel?ui.round(this,ui.chip,0,6):null);
            View disc=new View(this);
            android.graphics.drawable.GradientDrawable discG=new android.graphics.drawable.GradientDrawable();discG.setShape(android.graphics.drawable.GradientDrawable.OVAL);discG.setColor(Ui.accentPair(name,ui.dark)[0]);disc.setBackground(discG);
            dot.addView(disc,new FrameLayout.LayoutParams(ui.dp(this,17),ui.dp(this,17),Gravity.CENTER));
            dot.setContentDescription("强调色 "+name);
            dot.setClickable(true);
            dot.setOnClickListener(v->{
                s.accentName=name;Ui.accentName=name;state.saveSettings();
                ui=new Ui(this,state.themeMode);
                root.setBackgroundColor(ui.bg);applyBarColors();renderSettings();
            });
            dots.addView(dot);
        }
        FrameLayout customDot=new FrameLayout(this);
        int cds=ui.dp(this,36);
        LinearLayout.LayoutParams cdlp=new LinearLayout.LayoutParams(cds,cds);
        cdlp.rightMargin=ui.dp(this,12);customDot.setLayoutParams(cdlp);
        customDot.setBackground(s.accentName.startsWith("#")?ui.round(this,ui.chip,0,6):null);
        View rainbow=new View(this);
        android.graphics.drawable.GradientDrawable rg=new android.graphics.drawable.GradientDrawable(
            android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT,
            new int[]{0xFFE53935,0xFFFB8C00,0xFFFDD835,0xFF43A047,0xFF1E88E5,0xFF8E24AA});
        rg.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        rainbow.setBackground(rg);
        customDot.addView(rainbow,new FrameLayout.LayoutParams(ui.dp(this,17),ui.dp(this,17),Gravity.CENTER));
        customDot.setContentDescription("自定义强调色");
        customDot.setClickable(true);
        customDot.setOnClickListener(v->inputDialogValid("自定义强调色（#RRGGBB）",
            s.accentName.startsWith("#")?s.accentName:"#FCB334",hex->{
            String hx=hex.trim();
            if(!hx.matches("#[0-9a-fA-F]{6}"))return "颜色格式应为 #RRGGBB";
            s.accentName=hx.toUpperCase();Ui.accentName=s.accentName;state.saveSettings();
            ui=new Ui(this,state.themeMode);root.setBackgroundColor(ui.bg);applyBarColors();renderSettings();
            return null;
        }));
        dots.addView(customDot);
        col.addView(dots);
        col.addView(dropdownRow("代码配色",s.codeColor?"Atom One":"关",()->{
            String[] items={"Atom One","关"};
            dialogBuilder().setTitle("代码配色")
                .setSingleChoiceItems(items,s.codeColor?0:1,(d,w)->{
                    s.codeColor=w==0;state.saveSettings();d.dismiss();renderSettings();
                }).show();
        }));
        col.addView(dropdownRow("显示缩放",Math.round(s.displayScale*100)+"%",()->{
            String[] items={"90%","100%","110%","120%"};
            float[] vals={0.9f,1.0f,1.1f,1.2f};
            int cur=1;for(int k=0;k<vals.length;k++)if(Math.abs(vals[k]-s.displayScale)<0.01f)cur=k;
            dialogBuilder().setTitle("显示缩放")
                .setSingleChoiceItems(items,cur,(d,w)->{
                    s.displayScale=vals[w];Ui.scale=vals[w];state.saveSettings();d.dismiss();renderSettings();
                }).show();
        }));
        col.addView(ui.sectionTitle(this,"视图 & 交互"));
        col.addView(switchRow2("滑动删除","向左滑动来快速删除列表项。",s.swipeDelete,v->{s.swipeDelete=v;state.saveSettings();}));
        col.addView(switchRow2("画中画模式","在记录流量时如果应用退回到后台，将会显示一个迷你悬浮窗。",s.pipOn,v->{s.pipOn=v;state.saveSettings();}));
        col.addView(switchRow2("表格模式","在请求和响应中优先使用表格模式显示数据，例如参数、头部等。",s.tableMode,v->{s.tableMode=v;state.saveSettings();}));
        col.addView(switchRow2("URL输入提示","在集合中输入地址时，根据历史记录自动提示。",s.urlHint,v->{s.urlHint=v;state.saveSettings();}));
        col.addView(switchRow("预览模式（紧凑行高）",s.previewCompact,v->{s.previewCompact=v;state.saveSettings();}));
        col.addView(switchRow("HTTP 报文模式（详情默认原始报文）",s.rawMode,v->{s.rawMode=v;state.saveSettings();}));
        col.addView(ui.sectionTitle(this,"特性"));
        col.addView(switchRow2("自动调试","启动应用时自动开始调试。",s.autoCapture,v->{s.autoCapture=v;state.saveSettings();}));
        col.addView(switchRow2("调试日志","记录连接、直通与失败原因（最多 500 条）。",s.debugLogOn,v->{s.debugLogOn=v;state.saveSettings();}));
        col.addView(ui.menuRow(this,"history","查看调试日志",state.store.debugLog.size()+" 条",()->gotoPage("debuglog")));
        col.addView(ui.sectionTitle(this,"安全"));
        col.addView(switchRow2("数据脱敏","导出/分享HAR、MCP 与报告中打码；复制cURL/代码、Postman导出不打码。",s.maskData,v->{s.maskData=v;state.saveSettings();}));
        col.addView(switchRow2("本机监听","代理仅监听 127.0.0.1，局域网设备无法连接（重启抓包生效）。",s.localOnly,v->{s.localOnly=v;state.saveSettings();}));
        col.addView(ui.sectionTitle(this,"抓包"));
        col.addView(switchRow("增强模式（HTTPS 解密）",s.decrypt,v->{s.decrypt=v;state.saveSettings();}));
        col.addView(switchRow("拦截 QUIC（UDP 443 回退 TCP，仅 VPN+增强模式）",s.blockQuic,v->{s.blockQuic=v;state.saveSettings();}));
        col.addView(ui.menuRow(this,"signal","代理端口",proxyPortLabel(),this::portDialog));
        col.addView(ui.menuRow(this,"plane","记录模式",state.mode,this::modeDialog));
        col.addView(ui.menuRow(this,"grid","应用程序",s.captureAllApps?"全部":(s.appsExcludeMode?"排除 ":"只抓 ")+s.selectedApps.size()+" 个",()->gotoPage("apps")));
        col.addView(ui.menuRow(this,"shield","SSL代理",s.sslProfile,()->gotoPage("ssl")));
        col.addView(ui.menuRow(this,"bulb","自动高亮",s.highlightOn?"开":"关",()->gotoPage("highlight")));
        col.addView(ui.menuRow(this,"edit","改写规则与断点",state.store.rules.rules.size()+" 条",()->gotoPage("rules")));
        col.addView(ui.sectionTitle(this,"存储"));
        col.addView(ui.menuRow(this,"history","历史记录占用",Query.humanSize(state.historyBytes()),null));
        col.addView(ui.menuRow(this,"list","记录上限（超出删最旧非收藏）",String.valueOf(s.maxRecords),()->
            inputDialogValid("记录上限（100-50000）",String.valueOf(s.maxRecords),v->{
                try{
                    int n=Integer.parseInt(v.trim());
                    if(n<100||n>50000)return "记录上限需在 100-50000";
                    s.maxRecords=n;state.saveSettings();
                    int trimmed=state.store.trimToCap();
                    renderSettings();
                    showNotice("记录上限已设为 "+n+(trimmed>0?"，已立即删最旧非收藏 "+trimmed+" 条":""));
                    return null;
                }catch(Exception e){return "数值无效";}
            })));
        col.addView(ui.menuRow(this,"trash","清空全部历史","",()->
            confirm("清空历史","删除全部历史会话、收藏与 API 集合？",()->{
                if(state.capturing){showNotice("抓包中不能清空历史（会自动保存复活），请先停止抓包");return;}
                File[] fs=state.historyDir.listFiles();
                int fail=0;
                if(fs!=null)for(File f:fs)
                    if(!f.getName().equals("rules.bin")&&!f.delete())fail++;
                state.store.records.clear();
                state.store.settings.apiFolders.clear();state.saveSettings();
                historyRecords=null;historySessionId=0;
                apiItemsCache=null;invalidateFavorites();deletedStack.clear();
                showNotice(fail==0?"已清空":"有 "+fail+" 个文件删除失败，请重试");
                renderSettings();
            })));
        col.addView(ui.sectionTitle(this,"其他"));
        col.addView(ui.menuRow(this,"shield","证书管理","",()->gotoPage("cert")));
        col.addView(ui.menuRow(this,"shield","SSL证书（客户端证书/上游信任）","",()->gotoPage("sslcert")));
        col.addView(ui.sectionTitle(this,"关于"));
        col.addView(ui.menuRow(this,"info","版本","0.1.0",null));
        col.addView(ui.menuRow(this,"file","文档","",()->gotoPage("about")));
        col.addView(ui.sectionTitle(this,"风险操作"));
        LinearLayout risk=ui.col(this);
        risk.setBackground(ui.round(this,0x00000000,0xFFB00020,6));
        LinearLayout.LayoutParams rlp=new LinearLayout.LayoutParams(-1,-2);
        rlp.setMargins(ui.dp(this,12),ui.dp(this,4),ui.dp(this,12),ui.dp(this,16));
        risk.setLayoutParams(rlp);
        risk.addView(ui.menuRow(this,"trash","清除缓存",Query.humanSize(dirBytes(getCacheDir())),()->
            confirm("清除缓存","删除分享临时文件等缓存？历史记录、收藏与集合不受影响。",()->{
                deleteTree(getCacheDir());
                showNotice("缓存已清除");renderSettings();
            })));
        risk.addView(ui.menuRow(this,"refresh","重置应用","",()->
            confirm("重置应用","将停止抓包与 MCP 服务，删除全部历史、规则、设置、客户端/服务端证书与上游信任 CA 并恢复默认；根 CA 证书保留。继续？",
                    this::resetApp)));
        col.addView(risk);
    }

    /* renamed from: lambda$renderSettings$326$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m461lambda$renderSettings$326$comyuezyucaptureMainActivity(String[] strArr, View view) {
        this.state.themeMode = strArr[0];
        this.state.saveSettings();
        this.ui = new Ui(this, this.state.themeMode);
        this.root.setBackgroundColor(this.ui.bg);
        applyBarColors();
        renderSettings();
    }

    /* renamed from: lambda$renderSettings$327$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m462lambda$renderSettings$327$comyuezyucaptureMainActivity(Store.Settings settings, String str, View view) {
        settings.accentName = str;
        Ui.accentName = str;
        this.state.saveSettings();
        this.ui = new Ui(this, this.state.themeMode);
        this.root.setBackgroundColor(this.ui.bg);
        applyBarColors();
        renderSettings();
    }

    /* renamed from: lambda$renderSettings$329$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m464lambda$renderSettings$329$comyuezyucaptureMainActivity(final Store.Settings settings, View view) {
        inputDialogValid("自定义强调色（#RRGGBB）", settings.accentName.startsWith("#") ? settings.accentName : "#FCB334", new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda385
            @Override // java.util.function.Function
            public final Object apply(Object obj) {
                return MainActivity.this.m463lambda$renderSettings$328$comyuezyucaptureMainActivity(settings, (String) obj);
            }
        });
    }

    /* renamed from: lambda$renderSettings$328$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ String m463lambda$renderSettings$328$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        String trim = str.trim();
        if (!trim.matches("#[0-9a-fA-F]{6}")) {
            return "颜色格式应为 #RRGGBB";
        }
        settings.accentName = trim.toUpperCase();
        Ui.accentName = settings.accentName;
        this.state.saveSettings();
        this.ui = new Ui(this, this.state.themeMode);
        this.root.setBackgroundColor(this.ui.bg);
        applyBarColors();
        renderSettings();
        return null;
    }

    /* renamed from: lambda$renderSettings$331$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m466lambda$renderSettings$331$comyuezyucaptureMainActivity(final Store.Settings settings) {
        dialogBuilder().setTitle("代码配色").setSingleChoiceItems(new String[]{"Atom One", "关"}, !settings.codeColor ? 1 : 0, new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda336
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m465lambda$renderSettings$330$comyuezyucaptureMainActivity(settings, dialogInterface, i);
            }
        }).show();
    }

    /* renamed from: lambda$renderSettings$330$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m465lambda$renderSettings$330$comyuezyucaptureMainActivity(Store.Settings settings, DialogInterface dialogInterface, int i) {
        settings.codeColor = i == 0;
        this.state.saveSettings();
        dialogInterface.dismiss();
        renderSettings();
    }

    /* renamed from: lambda$renderSettings$333$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m468lambda$renderSettings$333$comyuezyucaptureMainActivity(final Store.Settings settings) {
        String[] strArr = {"90%", "100%", "110%", "120%"};
        final float[] fArr = {0.9f, 1.0f, 1.1f, 1.2f};
        int i = 1;
        for (int i2 = 0; i2 < 4; i2++) {
            if (Math.abs(fArr[i2] - settings.displayScale) < 0.01f) {
                i = i2;
            }
        }
        dialogBuilder().setTitle("显示缩放").setSingleChoiceItems(strArr, i, new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda4
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i3) {
                MainActivity.this.m467lambda$renderSettings$332$comyuezyucaptureMainActivity(settings, fArr, dialogInterface, i3);
            }
        }).show();
    }

    /* renamed from: lambda$renderSettings$332$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m467lambda$renderSettings$332$comyuezyucaptureMainActivity(Store.Settings settings, float[] fArr, DialogInterface dialogInterface, int i) {
        settings.displayScale = fArr[i];
        Ui.scale = fArr[i];
        this.state.saveSettings();
        dialogInterface.dismiss();
        renderSettings();
    }

    /* renamed from: lambda$renderSettings$334$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m469lambda$renderSettings$334$comyuezyucaptureMainActivity() {
        dialogBuilder().setTitle("语言").setMessage("当前版本仅提供简体中文界面。").setPositiveButton("好", (DialogInterface.OnClickListener) null).show();
    }

    /* renamed from: lambda$renderSettings$335$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m470lambda$renderSettings$335$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.swipeDelete = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$336$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m471lambda$renderSettings$336$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.pipOn = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$337$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m472lambda$renderSettings$337$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.tableMode = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$338$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m473lambda$renderSettings$338$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.urlHint = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$339$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m474lambda$renderSettings$339$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.previewCompact = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$340$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m475lambda$renderSettings$340$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.rawMode = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$341$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m476lambda$renderSettings$341$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.autoCapture = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$342$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m477lambda$renderSettings$342$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.debugLogOn = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$343$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m478lambda$renderSettings$343$comyuezyucaptureMainActivity() {
        gotoPage("debuglog");
    }

    /* renamed from: lambda$renderSettings$344$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m479lambda$renderSettings$344$comyuezyucaptureMainActivity() {
        dialogBuilder().setTitle("更新提示").setMessage("YuCapture 纯本地运行，无账号、无更新服务器，不会联网检查新版本。新版本由开发者打包交付，覆盖安装即可（正式签名一致，不用卸载旧版）。").setPositiveButton("好", (DialogInterface.OnClickListener) null).show();
    }


    /* renamed from: lambda$renderSettings$346$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m481lambda$renderSettings$346$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.maskData = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$347$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m482lambda$renderSettings$347$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.localOnly = bool.booleanValue();
        this.state.saveSettings();
    }


    /* renamed from: lambda$renderSettings$350$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m485lambda$renderSettings$350$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.decrypt = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$351$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m486lambda$renderSettings$351$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.blockQuic = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderSettings$352$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m487lambda$renderSettings$352$comyuezyucaptureMainActivity() {
        gotoPage("apps");
    }

    /* renamed from: lambda$renderSettings$353$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m488lambda$renderSettings$353$comyuezyucaptureMainActivity() {
        gotoPage("ssl");
    }

    /* renamed from: lambda$renderSettings$354$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m489lambda$renderSettings$354$comyuezyucaptureMainActivity() {
        gotoPage("highlight");
    }

    /* renamed from: lambda$renderSettings$355$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m490lambda$renderSettings$355$comyuezyucaptureMainActivity() {
        gotoPage("rules");
    }

    /* renamed from: lambda$renderSettings$357$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m492lambda$renderSettings$357$comyuezyucaptureMainActivity(final Store.Settings settings) {
        inputDialogValid("记录上限（100-50000）", String.valueOf(settings.maxRecords), new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda531
            @Override // java.util.function.Function
            public final Object apply(Object obj) {
                return MainActivity.this.m491lambda$renderSettings$356$comyuezyucaptureMainActivity(settings, (String) obj);
            }
        });
    }

    /* renamed from: lambda$renderSettings$356$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ String m491lambda$renderSettings$356$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        try {
            int parseInt = Integer.parseInt(str.trim());
            if (parseInt >= 100 && parseInt <= 50000) {
                settings.maxRecords = parseInt;
                this.state.saveSettings();
                int trimToCap = this.state.store.trimToCap();
                renderSettings();
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("记录上限已设为 " + parseInt + (trimToCap > 0 ? "，已立即删最旧非收藏 " + trimToCap + " 条" : ""));
                return null;
            }
            return "记录上限需在 100-50000";
        } catch (Exception e) {
            return "数值无效";
        }
    }

    /* renamed from: lambda$renderSettings$359$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m494lambda$renderSettings$359$comyuezyucaptureMainActivity() {
        confirm("清空历史", "删除全部历史会话、收藏与 API 集合？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda611
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m493lambda$renderSettings$358$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderSettings$358$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m493lambda$renderSettings$358$comyuezyucaptureMainActivity() {
        if (this.state.capturing) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("抓包中不能清空历史（会自动保存复活），请先停止抓包");
            return;
        }
        File[] listFiles = this.state.historyDir.listFiles();
        int i = 0;
        if (listFiles != null) {
            int length = listFiles.length;
            int i2 = 0;
            while (i < length) {
                File file = listFiles[i];
                if (!file.getName().equals("rules.bin") && !file.delete()) {
                    i2++;
                }
                i++;
            }
            i = i2;
        }
        this.state.store.records.clear();
        this.state.store.settings.apiFolders.clear();
        this.state.saveSettings();
        this.historyRecords = null;
        this.historySessionId = 0L;
        this.apiItemsCache = null;
        invalidateFavorites();
        this.deletedStack.clear();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(i == 0 ? "已清空" : "有 " + i + " 个文件删除失败，请重试");
        renderSettings();
    }

    /* renamed from: lambda$renderSettings$362$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m497lambda$renderSettings$362$comyuezyucaptureMainActivity() {
        gotoPage("cert");
    }

    /* renamed from: lambda$renderSettings$363$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m498lambda$renderSettings$363$comyuezyucaptureMainActivity() {
        gotoPage("sslcert");
    }

    /* renamed from: lambda$renderSettings$364$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m499lambda$renderSettings$364$comyuezyucaptureMainActivity() {
        gotoPage("about");
    }

    /* renamed from: lambda$renderSettings$367$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m502lambda$renderSettings$367$comyuezyucaptureMainActivity() {
        confirm("清除缓存", "删除分享临时文件等缓存？历史记录、收藏与集合不受影响。", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda512
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m501lambda$renderSettings$366$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderSettings$366$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m501lambda$renderSettings$366$comyuezyucaptureMainActivity() {
        deleteTree(getCacheDir());
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("缓存已清除");
        renderSettings();
    }

    /* renamed from: lambda$renderSettings$368$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m503lambda$renderSettings$368$comyuezyucaptureMainActivity() {
        confirm("重置应用", "将停止抓包与 MCP 服务，删除全部历史、规则、设置、客户端/服务端证书与上游信任 CA 并恢复默认；根 CA 证书保留。继续？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda61
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.resetApp();
            }
        });
    }

    static long dirBytes(File file) {
        long j = 0;
        if (file == null || !file.exists()) {
            return 0L;
        }
        if (file.isFile()) {
            return file.length();
        }
        File[] listFiles = file.listFiles();
        if (listFiles != null) {
            for (File file2 : listFiles) {
                j += dirBytes(file2);
            }
        }
        return j;
    }

    void resetApp() {
        try {
            this.state.mcpServer.stop();
        } catch (Exception e) {
        }
        boolean z = this.state.capturing;
        this.state.capturing = false;
        this.state.captureStart = 0L;
        if (z) {
            try {
                startService(new Intent(this, (Class<?>) CaptureService.class).setAction(CaptureService.ACTION_STOP));
            } catch (Exception e2) {
            }
        }
        try {
            this.state.proxy.stop();
        } catch (Exception e3) {
        }
        Iterator it = new ArrayList(this.state.store.rules.pendings).iterator();
        while (it.hasNext()) {
            this.state.store.rules.decide((Rules.Pending) it.next(), "放行");
        }
        this.state.store.clear();
        this.state.store.sessionBypass.clear();
        this.state.store.currentSessionId = 0L;
        this.state.store.sessionStart = 0L;
        this.state.store.rules.rules.clear();
        this.state.store.rules.pendings.clear();
        this.state.store.rules.breakpointsOn = true;
        this.state.store.rules.breakpointTimeoutSec = 60;
        synchronized (this.state.store.debugLog) {
            this.state.store.debugLog.clear();
        }
        this.historyRecords = null;
        this.historySessionId = 0L;
        invalidateFavorites();
        this.apiItemsCache = null;
        resetApiDraft(false);
        this.apiTabs.clear();
        this.tabsLoaded = false;
        this.activeTab = -1;
        this.apiAuthType = "无";
        this.apiAuthVal = "";
        this.apiDoc = "";
        new File(getFilesDir(), "tabs.json").delete();
        new File(getFilesDir(), "tabs.json.bak").delete();
        this.apiFolder = "全部";
        this.apiDetail = false;
        this.apiComposerOpen = false;
        this.pendingP12Password = "";
        this.upstreamHostDraft = null;
        this.upstreamPortDraft = null;
        this.reverseRulesDraft = null;
        this.ruleSearch = "";
        this.pageScrollY.clear();
        this.caInstalledFp = null;
        this.moduleStateCache = "";
        this.conflictCache = "";
        this.discoveredPeers.clear();
        this.viewRecords = new ArrayList();
        this.detail = null;
        this.filter = new Query.Filter();
        this.searchOpen = false;
        this.deletedStack.clear();
        File[] listFiles = this.state.historyDir.listFiles();
        if (listFiles != null) {
            for (File file : listFiles) {
                file.delete();
            }
        }
        deleteTree(new File(getCacheDir(), "share"));
        deleteTree(new File(getFilesDir(), "maplocal"));
        new File(getFilesDir(), "ssl-client.p12").delete();
        new File(getFilesDir(), "ssl-trust.crt").delete();
        new File(getFilesDir(), "ssl-server.p12").delete();
        this.state.prefs().edit().clear().commit();
        this.state.loadSettings();
        this.state.store.settings.darkTheme = true;
        this.state.loadSslCerts();
        this.pageStack.clear();
        Ui.scale = this.state.store.settings.displayScale;
        Ui.accentName = this.state.store.settings.accentName;
        this.ui = new Ui(this, this.state.themeMode);
        this.root.setBackgroundColor(this.ui.bg);
        applyBarColors();
        renderHome(true);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已重置");
    }

    static void deleteTree(File file) {
        if (file == null || !file.exists()) {
            return;
        }
        File[] listFiles = file.listFiles();
        if (listFiles != null) {
            for (File file2 : listFiles) {
                deleteTree(file2);
            }
        }
        file.delete();
    }

    View dropdownRow(String str, String str2, final Runnable runnable) {
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f));
        col.addView(this.ui.tv(this, str, 15.0f, this.ui.text, true));
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this,14.0f), this.ui.dp(this, 11.0f), this.ui.dp(this,14.0f), this.ui.dp(this, 11.0f));
        row.setBackground(this.ui.round(this,this.ui.surface,this.ui.line,10.0f));
        TextView tv = this.ui.tv(this, str2, 14.5f, this.ui.text, false);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        row.addView(new IconView(this, "tri-fill", this.ui.sub, 16.0f));
        LinearLayout col2 = this.ui.col(this);
        col2.setLayoutParams(new LinearLayout.LayoutParams(-1, -2));
        LinearLayout.LayoutParams _dlp=(LinearLayout.LayoutParams)col2.getLayoutParams();_dlp.topMargin=this.ui.dp(this,8.0f);col2.setLayoutParams(_dlp);
        col2.addView(row);
        col.addView(col2);
        col.setClickable(true);
        col.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda47
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                runnable.run();
            }
        });
        return col;
    }

    View switchRow(String str, boolean z, final Consumer<Boolean> consumer) {
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 8.0f));
        row.setMinimumHeight(this.ui.dp(this,48.0f));
        TextView tv = this.ui.tv(this, str, 15.0f, this.ui.text, false);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        final Switch switchView = this.ui.switchView(this, z);
        switchView.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda319
            @Override // android.widget.CompoundButton.OnCheckedChangeListener
            public final void onCheckedChanged(CompoundButton compoundButton, boolean z2) {
                consumer.accept(Boolean.valueOf(z2));
            }
        });
        row.addView(switchView);
        row.setClickable(true);
        row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda320
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                Switch r0 = switchView;
                r0.setChecked(!r0.isChecked());
            }
        });
        return row;
    }

    View switchRow2(String str, String str2, boolean z, final Consumer<Boolean> consumer) {
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 8.0f));
        row.setMinimumHeight(this.ui.dp(this,52.0f));
        LinearLayout col = this.ui.col(this);
        col.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        col.addView(this.ui.tv(this, str, 15.0f, this.ui.text, false));
        TextView tv = this.ui.tv(this, str2, 13.0f, this.ui.sub, false);
        tv.setPadding(0, this.ui.dp(this, 4.0f), this.ui.dp(this, 16.0f), 0);
        col.addView(tv);
        row.addView(col);
        final Switch switchView = this.ui.switchView(this, z);
        switchView.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda273
            @Override // android.widget.CompoundButton.OnCheckedChangeListener
            public final void onCheckedChanged(CompoundButton compoundButton, boolean z2) {
                consumer.accept(Boolean.valueOf(z2));
            }
        });
        row.addView(switchView);
        row.setClickable(true);
        row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda274
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                Switch r0 = switchView;
                r0.setChecked(!r0.isChecked());
            }
        });
        return row;
    }

    LinearLayout appRow(ApplicationInfo applicationInfo, boolean z, final Runnable runnable, Runnable runnable2) {
        String valueOf;
        PackageManager packageManager = getPackageManager();
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 10.0f));
        FrameLayout frameLayout = new FrameLayout(this);
        int dp = this.ui.dp(this, 50.0f);
        frameLayout.setLayoutParams(new LinearLayout.LayoutParams(dp, dp));
        ImageView imageView = new ImageView(this);
        imageView.setLayoutParams(new FrameLayout.LayoutParams(dp, dp));
        try {
            imageView.setImageDrawable(packageManager.getApplicationIcon(applicationInfo));
        } catch (Exception e) {
            try {
                List<ResolveInfo> queryIntentActivities = packageManager.queryIntentActivities(new Intent("android.intent.action.MAIN").addCategory("android.intent.category.LAUNCHER").setPackage(applicationInfo.packageName), 0);
                if (!queryIntentActivities.isEmpty()) {
                    imageView.setImageDrawable(queryIntentActivities.get(0).loadIcon(packageManager));
                }
            } catch (Exception e2) {
            }
        }
        frameLayout.addView(imageView);
        Store.Settings settings = this.state.store.settings;
        if (z && settings.appsExcludeMode) {
            View view = new View(this);
            view.setBackgroundColor(-1442840576);
            view.setLayoutParams(new FrameLayout.LayoutParams(dp, dp));
            frameLayout.addView(view);
            IconView iconView = new IconView(this, "ban", -1, 30.0f);
            iconView.setLayoutParams(new FrameLayout.LayoutParams(this.ui.dp(this, 30.0f), this.ui.dp(this, 30.0f), 17));
            frameLayout.addView(iconView);
        }
        row.addView(frameLayout);
        LinearLayout col = this.ui.col(this);
        col.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        col.setPadding(this.ui.dp(this, 12.0f), 0, 0, 0);
        try {
            valueOf = String.valueOf(packageManager.getApplicationLabel(applicationInfo));
        } catch (Exception e3) {
            valueOf = applicationInfo.nonLocalizedLabel == null ? applicationInfo.packageName : String.valueOf(applicationInfo.nonLocalizedLabel);
        }
        if (valueOf == null || valueOf.isEmpty() || valueOf.equals("null")) {
            valueOf = applicationInfo.packageName;
        }
        TextView tv = this.ui.tv(this, valueOf, 16.0f, this.ui.text, false);
        tv.setSingleLine(true);
        tv.setEllipsize(TextUtils.TruncateAt.END);
        col.addView(tv);
        TextView tv2 = this.ui.tv(this, applicationInfo.packageName, 13.5f, this.ui.sub, false);
        tv2.setSingleLine(true);
        tv2.setEllipsize(TextUtils.TruncateAt.END);
        col.addView(tv2);
        row.addView(col);
        if (runnable2 != null) {
            row.addView(iconBtn("minus-circle", this.ui.sub, runnable2));
        }
        if (runnable != null) {
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda607
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    runnable.run();
                }
            });
        }
        return row;
    }

    ApplicationInfo resolveAppInfo(String str) {
        PackageManager packageManager = getPackageManager();
        try {
            return packageManager.getApplicationInfo(str, 0);
        } catch (Exception e) {
            try {
                for (ResolveInfo resolveInfo : packageManager.queryIntentActivities(new Intent("android.intent.action.MAIN").addCategory("android.intent.category.LAUNCHER"), 0)) {
                    if (resolveInfo.activityInfo != null && str.equals(resolveInfo.activityInfo.packageName) && resolveInfo.activityInfo.applicationInfo != null) {
                        return resolveInfo.activityInfo.applicationInfo;
                    }
                }
                return null;
            } catch (Exception e2) {
                return null;
            }
        }
    }

    void renderApps() {
        LinearLayout pageScaffold = pageScaffold("应用程序", "");
        final Store.Settings settings = this.state.store.settings;
        this.scaffoldBar.addView(iconBtn("ban", settings.appsExcludeMode ? this.ui.accent : this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda104
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m272lambda$renderApps$375$comyuezyucaptureMainActivity(settings);
            }
        }));
        this.scaffoldBar.addView(iconBtn("plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda105
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m273lambda$renderApps$376$comyuezyucaptureMainActivity();
            }
        }));
        if (settings.selectedApps.isEmpty()) {
            TextView tv = this.ui.tv(this, settings.appsExcludeMode ? "排除模式：未指定排除应用，将接收全部流量" : "未指定应用将会接收到全部流量", 15.0f, this.ui.sub, false);
            tv.setGravity(17);
            LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(-1, -2);
            layoutParams.topMargin = this.ui.dp(this, 268.0f);
            tv.setLayoutParams(layoutParams);
            pageScaffold.addView(tv);
            return;
        }
        final PackageManager packageManager = getPackageManager();
        ArrayList<String> arrayList = new ArrayList(settings.selectedApps);
        HashMap hashMap = new HashMap();
        for (String str : arrayList) {
            ApplicationInfo resolveAppInfo = resolveAppInfo(str);
            if (resolveAppInfo != null) {
                hashMap.put(str, resolveAppInfo);
            }
        }
        arrayList.sort(new Comparator() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda106
            @Override // java.util.Comparator
            public final int compare(Object obj, Object obj2) {
                return MainActivity.lambda$renderApps$377(hashMap, packageManager, (String) obj, (String) obj2);
            }
        });
        for (String str2 : arrayList) {
            ApplicationInfo applicationInfo = (ApplicationInfo) hashMap.get(str2);
            if (applicationInfo == null) {
                applicationInfo = new ApplicationInfo();
                applicationInfo.packageName = str2;
                applicationInfo.nonLocalizedLabel = str2;
            }
            Runnable runnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda107
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m274lambda$renderApps$378$comyuezyucaptureMainActivity(settings, str2);
                }
            };
            pageScaffold.addView(swipeLeftRemove(appRow(applicationInfo, true, null, runnable), runnable));
            View hairline = this.ui.hairline(this);
            LinearLayout.LayoutParams layoutParams2 = new LinearLayout.LayoutParams(-1, Math.max(1, this.ui.dp(this, 0.6f)));
            layoutParams2.leftMargin = this.ui.dp(this, 12.0f);
            layoutParams2.rightMargin = this.ui.dp(this, 12.0f);
            hairline.setLayoutParams(layoutParams2);
            pageScaffold.addView(hairline);
        }
    }

    /* renamed from: lambda$renderApps$375$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m272lambda$renderApps$375$comyuezyucaptureMainActivity(Store.Settings settings) {
        settings.appsExcludeMode = !settings.appsExcludeMode;
        settings.captureAllApps = settings.selectedApps.isEmpty() && !settings.appsExcludeMode;
        this.state.saveSettings();
        renderApps();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity((settings.appsExcludeMode ? "排除模式：列表中的应用不抓，其余全抓" : "只抓模式：只抓列表中的应用") + (this.state.capturing ? "（重启抓包生效）" : ""));
    }

    /* renamed from: lambda$renderApps$376$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m273lambda$renderApps$376$comyuezyucaptureMainActivity() {
        gotoPage("appsAdd");
    }

    static /* synthetic */ int lambda$renderApps$377(Map map, PackageManager packageManager, String str, String str2) {
        ApplicationInfo applicationInfo = (ApplicationInfo) map.get(str);
        ApplicationInfo applicationInfo2 = (ApplicationInfo) map.get(str2);
        if (applicationInfo != null) {
            str = String.valueOf(packageManager.getApplicationLabel(applicationInfo));
        }
        if (applicationInfo2 != null) {
            str2 = String.valueOf(packageManager.getApplicationLabel(applicationInfo2));
        }
        return str.compareTo(str2);
    }

    /* renamed from: lambda$renderApps$378$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m274lambda$renderApps$378$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        settings.selectedApps.remove(str);
        settings.captureAllApps = settings.selectedApps.isEmpty() && !settings.appsExcludeMode;
        this.state.saveSettings();
        renderApps();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已移除 " + str + (this.state.capturing ? "（重启抓包生效）" : ""));
    }

    void renderAppsAdd() {
        renderAppsAdd(false);
    }

    void renderAppsAdd(final boolean z) {
        int i = this.appsAddGen + 1;
        this.appsAddGen = i;
        this.pageBox.removeAllViews();
        LinearLayout linearLayout = topBar("", null);
        this.scaffoldBar = linearLayout;
        linearLayout.addView(iconBtn("back", this.ui.text, this::goBack));
        final Store.Settings settings = this.state.store.settings;
        final EditText editText = new EditText(this);
        editText.setHint("请输入应用名或包名");
        editText.setHintTextColor(this.ui.sub);
        editText.setText(this.appsSearch);
        editText.setSelection(this.appsSearch.length());
        editText.setTextColor(this.ui.text);
        editText.setTextSize(Ui.scale * 16.0f);
        editText.setSingleLine(true);
        editText.setBackground(null);
        editText.setPadding(this.ui.dp(this, 12.0f), 0, 0, 0);
        editText.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        linearLayout.addView(editText);
        linearLayout.addView(iconBtn("eye", this.appsShowSystem ? this.ui.accent : this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda190
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m275lambda$renderAppsAdd$379$comyuezyucaptureMainActivity();
            }
        }));
        linearLayout.addView(iconBtn("refresh", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda191
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m276lambda$renderAppsAdd$380$comyuezyucaptureMainActivity();
            }
        }));
        this.pageBox.addView(linearLayout);
        final LinearLayout col = this.ui.col(this);
        col.setPadding(0, this.ui.dp(this, 6.0f), 0, this.ui.dp(this, 24.0f));
        this.pageBox.addView(scroll(col));
        final LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), 0, 0);
        ProgressBar progressBar = new ProgressBar(this);
        progressBar.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 18.0f), this.ui.dp(this, 18.0f)));
        progressBar.getIndeterminateDrawable().setColorFilter(this.ui.accent, PorterDuff.Mode.SRC_IN);
        row.addView(progressBar);
        TextView tv = this.ui.tv(this, "正在加载应用列表...", 14.0f, this.ui.sub, false);
        tv.setPadding(this.ui.dp(this, 10.0f), 0, 0, 0);
        row.addView(tv);
        col.addView(row);
        final LinearLayout col2 = this.ui.col(this);
        col.addView(col2);
        final boolean z2 = this.appsShowSystem;
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda192
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m279lambda$renderAppsAdd$384$comyuezyucaptureMainActivity(z, i, col, col2, row, editText, z2, settings);
            }
        }).start();
    }

    /* renamed from: lambda$renderAppsAdd$379$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m275lambda$renderAppsAdd$379$comyuezyucaptureMainActivity() {
        this.appsShowSystem = !this.appsShowSystem;
        renderAppsAdd();
    }

    /* renamed from: lambda$renderAppsAdd$380$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m276lambda$renderAppsAdd$380$comyuezyucaptureMainActivity() {
        renderAppsAdd(true);
    }

    /* renamed from: lambda$renderAppsAdd$384$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m279lambda$renderAppsAdd$384$comyuezyucaptureMainActivity(boolean z, final int i, final LinearLayout linearLayout, final LinearLayout linearLayout2, final LinearLayout linearLayout3, final EditText editText, final boolean z2, Store.Settings settings) {
        final PackageManager packageManager = getPackageManager();
        if (!z && this.appsCacheAll != null) {
            ArrayList arrayList = new ArrayList(this.appsCacheAll);
            HashMap hashMap = new HashMap(this.appsCacheLabels);
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda54
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m277lambda$renderAppsAdd$381$comyuezyucaptureMainActivity(i, linearLayout, linearLayout2, linearLayout3, editText, arrayList, hashMap, z2);
                }
            });
            return;
        }
        LinkedHashMap linkedHashMap = new LinkedHashMap();
        try {
            for (ApplicationInfo applicationInfo : packageManager.getInstalledApplications(0)) {
                linkedHashMap.put(applicationInfo.packageName, applicationInfo);
            }
        } catch (Exception e) {
        }
        try {
            for (ApplicationInfo applicationInfo2 : packageManager.getInstalledApplications(PKIFailureInfo.unsupportedVersion)) {
                linkedHashMap.put(applicationInfo2.packageName, applicationInfo2);
            }
        } catch (Exception e2) {
        }
        try {
            for (ResolveInfo resolveInfo : packageManager.queryIntentActivities(new Intent("android.intent.action.MAIN").addCategory("android.intent.category.LAUNCHER"), 0)) {
                if (resolveInfo.activityInfo != null) {
                    String str = resolveInfo.activityInfo.packageName;
                    if (!linkedHashMap.containsKey(str)) {
                        try {
                            linkedHashMap.put(str, packageManager.getApplicationInfo(str, 0));
                        } catch (Exception e3) {
                            if (resolveInfo.activityInfo.applicationInfo != null) {
                                linkedHashMap.put(str, resolveInfo.activityInfo.applicationInfo);
                            }
                        }
                    }
                }
            }
        } catch (Exception e4) {
        }
        final ArrayList<ApplicationInfo> arrayList2 = new ArrayList(linkedHashMap.values());
        HashSet hashSet = new HashSet(settings.selectedApps);
        ArrayList arrayList3 = new ArrayList();
        for (ApplicationInfo applicationInfo3 : arrayList2) {
            if (!applicationInfo3.packageName.equals(getPackageName()) && !hashSet.contains(applicationInfo3.packageName)) {
                if (!((applicationInfo3.flags & 1) != 0) || z2) {
                    arrayList3.add(applicationInfo3);
                }
            }
        }
        ArrayList arrayList4 = new ArrayList();
        for (ApplicationInfo applicationInfo4 : arrayList2) {
            if (!applicationInfo4.packageName.equals(getPackageName()) && !hashSet.contains(applicationInfo4.packageName)) {
                arrayList4.add(applicationInfo4);
            }
        }
        Comparator comparator = new Comparator() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda55
            @Override // java.util.Comparator
            public final int compare(Object obj, Object obj2) {
                return MainActivity.lambda$renderAppsAdd$382(packageManager, (ApplicationInfo) obj, (ApplicationInfo) obj2);
            }
        };
        arrayList3.sort(comparator);
        arrayList4.sort(comparator);
        final HashMap hashMap2 = new HashMap();
        for (ApplicationInfo applicationInfo5 : arrayList2) {
            hashMap2.put(applicationInfo5.packageName, String.valueOf(packageManager.getApplicationLabel(applicationInfo5)));
        }
        this.appsCacheAll = new ArrayList(arrayList2);
        this.appsCacheLabels = new HashMap(hashMap2);
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda56
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m278lambda$renderAppsAdd$383$comyuezyucaptureMainActivity(i, linearLayout, linearLayout2, linearLayout3, editText, arrayList2, hashMap2, z2);
            }
        });
    }

    /* renamed from: lambda$renderAppsAdd$381$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m277lambda$renderAppsAdd$381$comyuezyucaptureMainActivity(int i, LinearLayout linearLayout, LinearLayout linearLayout2, LinearLayout linearLayout3, EditText editText, List list, Map map, boolean z) {
        if (this.page.equals("appsAdd") && i == this.appsAddGen) {
            fillAppsAdd(linearLayout, linearLayout2, linearLayout3, editText, list, map, z);
        }
    }

    static /* synthetic */ int lambda$renderAppsAdd$382(PackageManager packageManager, ApplicationInfo applicationInfo, ApplicationInfo applicationInfo2) {
        boolean z = (applicationInfo.flags & 1) != 0;
        if (z != ((applicationInfo2.flags & 1) != 0)) {
            return z ? 1 : -1;
        }
        return String.valueOf(packageManager.getApplicationLabel(applicationInfo)).compareTo(String.valueOf(packageManager.getApplicationLabel(applicationInfo2)));
    }

    /* renamed from: lambda$renderAppsAdd$383$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m278lambda$renderAppsAdd$383$comyuezyucaptureMainActivity(int i, LinearLayout linearLayout, LinearLayout linearLayout2, LinearLayout linearLayout3, EditText editText, List list, Map map, boolean z) {
        if (!this.page.equals("appsAdd") || i != this.appsAddGen) {
            return;
        }
        fillAppsAdd(linearLayout, linearLayout2, linearLayout3, editText, list, map, z);
    }

    void fillAppsAdd(LinearLayout linearLayout, final LinearLayout linearLayout2, View view, final EditText editText, List<ApplicationInfo> list, final Map<String, String> map, boolean z) {
        final Store.Settings settings = this.state.store.settings;
        linearLayout.removeView(view);
        HashSet hashSet = new HashSet(settings.selectedApps);
        ArrayList arrayList = new ArrayList();
        final ArrayList arrayList2 = new ArrayList();
        Iterator<ApplicationInfo> it = list.iterator();
        while (true) {
            if (it.hasNext()) {
                ApplicationInfo next = it.next();
                if (!next.packageName.equals(getPackageName()) && !hashSet.contains(next.packageName)) {
                    arrayList2.add(next);
                    if (!((next.flags & 1) != 0) || z) {
                        arrayList.add(next);
                    }
                }
            } else {
                Runnable runnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda605
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m66lambda$fillAppsAdd$386$comyuezyucaptureMainActivity(linearLayout2, editText, arrayList, arrayList2, map, settings);
                    }
                };
                editText.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.9
                    @Override // android.text.TextWatcher
                    public void beforeTextChanged(CharSequence charSequence, int i, int i2, int i3) {
                    }

                    @Override // android.text.TextWatcher
                    public void onTextChanged(CharSequence charSequence, int i, int i2, int i3) {
                        MainActivity.this.handler.removeCallbacks(runnable);
                        MainActivity.this.handler.postDelayed(runnable, 200L);
                    }

                    @Override // android.text.TextWatcher
                    public void afterTextChanged(Editable editable) {
                    }
                });
                final Runnable[] runnableArr = {runnable};
                runnable.run();
                return;
            }
        }
    }

    /* renamed from: lambda$fillAppsAdd$386$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m66lambda$fillAppsAdd$386$comyuezyucaptureMainActivity(LinearLayout linearLayout, EditText editText, List list, List list2, Map map, final Store.Settings settings) {
        linearLayout.removeAllViews();
        String lowerCase = editText.getText().toString().trim().toLowerCase(Locale.ROOT);
        this.appsSearch = editText.getText().toString();
        int i = 0;
        for (ApplicationInfo applicationInfo : (java.util.List<ApplicationInfo>) (lowerCase.isEmpty() ? list : list2)) {
            String str = (String) map.getOrDefault(applicationInfo.packageName, applicationInfo.packageName);
            if (lowerCase.isEmpty() || str.toLowerCase(Locale.ROOT).contains(lowerCase) || applicationInfo.packageName.toLowerCase(Locale.ROOT).contains(lowerCase)) {
                i++;
                boolean contains = settings.selectedApps.contains(applicationInfo.packageName);
                LinearLayout appRow = appRow(applicationInfo, contains, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda283
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m65lambda$fillAppsAdd$385$comyuezyucaptureMainActivity(settings, applicationInfo, str);
                    }
                }, null);
                if (contains) {
                    IconView iconView = new IconView(this, "check-plain", this.ui.accent, 22.0f);
                    iconView.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 22.0f), this.ui.dp(this, 22.0f)));
                    appRow.addView(iconView);
                }
                linearLayout.addView(appRow);
                View hairline = this.ui.hairline(this);
                LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(-1, Math.max(1, this.ui.dp(this, 0.6f)));
                layoutParams.leftMargin = this.ui.dp(this, 12.0f);
                layoutParams.rightMargin = this.ui.dp(this, 12.0f);
                hairline.setLayoutParams(layoutParams);
                linearLayout.addView(hairline);
            }
        }
        if (i >= 200) {
            TextView tv = this.ui.tv(this, "仅显示前 200 个，输入名称继续筛选", 12.5f, this.ui.sub, false);
            tv.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), 0, this.ui.dp(this, 12.0f));
            linearLayout.addView(tv);
        }
        if (i == 0) {
            TextView tv2 = this.ui.tv(this, "没有匹配的应用", 13.5f, this.ui.sub, false);
            tv2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 16.0f), 0, 0);
            linearLayout.addView(tv2);
        }
    }

    /* renamed from: lambda$fillAppsAdd$385$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m65lambda$fillAppsAdd$385$comyuezyucaptureMainActivity(Store.Settings settings, ApplicationInfo applicationInfo, String str) {
        if (!settings.selectedApps.contains(applicationInfo.packageName)) {
            settings.selectedApps.add(applicationInfo.packageName);
        }
        settings.captureAllApps = false;
        this.state.saveSettings();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已添加 " + str + (this.state.capturing ? "（重启抓包生效）" : ""));
        goBack();
    }

    void renderSsl() {
        String str;
        LinearLayout pageScaffold = pageScaffold("SSL代理", "");
        final Store.Settings settings = this.state.store.settings;
        this.scaffoldBar.addView(iconBtn("plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda532
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m504lambda$renderSsl$387$comyuezyucaptureMainActivity();
            }
        }));
        ArrayList<String> arrayList = new ArrayList(Arrays.asList("全部拦截", "全部绕行"));
        synchronized (settings.sslProfiles) {
            arrayList.addAll(settings.sslProfiles.keySet());
        }
        for (String str2 : arrayList) {
            boolean z = str2.equals("全部拦截") || str2.equals("全部绕行");
            LinearLayout row = this.ui.row(this);
            row.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 13.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 13.0f));
            RadioButton radioButton = new RadioButton(this);
            radioButton.setPadding(0, 0, 0, 0);
            radioButton.setMinWidth(this.ui.dp(this, 34.0f));
            radioButton.setMinHeight(this.ui.dp(this, 34.0f));
            radioButton.setButtonTintList(new ColorStateList(new int[][]{new int[]{R.attr.state_checked}, new int[0]}, new int[]{this.ui.accent, this.ui.sub}));
            radioButton.setChecked(str2.equals(settings.sslProfile));
            radioButton.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda533
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m505lambda$renderSsl$388$comyuezyucaptureMainActivity(settings, str2, view);
                }
            });
            row.addView(radioButton);
            LinearLayout col = this.ui.col(this);
            col.setPadding(this.ui.dp(this, 14.0f), 0, 0, 0);
            col.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            LinearLayout row2 = this.ui.row(this);
            row2.addView(this.ui.tv(this, str2, 15.0f, this.ui.text, false));
            if (z) {
                IconView iconView = new IconView(this, "lock", this.ui.sub, 13.0f);
                LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(this.ui.dp(this, 13.0f), this.ui.dp(this, 13.0f));
                layoutParams.leftMargin = this.ui.dp(this, 6.0f);
                iconView.setLayoutParams(layoutParams);
                row2.addView(iconView);
            }
            col.addView(row2);
            if (str2.equals("全部拦截")) {
                str = "允许：*";
            } else if (str2.equals("全部绕行")) {
                str = "绕行：*";
            } else {
                String[] strArr = settings.sslProfiles.get(str2);
                str = (strArr == null || strArr.length < 2) ? "" : ("allow".equals(strArr[0]) ? "仅解密：" : "绕行：") + strArr[1];
            }
            col.addView(this.ui.tv(this, str, 12.5f, this.ui.sub, false));
            row.addView(col);
            if (z) {
                row.addView(iconBtn("minus-circle", this.ui.line, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda534
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.sslListsDialog();
                    }
                }));
            } else {
                row.addView(iconBtn("edit", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda535
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m506lambda$renderSsl$389$comyuezyucaptureMainActivity(str2);
                    }
                }));
                row.addView(iconBtn("minus-circle", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda536
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m508lambda$renderSsl$391$comyuezyucaptureMainActivity(str2, settings);
                    }
                }));
            }
            row.setClickable(true);
            row.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda537
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m509lambda$renderSsl$392$comyuezyucaptureMainActivity(settings, str2, view);
                }
            });
            pageScaffold.addView(row);
            pageScaffold.addView(this.ui.hairline(this));
        }
        pageScaffold.addView(this.ui.menuRow(this, "shield", "绕行 / 永不记录名单", this.state.store.settings.sslBypass.size() + " / " + this.state.store.settings.neverRecord.size(), new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda534
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.sslListsDialog();
            }
        }));
        if (!this.state.store.sessionBypass.isEmpty()) {
            pageScaffold.addView(this.ui.sectionTitle(this, "本次会话自动直通（解密失败）"));
            Iterator it = new ArrayList(this.state.store.sessionBypass).iterator();
            while (it.hasNext()) {
                final String str3 = (String) it.next();
                LinearLayout row3 = this.ui.row(this);
                row3.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 8.0f));
                TextView tv = this.ui.tv(this, str3 + "  ·  证书不被信任/锁定，已直通", 13.0f, this.ui.sub, false);
                tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
                row3.addView(tv);
                row3.addView(iconBtn("refresh", this.ui.accent, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda538
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m510lambda$renderSsl$393$comyuezyucaptureMainActivity(str3);
                    }
                }));
                pageScaffold.addView(row3);
            }
        }
    }

    /* renamed from: lambda$renderSsl$387$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m504lambda$renderSsl$387$comyuezyucaptureMainActivity() {
        m506lambda$renderSsl$389$comyuezyucaptureMainActivity(null);
    }

    /* renamed from: lambda$renderSsl$388$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m505lambda$renderSsl$388$comyuezyucaptureMainActivity(Store.Settings settings, String str, View view) {
        settings.sslProfile = str;
        this.state.saveSettings();
        renderSsl();
    }

    /* renamed from: lambda$renderSsl$391$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m508lambda$renderSsl$391$comyuezyucaptureMainActivity(final String str, final Store.Settings settings) {
        confirm("删除配置档", "删除「" + str + "」？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda561
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m507lambda$renderSsl$390$comyuezyucaptureMainActivity(settings, str);
            }
        });
    }

    /* renamed from: lambda$renderSsl$390$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m507lambda$renderSsl$390$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        settings.sslProfiles.remove(str);
        if (str.equals(settings.sslProfile)) {
            settings.sslProfile = "全部拦截";
        }
        this.state.saveSettings();
        renderSsl();
    }

    /* renamed from: lambda$renderSsl$392$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m509lambda$renderSsl$392$comyuezyucaptureMainActivity(Store.Settings settings, String str, View view) {
        settings.sslProfile = str;
        this.state.saveSettings();
        renderSsl();
    }

    /* renamed from: lambda$renderSsl$393$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m510lambda$renderSsl$393$comyuezyucaptureMainActivity(String str) {
        this.state.store.sessionBypass.remove(str);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已移除 " + str + "，下次连接重试解密");
        renderSsl();
    }

    void sslListsDialog() {
        if (this.sslListsDlg != null && this.sslListsDlg.isShowing()) {
            this.sslListsDlg.dismiss();
        }
        final Store.Settings settings = this.state.store.settings;
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 20.0f), 0);
        col.addView(this.ui.tv(this, "绕行名单（永不解密，如银行/支付）", 13.5f, this.ui.accent, true));
        Iterator it = new ArrayList(settings.sslBypass).iterator();
        while (it.hasNext()) {
            String str = (String) it.next();
            LinearLayout row = this.ui.row(this);
            TextView tv = this.ui.tv(this, str, 14.0f, this.ui.text, false);
            tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            row.addView(tv);
            row.addView(iconBtn("minus-circle", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda587
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m556lambda$sslListsDialog$394$comyuezyucaptureMainActivity(settings, str);
                }
            }));
            col.addView(row);
        }
        TextView tv2 = this.ui.tv(this, "+ 添加绕行域名（支持 *.example.com）", 14.0f, this.ui.accent, false);
        tv2.setPadding(0, this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 8.0f));
        tv2.setClickable(true);
        tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda588
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m558lambda$sslListsDialog$396$comyuezyucaptureMainActivity(settings, view);
            }
        });
        col.addView(tv2);
        col.addView(this.ui.tv(this, "永不记录名单（命中直通且不生成记录）", 13.5f, this.ui.accent, true));
        Iterator it2 = new ArrayList(settings.neverRecord).iterator();
        while (it2.hasNext()) {
            String str2 = (String) it2.next();
            LinearLayout row2 = this.ui.row(this);
            TextView tv3 = this.ui.tv(this, str2, 14.0f, this.ui.text, false);
            tv3.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            row2.addView(tv3);
            row2.addView(iconBtn("minus-circle", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda589
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m559lambda$sslListsDialog$397$comyuezyucaptureMainActivity(settings, str2);
                }
            }));
            col.addView(row2);
        }
        TextView tv4 = this.ui.tv(this, "+ 添加永不记录域名（支持 *.example.com）", 14.0f, this.ui.accent, false);
        tv4.setPadding(0, this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 8.0f));
        tv4.setClickable(true);
        tv4.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda590
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m561lambda$sslListsDialog$399$comyuezyucaptureMainActivity(settings, view);
            }
        });
        col.addView(tv4);
        this.sslListsDlg = dialogBuilder().setTitle("绕行 / 永不记录名单").setView(scrollWrap(col)).setPositiveButton("完成", (DialogInterface.OnClickListener) null).show();
    }

    /* renamed from: lambda$sslListsDialog$394$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m556lambda$sslListsDialog$394$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        settings.sslBypass.remove(str);
        this.state.saveSettings();
        sslListsDialog();
    }

    /* renamed from: lambda$sslListsDialog$395$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m557lambda$sslListsDialog$395$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        addDomain(settings.sslBypass, str, "绕行域名");
    }

    /* renamed from: lambda$sslListsDialog$396$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m558lambda$sslListsDialog$396$comyuezyucaptureMainActivity(final Store.Settings settings, View view) {
        inputDialog("绕行域名", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda523
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m557lambda$sslListsDialog$395$comyuezyucaptureMainActivity(settings, (String) obj);
            }
        });
    }

    /* renamed from: lambda$sslListsDialog$397$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m559lambda$sslListsDialog$397$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        settings.neverRecord.remove(str);
        this.state.saveSettings();
        sslListsDialog();
    }

    /* renamed from: lambda$sslListsDialog$398$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m560lambda$sslListsDialog$398$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        addDomain(settings.neverRecord, str, "永不记录域名");
    }

    /* renamed from: lambda$sslListsDialog$399$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m561lambda$sslListsDialog$399$comyuezyucaptureMainActivity(final Store.Settings settings, View view) {
        inputDialog("永不记录域名", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda79
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m560lambda$sslListsDialog$398$comyuezyucaptureMainActivity(settings, (String) obj);
            }
        });
    }

    static String validDomain(String str) {
        String lowerCase = str == null ? "" : str.trim().toLowerCase(Locale.ROOT);
        if (lowerCase.startsWith("https://")) {
            lowerCase = lowerCase.substring(8);
        }
        if (lowerCase.startsWith("http://")) {
            lowerCase = lowerCase.substring(7);
        }
        int indexOf = lowerCase.indexOf(47);
        if (indexOf >= 0) {
            lowerCase = lowerCase.substring(0, indexOf);
        }
        int indexOf2 = lowerCase.indexOf(58);
        if (indexOf2 > 0) {
            lowerCase = lowerCase.substring(0, indexOf2);
        }
        if (lowerCase.isEmpty() || lowerCase.contains(" ")) {
            return null;
        }
        boolean startsWith = lowerCase.startsWith("*.");
        if (startsWith) {
            lowerCase = lowerCase.substring(2);
        }
        try {
            String ascii = IDN.toASCII(lowerCase);
            if (ascii.matches("[a-z0-9-]+(\\.[a-z0-9-]+)*")) {
                return startsWith ? "*." + ascii : ascii;
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    void addDomain(List<String> list, String str, String str2) {
        int i = 0;
        int i2 = 0;
        for (String str3 : str.split("[\\s,;，；]+")) {
            if (!str3.trim().isEmpty()) {
                String validDomain = validDomain(str3.trim());
                if (validDomain == null) {
                    i2++;
                } else if (!list.contains(validDomain)) {
                    list.add(validDomain);
                    i++;
                }
            }
        }
        if (i == 0) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity(str2 + "格式不对，填如 example.com 或 *.example.com");
            return;
        }
        this.state.saveSettings();
        renderSsl();
        if (this.sslListsDlg != null && this.sslListsDlg.isShowing()) {
            sslListsDialog();
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已添加 " + i + " 个" + str2 + (i2 > 0 ? "，" + i2 + " 个格式不对已跳过" : ""));
    }

    /* JADX INFO: Access modifiers changed from: package-private */
    /* renamed from: sslProfileDialog, reason: merged with bridge method [inline-methods] */
    public void m506lambda$renderSsl$389$comyuezyucaptureMainActivity(final String str) {
        final Store.Settings settings = this.state.store.settings;
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 20.0f), 0);
        final EditText input = this.ui.input(this, "配置档名称（如 只看自己域名）", str == null ? "" : str);
        char c = 1;
        input.setSingleLine(true);
        col.addView(input);
        col.addView(space(10));
        String[] strArr = str == null ? null : settings.sslProfiles.get(str);
        if (strArr == null || strArr.length < 2) {
            strArr = new String[]{"allow", ""};
        }
        final String[] strArr2 = {strArr[0]};
        final LinearLayout row = this.ui.row(this);
        String[][] strArr3 = {new String[]{"allow", "仅解密这些域名"}, new String[]{"bypass", "绕行这些域名"}};
        int i = 0;
        for (int i2 = 2; i < i2; i2 = 2) {
            String[] strArr4 = strArr3[i];
            TextView chipView = this.ui.chipView(this, strArr4[c], strArr4[0].equals(strArr2[0]));
            chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda580
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m562lambda$sslProfileDialog$400$comyuezyucaptureMainActivity(strArr2, strArr4, row, view);
                }
            });
            row.addView(chipView);
            i++;
            c = 1;
        }
        col.addView(row);
        final EditText input2 = this.ui.input(this, "域名，逗号分隔，支持 *.example.com", strArr[1]);
        input2.setMinLines(2);
        input2.setGravity(48);
        col.addView(input2);
        final AlertDialog create = dialogBuilder().setTitle(str == null ? "新建 SSL 配置档" : "编辑 SSL 配置档").setView(scrollWrap(col)).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("保存", (DialogInterface.OnClickListener) null).create();
        create.setOnShowListener(new DialogInterface.OnShowListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda581
            @Override // android.content.DialogInterface.OnShowListener
            public final void onShow(DialogInterface dialogInterface) {
                MainActivity.this.m564lambda$sslProfileDialog$402$comyuezyucaptureMainActivity(create, input, input2, str, settings, strArr2, dialogInterface);
            }
        });
        create.show();
    }

    /* renamed from: lambda$sslProfileDialog$400$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m562lambda$sslProfileDialog$400$comyuezyucaptureMainActivity(String[] strArr, String[] strArr2, LinearLayout linearLayout, View view) {
        strArr[0] = strArr2[0];
        for (int i = 0; i < linearLayout.getChildCount(); i++) {
            TextView textView = (TextView) linearLayout.getChildAt(i);
            boolean equals = textView.getText().toString().equals(strArr2[1]);
            Ui ui = this.ui;
            Ui ui2 = this.ui;
            textView.setBackground(ui.round(this, equals ? ui2.accent : ui2.chip, equals ? 0 : this.ui.line, 6.0f));
            textView.setTextColor(equals ? this.ui.onAccent : this.ui.text);
        }
    }

    /* renamed from: lambda$sslProfileDialog$402$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m564lambda$sslProfileDialog$402$comyuezyucaptureMainActivity(final AlertDialog alertDialog, final EditText editText, final EditText editText2, final String str, final Store.Settings settings, final String[] strArr, DialogInterface dialogInterface) {
        alertDialog.getButton(-1).setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda229
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m563lambda$sslProfileDialog$401$comyuezyucaptureMainActivity(editText, editText2, str, settings, strArr, alertDialog, view);
            }
        });
    }

    /* renamed from: lambda$sslProfileDialog$401$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m563lambda$sslProfileDialog$401$comyuezyucaptureMainActivity(EditText editText, EditText editText2, String str, Store.Settings settings, String[] strArr, AlertDialog alertDialog, View view) {
        String trim = editText.getText().toString().trim();
        StringBuilder sb = new StringBuilder();
        int i = 0;
        for (String str2 : editText2.getText().toString().split("[\\s,;，；]+")) {
            if (!str2.trim().isEmpty()) {
                String validDomain = validDomain(str2.trim());
                if (validDomain == null) {
                    i++;
                } else {
                    if (sb.length() > 0) {
                        sb.append(',');
                    }
                    sb.append(validDomain);
                }
            }
        }
        String sb2 = sb.toString();
        if (trim.isEmpty() || sb2.isEmpty()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("名称和域名不能为空（域名如 example.com 或 *.example.com）");
            return;
        }
        if (i > 0) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity(i + " 个域名格式不对已跳过");
        }
        if (trim.equals("全部拦截") || trim.equals("全部绕行")) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("不能与内置配置档同名");
            return;
        }
        if (str != null && !str.equals(trim)) {
            settings.sslProfiles.remove(str);
        }
        settings.sslProfiles.put(trim, new String[]{strArr[0], sb2});
        settings.sslProfile = trim;
        this.state.saveSettings();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存并启用「" + trim + "」");
        renderSsl();
        alertDialog.dismiss();
    }

    void renderHighlight() {
        LinearLayout pageScaffold = pageScaffold("配置自动高亮", "");
        final Store.Settings settings = this.state.store.settings;
        Switch r0 = topSwitch(settings.highlightOn);
        r0.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda583
            @Override // android.widget.CompoundButton.OnCheckedChangeListener
            public final void onCheckedChanged(CompoundButton compoundButton, boolean z) {
                MainActivity.this.m390lambda$renderHighlight$403$comyuezyucaptureMainActivity(settings, compoundButton, z);
            }
        });
        this.scaffoldBar.addView(r0);
        this.scaffoldBar.addView(iconBtn("check-plain", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda584
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m391lambda$renderHighlight$404$comyuezyucaptureMainActivity();
            }
        }));
        LinkedHashMap linkedHashMap = new LinkedHashMap();
        linkedHashMap.put("红色", -1739917);
        linkedHashMap.put("黄色", -10929);
        linkedHashMap.put("绿色", -8271996);
        linkedHashMap.put("蓝色", -10177034);
        linkedHashMap.put("青色", -11677471);
        linkedHashMap.put("划线", -6642773);
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 6.0f), this.ui.dp(this, 12.0f), 0);
        for (String str : (java.util.Set<String>) linkedHashMap.keySet()) {
            LinearLayout col = this.ui.col(this);
            col.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            col.setGravity(8388611);
            TextView tv = this.ui.tv(this, str, 14.5f, str.equals(this.highlightTab) ? this.ui.text : this.ui.sub, str.equals(this.highlightTab));
            tv.setGravity(8388611);
            tv.setPadding(0, this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 6.0f));
            col.addView(tv);
            View view = new View(this);
            view.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 32.0f), this.ui.dp(this, 3.0f)));
            view.setBackgroundColor(str.equals(this.highlightTab) ? this.ui.accent : 0);
            col.addView(view);
            col.setClickable(true);
            col.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda585
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    MainActivity.this.m392lambda$renderHighlight$405$comyuezyucaptureMainActivity(str, view2);
                }
            });
            row.addView(col);
        }
        pageScaffold.addView(row);
        String[] strArr = {"方法", "状态码", "类型"};
        final String[] strArr2 = settings.highlight.get(this.highlightTab);
        LinearLayout col2 = this.ui.col(this);
        col2.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 12.0f), 0);
        int i = 0;
        while (i < 3) {
            TextView tv2 = this.ui.tv(this, strArr[i], 14.0f, this.ui.sub, false);
            tv2.setPadding(0, 0, 0, this.ui.dp(this, 6.0f));
            col2.addView(tv2);
            EditText input = this.ui.input(this, i == 0 ? "如 GET,POST" : i == 1 ? "如 200,404" : "如 json,图片,JS,网页", strArr2[i]);
            final int cap11881i = i;
            input.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.10
                @Override // android.text.TextWatcher
                public void beforeTextChanged(CharSequence charSequence, int i2, int i3, int i4) {
                }

                @Override // android.text.TextWatcher
                public void onTextChanged(CharSequence charSequence, int i2, int i3, int i4) {
                }

                @Override // android.text.TextWatcher
                public void afterTextChanged(Editable editable) {
                    strArr2[cap11881i] = editable.toString();
                    MainActivity.this.handler.removeCallbacks(MainActivity.this.saveSettingsRunnable);
                    MainActivity.this.handler.postDelayed(MainActivity.this.saveSettingsRunnable, 500L);
                }
            });
            col2.addView(input);
            col2.addView(space(16));
            i++;
        }
        pageScaffold.addView(col2);
    }

    /* renamed from: lambda$renderHighlight$403$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m390lambda$renderHighlight$403$comyuezyucaptureMainActivity(Store.Settings settings, CompoundButton compoundButton, boolean z) {
        settings.highlightOn = z;
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderHighlight$404$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m391lambda$renderHighlight$404$comyuezyucaptureMainActivity() {
        this.state.saveSettings();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存");
        goBack();
    }

    /* renamed from: lambda$renderHighlight$405$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m392lambda$renderHighlight$405$comyuezyucaptureMainActivity(String str, View view) {
        this.highlightTab = str;
        renderHighlight();
    }

    boolean validFolderName(String str) {
        String trim = str == null ? "" : str.trim();
        return (trim.isEmpty() || trim.equals("全部") || trim.contains("\n")) ? false : true;
    }

    void ensureApiFolder(String str) {
        if (validFolderName(str) && !this.state.store.settings.apiFolders.contains(str)) {
            this.state.store.settings.apiFolders.add(str);
            this.state.saveSettings();
        }
    }

    /* JADX WARN: Can't wrap try/catch for region: R(19:0|1|(9:2|3|(1:5)(1:(1:120)(1:121))|6|(1:8)(1:118)|9|10|(5:12|(2:21|22)|24|(1:28)|29)(3:106|(2:115|116)|117)|30)|(15:35|36|(1:38)|39|(4:42|(3:47|48|49)|50|40)|55|56|57|58|(1:60)(1:102)|61|62|(1:64)(1:100)|65|(8:(1:97)|70|(4:71|72|73|(2:93|94)(2:75|(2:84|85)(3:77|(3:79|80|81)(1:83)|82)))|86|87|88|89|90)(2:98|99))|105|36|(0)|39|(1:40)|55|56|57|58|(0)(0)|61|62|(0)(0)|65|(0)(0)) */
    /* JADX WARN: Code restructure failed: missing block: B:104:0x0215, code lost:
    
        r1.statusCode = 0;
     */
    /* JADX WARN: Removed duplicated region for block: B:100:0x021e  */
    /* JADX WARN: Removed duplicated region for block: B:102:0x0210  */
    /* JADX WARN: Removed duplicated region for block: B:38:0x0120 A[Catch: Exception -> 0x02de, TryCatch #2 {Exception -> 0x02de, blocks: (B:3:0x0022, B:5:0x003b, B:6:0x0047, B:9:0x0050, B:12:0x005d, B:14:0x0068, B:16:0x0072, B:18:0x0078, B:21:0x0083, B:22:0x0088, B:24:0x0089, B:26:0x00ab, B:28:0x00b1, B:29:0x00bd, B:30:0x00fd, B:32:0x0108, B:35:0x0113, B:36:0x011a, B:38:0x0120, B:39:0x013b, B:40:0x019b, B:42:0x01a2, B:45:0x01b2, B:48:0x01bd, B:56:0x01d3, B:62:0x0217, B:64:0x021b, B:65:0x0220, B:68:0x0234, B:70:0x023c, B:73:0x025d, B:88:0x02af, B:75:0x0264, B:77:0x028a, B:80:0x0290, B:98:0x02c3, B:99:0x02dd, B:104:0x0215, B:106:0x00c9, B:108:0x00d4, B:110:0x00de, B:112:0x00e4, B:115:0x00ef, B:116:0x00f4, B:117:0x00f5, B:58:0x0206, B:60:0x0209, B:61:0x0211), top: B:2:0x0022, inners: #3 }] */
    /* JADX WARN: Removed duplicated region for block: B:42:0x01a2 A[Catch: Exception -> 0x02de, TryCatch #2 {Exception -> 0x02de, blocks: (B:3:0x0022, B:5:0x003b, B:6:0x0047, B:9:0x0050, B:12:0x005d, B:14:0x0068, B:16:0x0072, B:18:0x0078, B:21:0x0083, B:22:0x0088, B:24:0x0089, B:26:0x00ab, B:28:0x00b1, B:29:0x00bd, B:30:0x00fd, B:32:0x0108, B:35:0x0113, B:36:0x011a, B:38:0x0120, B:39:0x013b, B:40:0x019b, B:42:0x01a2, B:45:0x01b2, B:48:0x01bd, B:56:0x01d3, B:62:0x0217, B:64:0x021b, B:65:0x0220, B:68:0x0234, B:70:0x023c, B:73:0x025d, B:88:0x02af, B:75:0x0264, B:77:0x028a, B:80:0x0290, B:98:0x02c3, B:99:0x02dd, B:104:0x0215, B:106:0x00c9, B:108:0x00d4, B:110:0x00de, B:112:0x00e4, B:115:0x00ef, B:116:0x00f4, B:117:0x00f5, B:58:0x0206, B:60:0x0209, B:61:0x0211), top: B:2:0x0022, inners: #3 }] */
    /* JADX WARN: Removed duplicated region for block: B:60:0x0209 A[Catch: Exception -> 0x0214, TryCatch #3 {Exception -> 0x0214, blocks: (B:58:0x0206, B:60:0x0209, B:61:0x0211), top: B:57:0x0206, outer: #2 }] */
    /* JADX WARN: Removed duplicated region for block: B:64:0x021b A[Catch: Exception -> 0x02de, TryCatch #2 {Exception -> 0x02de, blocks: (B:3:0x0022, B:5:0x003b, B:6:0x0047, B:9:0x0050, B:12:0x005d, B:14:0x0068, B:16:0x0072, B:18:0x0078, B:21:0x0083, B:22:0x0088, B:24:0x0089, B:26:0x00ab, B:28:0x00b1, B:29:0x00bd, B:30:0x00fd, B:32:0x0108, B:35:0x0113, B:36:0x011a, B:38:0x0120, B:39:0x013b, B:40:0x019b, B:42:0x01a2, B:45:0x01b2, B:48:0x01bd, B:56:0x01d3, B:62:0x0217, B:64:0x021b, B:65:0x0220, B:68:0x0234, B:70:0x023c, B:73:0x025d, B:88:0x02af, B:75:0x0264, B:77:0x028a, B:80:0x0290, B:98:0x02c3, B:99:0x02dd, B:104:0x0215, B:106:0x00c9, B:108:0x00d4, B:110:0x00de, B:112:0x00e4, B:115:0x00ef, B:116:0x00f4, B:117:0x00f5, B:58:0x0206, B:60:0x0209, B:61:0x0211), top: B:2:0x0022, inners: #3 }] */
    /* JADX WARN: Removed duplicated region for block: B:67:0x0232  */
    /* JADX WARN: Removed duplicated region for block: B:98:0x02c3 A[Catch: Exception -> 0x02de, TryCatch #2 {Exception -> 0x02de, blocks: (B:3:0x0022, B:5:0x003b, B:6:0x0047, B:9:0x0050, B:12:0x005d, B:14:0x0068, B:16:0x0072, B:18:0x0078, B:21:0x0083, B:22:0x0088, B:24:0x0089, B:26:0x00ab, B:28:0x00b1, B:29:0x00bd, B:30:0x00fd, B:32:0x0108, B:35:0x0113, B:36:0x011a, B:38:0x0120, B:39:0x013b, B:40:0x019b, B:42:0x01a2, B:45:0x01b2, B:48:0x01bd, B:56:0x01d3, B:62:0x0217, B:64:0x021b, B:65:0x0220, B:68:0x0234, B:70:0x023c, B:73:0x025d, B:88:0x02af, B:75:0x0264, B:77:0x028a, B:80:0x0290, B:98:0x02c3, B:99:0x02dd, B:104:0x0215, B:106:0x00c9, B:108:0x00d4, B:110:0x00de, B:112:0x00e4, B:115:0x00ef, B:116:0x00f4, B:117:0x00f5, B:58:0x0206, B:60:0x0209, B:61:0x0211), top: B:2:0x0022, inners: #3 }] */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    Record sendWs(String u,String headersText,String bodyText){
        Record r=state.store.newRecord();
        r.method="WS";r.url=u;r.protocol="WebSocket";r.proxyProtocol="直连发送";
        r.appName="YuCapture";r.reqStart=System.currentTimeMillis();
        try{
            URI uri=new URI(u);
            boolean tls="wss".equalsIgnoreCase(uri.getScheme());
            String host=uri.getHost();int port=uri.getPort()>0?uri.getPort():(tls?443:80);
            r.host=host;r.scheme=tls?"https":"http";
            java.net.Socket sock;
            if(tls){
                // WSS must verify the endpoint like HTTPS: SNI + hostname
                // identification, and honor custom/client cert trust.
                java.net.Socket raw=new java.net.Socket();
                if(state.capturing&&"VPN".equals(state.mode)&&state.vpnProtector!=null
                    &&!state.vpnProtector.protect(raw))throw new IOException("protect failed");
                raw.connect(new java.net.InetSocketAddress(host,port),8000);
                javax.net.ssl.SSLSocket st=(javax.net.ssl.SSLSocket)
                    state.proxy.senderFactory().createSocket(raw,host,port,true);
                javax.net.ssl.SSLParameters pp=st.getSSLParameters();
                if(!host.matches("[0-9.]+")&&!host.contains(":"))
                    pp.setServerNames(java.util.Collections.singletonList(
                        new javax.net.ssl.SNIHostName(host)));
                pp.setEndpointIdentificationAlgorithm("HTTPS");
                st.setSSLParameters(pp);st.startHandshake();sock=st;
            }else{
                sock=new java.net.Socket();
                if(state.capturing&&"VPN".equals(state.mode)&&state.vpnProtector!=null
                    &&!state.vpnProtector.protect(sock))throw new IOException("protect failed");
                sock.connect(new java.net.InetSocketAddress(host,port),8000);
            }
            sock.setSoTimeout(3000);
            String path=uri.getRawPath()==null||uri.getRawPath().isEmpty()?"/":uri.getRawPath();
            if(uri.getRawQuery()!=null)path+="?"+uri.getRawQuery();
            byte[] kb=new byte[16];new java.security.SecureRandom().nextBytes(kb);
            String key=java.util.Base64.getEncoder().encodeToString(kb);
            StringBuilder hs=new StringBuilder();
            hs.append("GET ").append(path).append(" HTTP/1.1\r\n")
              .append("Host: ").append(host).append(":").append(port).append("\r\n")
              .append("Upgrade: websocket\r\nConnection: Upgrade\r\n")
              .append("Sec-WebSocket-Key: ").append(key).append("\r\n")
              .append("Sec-WebSocket-Version: 13\r\n");
            for(String[] h:parseHeaders(headersText)){
                if(h[0].matches(".*[\\r\\n:].*")||h[1].matches(".*[\\r\\n].*"))continue;
                hs.append(h[0]).append(": ").append(h[1]).append("\r\n");
            }
            hs.append("\r\n");
            r.reqHeaders=parseHeaders(headersText);
            OutputStream out=sock.getOutputStream();
            out.write(hs.toString().getBytes(StandardCharsets.UTF_8));out.flush();
            InputStream in=new BufferedInputStream(sock.getInputStream());
            Http.Message resp=Http.readHead(in);
            String[] sl=resp.startLine.split(" ",3);
            try{r.statusCode=sl.length>1?Integer.parseInt(sl[1]):0;}catch(Exception e){r.statusCode=0;}
            r.statusText=sl.length>2?sl[2]:"";
            r.respHeaders=resp.headers;r.respStart=System.currentTimeMillis();
            if(r.statusCode!=101)throw new IOException("握手失败 HTTP "+r.statusCode);
            String msg=bodyText==null||bodyText.isEmpty()?"ping":bodyText;
            r.reqBody=msg.getBytes(StandardCharsets.UTF_8);
            out.write(Ws.buildFrame(1,r.reqBody,true));out.flush();
            r.reqEnd=System.currentTimeMillis();
            StringBuilder frames=new StringBuilder();
            try{
                while(true){
                    Ws.Frame f=Ws.readFrame(in);
                    if(f==null)break;
                    frames.append("[").append(f.opcodeName()).append("] ").append(f.text()).append("\n");
                    if(f.opcode==8)break;
                    if(f.opcode==9){out.write(Ws.buildFrame(10,f.payload,true));out.flush();}
                }
            }catch(java.net.SocketTimeoutException ignored){}
            try{out.write(Ws.buildFrame(8,new byte[0],true));out.flush();}catch(Exception ignored){}
            sock.close();
            r.respBody=frames.toString().getBytes(StandardCharsets.UTF_8);
            r.state="完成";
        }catch(Exception e){
            r.state="失败";r.note=errText(e);
        }
        r.respEnd=System.currentTimeMillis();
        r.reqRawSize=r.reqBody.length;r.respRawSize=r.respBody.length;
        state.store.add(r);
        return r;
    }

    String queryParamsText(String str) {
        int indexOf = str.indexOf(63);
        if (indexOf < 0 || indexOf == str.length() - 1) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (String str2 : str.substring(indexOf + 1).split("&")) {
            int indexOf2 = str2.indexOf(61);
            if (indexOf2 >= 0) {
                try {
                    sb.append(URLDecoder.decode(str2.substring(0, indexOf2), "UTF-8")).append('=').append(URLDecoder.decode(str2.substring(indexOf2 + 1), "UTF-8")).append('\n');
                } catch (Exception e) {
                    sb.append(str2).append('\n');
                }
            } else {
                sb.append(str2).append('\n');
            }
        }
        return sb.toString().trim();
    }

    String applyEnvVars(String str) {
        String string = this.state.prefs().getString("apiEnv", "");
        if (str == null || string.isEmpty()) {
            return str == null ? "" : str;
        }
        for (String str2 : string.split("\n")) {
            int indexOf = str2.indexOf(61);
            if (indexOf >= 0) {
                str = str.replace("{{" + str2.substring(0, indexOf).trim() + "}}", str2.substring(indexOf + 1).trim());
            }
        }
        return str;
    }

    String[] prepareApiSend(String str, String str2, String str3) {
        StringBuilder append;
        String str4;
        int i;
        String str5;
        int indexOf;
        String[] strArr;
        String applyEnvVars = applyEnvVars(str);
        String applyEnvVars2 = applyEnvVars(str2);
        String applyEnvVars3 = applyEnvVars(str3);
        String[] split = applyEnvVars(this.apiDraftScript).split("\n");
        int length = split.length;
        int i2 = 0;
        int i3 = 0;
        while (i3 < length) {
            final String trim = split[i3].trim();
            if (trim.startsWith("setHeader ")) {
                String trim2 = trim.substring(10).trim();
                int indexOf2 = trim2.indexOf(58);
                if (indexOf2 < 0) {
                    strArr = split;
                } else {
                    String trim3 = trim2.substring(i2, indexOf2).trim();
                    StringBuilder sb = new StringBuilder();
                    String[] split2 = applyEnvVars2.split("\n");
                    int length2 = split2.length;
                    int i4 = i2;
                    while (i4 < length2) {
                        String str6 = split2[i4];
                        String[] strArr2 = split2;
                        String[] strArr3 = split;
                        if (!str6.toLowerCase(Locale.ROOT).startsWith(trim3.toLowerCase(Locale.ROOT) + ":")) {
                            sb.append(str6).append('\n');
                        }
                        i4++;
                        split2 = strArr2;
                        split = strArr3;
                    }
                    strArr = split;
                    applyEnvVars2 = sb.toString() + trim2;
                }
            } else {
                strArr = split;
                if (trim.startsWith("removeHeader ")) {
                    String trim4 = trim.substring(13).trim();
                    StringBuilder sb2 = new StringBuilder();
                    for (String str7 : applyEnvVars2.split("\n")) {
                        if (!str7.toLowerCase(Locale.ROOT).startsWith(trim4.toLowerCase(Locale.ROOT) + ":")) {
                            sb2.append(str7).append('\n');
                        }
                    }
                    applyEnvVars2 = sb2.toString().trim();
                } else if (trim.startsWith("setBody ")) {
                    applyEnvVars3 = trim.substring(8);
                } else if (!trim.isEmpty()) {
                    postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda445
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.this.m188lambda$prepareApiSend$406$comyuezyucaptureMainActivity(trim);
                        }
                    });
                }
            }
            i3++;
            split = strArr;
            i2 = 0;
        }
        String str8 = this.apiAuthType;
        String str9 = this.apiAuthVal;
        if (this.apiAuthType.equals("继承")) {
            Iterator<Store.ApiItem> it = loadApiItemsCached().iterator();
            while (true) {
                if (!it.hasNext()) {
                    break;
                }
                Store.ApiItem next = it.next();
                if (next.folder.equals(this.apiFolder) && next.authType != null && !next.authType.equals("继承") && !next.authType.equals("无") && !next.authValLocked && next.authVal != null && !next.authVal.trim().isEmpty()) {
                    str8 = next.authType;
                    str9 = next.authVal;
                    break;
                }
            }
        }
        if (!str9.trim().isEmpty()) {
            String str10 = "Authorization";
            if (str8.equals("Bearer")) {
                str5 = "Bearer " + str9.trim();
                i = 0;
            } else if (str8.equals("Basic")) {
                str5 = "Basic " + Base64.encodeToString(str9.trim().getBytes(StandardCharsets.UTF_8), 2);
                i = 0;
            } else if (!str8.equals("API Key") || (indexOf = str9.indexOf(58)) <= 0) {
                i = 0;
                str10 = null;
                str5 = null;
            } else {
                i = 0;
                str10 = str9.substring(0, indexOf).trim();
                str5 = str9.substring(indexOf + 1).trim();
            }
            if (str10 != null && !str10.isEmpty()) {
                StringBuilder sb3 = new StringBuilder();
                String[] split3 = applyEnvVars2.split("\n");
                int length3 = split3.length;
                while (i < length3) {
                    String str11 = split3[i];
                    if (!str11.toLowerCase(Locale.ROOT).startsWith(str10.toLowerCase(Locale.ROOT) + ":")) {
                        sb3.append(str11).append('\n');
                    }
                    i++;
                }
                applyEnvVars2 = sb3.toString() + str10 + ": " + str5;
            }
        }
        if (this.apiUseCookie) {
            String headerFor = CookieJar.parse(this.state.prefs().getString("apiCookieJar", "")).headerFor(applyEnvVars, System.currentTimeMillis());
            if (!headerFor.isEmpty() && !applyEnvVars2.toLowerCase(Locale.ROOT).contains("cookie:")) {
                if (applyEnvVars2.isEmpty()) {
                    append = new StringBuilder();
                    str4 = "Cookie: ";
                } else {
                    append = new StringBuilder().append(applyEnvVars2);
                    str4 = "\nCookie: ";
                }
                applyEnvVars2 = append.append(str4).append(headerFor).toString();
            }
        }
        return new String[]{applyEnvVars, applyEnvVars2, applyEnvVars3};
    }

    /* renamed from: lambda$prepareApiSend$406$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m188lambda$prepareApiSend$406$comyuezyucaptureMainActivity(String str) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("脚本未知指令已忽略：" + str);
    }

    void saveResponseCookies(Record record) {
        CookieJar parse = CookieJar.parse(this.state.prefs().getString("apiCookieJar", ""));
        boolean z = false;
        for (String[] strArr : record.respHeaders) {
            if (strArr[0].equalsIgnoreCase("Set-Cookie")) {
                z |= parse.addSetCookie(record.url, strArr[1], System.currentTimeMillis());
            }
        }
        if (z) {
            this.state.prefs().edit().putString("apiCookieJar", parse.serialize()).apply();
        }
    }

    String applyParamsToUrl(String str, String str2) {
        int indexOf;
        int indexOf2 = str.indexOf(63);
        if (indexOf2 >= 0) {
            str = str.substring(0, indexOf2);
        }
        int indexOf3 = str.indexOf(35);
        if (indexOf3 >= 0) {
            str = str.substring(0, indexOf3);
        }
        StringBuilder sb = new StringBuilder();
        for (String str3 : str2.split("\n")) {
            String trim = str3.trim();
            if (!trim.isEmpty() && !trim.startsWith("#") && (indexOf = trim.indexOf(61)) >= 0) {
                if (sb.length() > 0) {
                    sb.append('&');
                }
                try {
                    sb.append(URLEncoder.encode(trim.substring(0, indexOf).trim(), "UTF-8")).append('=').append(URLEncoder.encode(trim.substring(indexOf + 1).trim(), "UTF-8"));
                } catch (Exception e) {
                }
            }
        }
        return sb.length() > 0 ? str + "?" + ((Object) sb) : str;
    }

    void renderApi() {
        HashMap hashMap = null;
        LinearLayout linearLayout;
        String str;
        LinearLayout linearLayout2;
        String[] strArr;
        int i;
        String str2;
        char c;
        LinearLayout linearLayout3;
        String str3;
        String str4;
        String[] strArr2;
        HashMap hashMap2;
        HashMap hashMap3;
        int i2;
        String[] strArr3;
        String str5 = "";
        LinearLayout pageScaffold = pageScaffold(this.apiComposerOpen ? ((this.activeTab >= 0 && this.activeTab < this.apiTabs.size()) ? tabDisplayName(this.apiTabs.get(this.activeTab)) : "未命名") : "集合", this.apiComposerOpen ? "" : (this.apiDetail ? this.apiFolder : ""));
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), 0);
        // Reqable layout (shots-reqable-0740): method dropdown + URL in
        // one bordered row, method green bold with caret. Independent impl.
        final LinearLayout row = this.ui.row(this);
        String[] strArr4 = {this.apiDraftMethod};
        final ArrayList<String> arrayList = new ArrayList(Arrays.asList("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"));
        if (this.apiDraftMethod != null && !arrayList.contains(this.apiDraftMethod)) {
            arrayList.add(0, this.apiDraftMethod);
        }
        final TextView methodBtn = this.ui.tv(this, (this.apiWsMode ? "WS" : this.apiDraftMethod) + "  \u25be", 15.0f, this.ui.good, true);
        methodBtn.setGravity(17);
        methodBtn.setSingleLine(true);
        methodBtn.setPadding(this.ui.dp(this, 14.0f), this.ui.dp(this, 11.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 11.0f));
        methodBtn.setClickable(true);
        if (!this.apiWsMode) {
            final String[] capMethod = strArr4;
            methodBtn.setOnClickListener(new View.OnClickListener() {
                @Override // android.view.View.OnClickListener
                public void onClick(View view) {
                    final String[] items = new String[arrayList.size() + 1];
                    for (int i7 = 0; i7 < arrayList.size(); i7++) items[i7] = arrayList.get(i7);
                    items[arrayList.size()] = "\u81ea\u5b9a\u4e49\u2026";
                    menuItems(items, i8 -> {
                            if (i8 < arrayList.size()) {
                                capMethod[0] = items[i8];
                                MainActivity.this.apiDraftMethod = items[i8];
                                methodBtn.setText(items[i8] + "  \u25be");
                            } else {
                                final EditText custom = MainActivity.this.ui.input(MainActivity.this, "\u5982 PROPFIND", MainActivity.this.apiDraftMethod);
                                custom.setSingleLine(true);
                                dialogBuilder().setTitle("\u81ea\u5b9a\u4e49\u65b9\u6cd5").setView(custom)
                                    .setNegativeButton("\u53d6\u6d88", (DialogInterface.OnClickListener) null)
                                    .setPositiveButton("\u786e\u5b9a", new DialogInterface.OnClickListener() {
                                        @Override // android.content.DialogInterface.OnClickListener
                                        public void onClick(DialogInterface d2, int i9) {
                                            String m = custom.getText().toString().trim().toUpperCase();
                                            if (!m.isEmpty()) {
                                                capMethod[0] = m;
                                                MainActivity.this.apiDraftMethod = m;
                                                methodBtn.setText(m + "  \u25be");
                                            }
                                        }
                                    }).show();
                            }
                    });
                }
            });
        }
        row.addView(methodBtn);
        View methodDivider = new View(this);
        methodDivider.setLayoutParams(new LinearLayout.LayoutParams(Math.max(1, this.ui.dp(this, 0.8f)), -1));
        methodDivider.setBackgroundColor(this.ui.line);
        row.addView(methodDivider);
        row.setBackground(this.ui.round(this, 0, this.ui.line, 6.0f));
        final EditText input = this.ui.input(this, this.apiWsMode ? "wss://example.com/socket" : "输入请求URL", this.apiDraftUrl);
        input.setSingleLine(true);
        input.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.11
            @Override // android.text.TextWatcher
            public void beforeTextChanged(CharSequence charSequence, int i3, int i4, int i5) {
            }

            @Override // android.text.TextWatcher
            public void onTextChanged(CharSequence charSequence, int i3, int i4, int i5) {
            }

            @Override // android.text.TextWatcher
            public void afterTextChanged(Editable editable) {
                MainActivity.this.apiDraftUrl = editable.toString();
            }
        });
        input.setBackground(null);
        input.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(input);
        col.addView(row);
        if (this.state.store.settings.urlHint) {
            final LinkedHashSet linkedHashSet = new LinkedHashSet();
            Iterator<Store.ApiItem> it = loadApiItemsCached().iterator();
            while (it.hasNext()) {
                linkedHashSet.add(it.next().url);
            }
            for (Record record : this.state.store.records) {
                if (!record.url.isEmpty()) {
                    linkedHashSet.add(record.url);
                }
            }
            final LinearLayout linearLayout4 = new LinearLayout(this);
            linearLayout4.setOrientation(0);
            final HorizontalScrollView horizontalScrollView2 = new HorizontalScrollView(this);
            horizontalScrollView2.setHorizontalScrollBarEnabled(false);
            horizontalScrollView2.addView(linearLayout4);
            final Runnable runnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda22
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m199lambda$renderApi$409$comyuezyucaptureMainActivity(linearLayout4, input, linkedHashSet, horizontalScrollView2);
                }
            };
            input.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.12
                @Override // android.text.TextWatcher
                public void beforeTextChanged(CharSequence charSequence, int i3, int i4, int i5) {
                }

                @Override // android.text.TextWatcher
                public void onTextChanged(CharSequence charSequence, int i3, int i4, int i5) {
                }

                @Override // android.text.TextWatcher
                public void afterTextChanged(Editable editable) {
                    runnable.run();
                }
            });
            col.addView(horizontalScrollView2);
            runnable.run();
        }
        int i3 = 8;
        col.addView(space(8));
        LinearLayout row2 = this.ui.row(this);
        final String[] strArr5 = {"消息", "参数", "请求头", "文档", "设置", "授权", "预设", "脚本"};
        HashMap hashMap4 = new HashMap();
        HashMap hashMap5 = new HashMap();
        int i4 = 0;
        while (i4 < i3) {
            String str7 = strArr5[i4];
            LinearLayout col2 = this.ui.col(this);
            int i5 = i4;
            HashMap hashMap6 = hashMap5;
            HashMap hashMap7 = hashMap4;
            LinearLayout linearLayout5 = row2;
            TextView tv = this.ui.tv(this, str7, 15.0f, str7.equals(this.apiTab) ? this.ui.text : this.ui.sub, str7.equals(this.apiTab));
            tv.setGravity(17);
            tv.setSingleLine(true);
            tv.setPadding(this.ui.dp(this, 14.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 8.0f));
            tv.setClickable(true);
            col2.addView(tv);
            View view = new View(this);
            view.setLayoutParams(new LinearLayout.LayoutParams(-1, this.ui.dp(this, 2.5f)));
            view.setBackgroundColor(str7.equals(this.apiTab) ? this.ui.accent : 0);
            hashMap6.put(str7, view);
            col2.addView(view);
            hashMap7.put(str7, tv);
            linearLayout5.addView(col2);
            i4 = i5 + 1;
            row2 = linearLayout5;
            i3 = 8;
            hashMap4 = hashMap7;
            hashMap5 = hashMap6;
        }
        HashMap hashMap8 = hashMap4;
        HashMap hashMap9 = hashMap5;
        HashMap hashMap10 = hashMap8;
        HorizontalScrollView horizontalScrollView3 = new HorizontalScrollView(this);
        horizontalScrollView3.setHorizontalScrollBarEnabled(false);
        horizontalScrollView3.addView(row2);
        col.addView(horizontalScrollView3);
        col.addView(space(8));
        final LinearLayout col3 = this.ui.col(this);
        final EditText input2 = this.ui.input(this, "查询参数（每行 名=值，应用到 URL）", (!this.apiParamsDirty || this.apiDraftParams == null) ? queryParamsText(this.apiDraftUrl) : this.apiDraftParams);
        input2.setMinLines(3);
        input2.setGravity(48);
        input2.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.13
            @Override // android.text.TextWatcher
            public void beforeTextChanged(CharSequence charSequence, int i6, int i7, int i8) {
            }

            @Override // android.text.TextWatcher
            public void onTextChanged(CharSequence charSequence, int i6, int i7, int i8) {
            }

            @Override // android.text.TextWatcher
            public void afterTextChanged(Editable editable) {
                MainActivity.this.apiDraftParams = editable.toString();
                MainActivity.this.apiParamsDirty = true;
            }
        });
        LinearLayout col4 = this.ui.col(this);
        String[] split = ((!this.apiParamsDirty || this.apiDraftParams == null) ? queryParamsText(this.apiDraftUrl) : this.apiDraftParams).split("\n");
        int length = split.length;
        int i6 = 0;
        while (true) {
            hashMap = hashMap10;
            linearLayout = pageScaffold;
            if (i6 >= length) {
                break;
            }
            String str8 = split[i6];
            if (str8.trim().isEmpty()) {
                strArr2 = split;
                str4 = str5;
                strArr3 = strArr4;
                hashMap2 = hashMap;
                hashMap3 = hashMap9;
                i2 = i6;
            } else {
                boolean z = !str8.trim().startsWith("#");
                final String trim = z ? str8.trim() : str8.trim().substring(1).trim();
                int indexOf = trim.indexOf(61);
                if (indexOf >= 0) {
                    linearLayout3 = col4;
                    str3 = trim.substring(0, indexOf);
                } else {
                    linearLayout3 = col4;
                    str3 = trim;
                }
                String substring = indexOf >= 0 ? trim.substring(indexOf + 1) : str5;
                LinearLayout row3 = this.ui.row(this);
                str4 = str5;
                row3.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 6.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 6.0f));
                CheckBox checkBox = new CheckBox(this);
                checkBox.setChecked(z);
                checkBox.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda33
                    @Override // android.widget.CompoundButton.OnCheckedChangeListener
                    public final void onCheckedChanged(CompoundButton compoundButton, boolean z2) {
                        MainActivity.lambda$renderApi$410(input2, trim, compoundButton, z2);
                    }
                });
                row3.addView(checkBox);
                LinearLayout linearLayout6 = linearLayout3;
                strArr2 = split;
                hashMap2 = hashMap;
                hashMap3 = hashMap9;
                i2 = i6;
                TextView tv2 = this.ui.tv(this, str3, 14.0f, this.ui.text, false);
                tv2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
                row3.addView(tv2);
                strArr3 = strArr4;
                TextView tv3 = this.ui.tv(this, substring, 14.0f, this.ui.sub, false);
                tv3.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
                row3.addView(tv3);
                IconView iconView = new IconView(this, "trash", this.ui.sub, 18.0f);
                iconView.setClickable(true);
                iconView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda38
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view2) {
                        MainActivity.this.m200lambda$renderApi$411$comyuezyucaptureMainActivity(input2, trim, view2);
                    }
                });
                row3.addView(iconView);
                col4 = linearLayout6;
                col4.addView(row3);
                col4.addView(this.ui.hairline(this));
            }
            i6 = i2 + 1;
            split = strArr2;
            pageScaffold = linearLayout;
            hashMap9 = hashMap3;
            hashMap10 = hashMap2;
            strArr4 = strArr3;
            str5 = str4;
        }
        String str9 = str5;
        final String[] strArr6 = strArr4;
        final HashMap hashMap11 = hashMap9;
        col3.addView(col4);
        col3.addView(input2);
        Button button = this.ui.button(this, "应用参数到 URL", false);
        button.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda39
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m201lambda$renderApi$412$comyuezyucaptureMainActivity(input, input2, view2);
            }
        });
        col3.addView(space(8));
        col3.addView(button);
        col.addView(col3);
        final LinearLayout col5 = this.ui.col(this);
        String[][] strArr7 = {new String[]{"JSON 请求", "Content-Type: application/json"}, new String[]{"表单请求", "Content-Type: application/x-www-form-urlencoded"}, new String[]{"Bearer 鉴权", "Authorization: Bearer "}, new String[]{"浏览器 UA", "User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36"}};
        for (int i7 = 0; i7 < 4; i7++) {
            final String[] strArr8 = strArr7[i7];
            TextView chipView2 = this.ui.chipView(this, strArr8[0], false);
            chipView2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda40
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    MainActivity.this.m202lambda$renderApi$413$comyuezyucaptureMainActivity(strArr8, view2);
                }
            });
            col5.addView(chipView2);
            col5.addView(space(6));
        }
        col.addView(col5);
        final LinearLayout col6 = this.ui.col(this);
        EditText input3 = this.ui.input(this, "发送前脚本（随集合保存，每行一条）\nsetHeader 名: 值\nremoveHeader 名\nsetBody 文本", this.apiDraftScript);
        input3.setMinLines(4);
        input3.setGravity(48);
        input3.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.14
            @Override // android.text.TextWatcher
            public void beforeTextChanged(CharSequence charSequence, int i8, int i9, int i10) {
            }

            @Override // android.text.TextWatcher
            public void onTextChanged(CharSequence charSequence, int i8, int i9, int i10) {
            }

            @Override // android.text.TextWatcher
            public void afterTextChanged(Editable editable) {
                MainActivity.this.apiDraftScript = editable.toString();
            }
        });
        col6.addView(input3);
        col.addView(col6);
        final LinearLayout col7 = this.ui.col(this);
        String str10 = "#";
        TextView tv4 = this.ui.tv(this, "授权类型  " + this.apiAuthType + "  ▾", 14.0f, this.ui.text, false);
        tv4.setPadding(0, this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 8.0f));
        tv4.setClickable(true);
        tv4.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda41
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m204lambda$renderApi$415$comyuezyucaptureMainActivity(view2);
            }
        });
        col7.addView(tv4);
        if (this.apiAuthType.equals("继承")) {
            col7.addView(this.ui.tv(this, "继承同文件夹集合中最近保存的授权；无可继承时不注入", 13.0f, this.ui.sub, false));
        } else if (!this.apiAuthType.equals("无")) {
            if (this.apiAuthType.equals("Bearer")) {
                str = "Token（发送时加 Authorization: Bearer …）";
            } else {
                str = this.apiAuthType.equals("Basic") ? "用户名:密码（发送时 Base64）" : "头名: 值（如 X-API-Key: abc）";
            }
            EditText input4 = this.ui.input(this, str, this.apiAuthVal);
            input4.setSingleLine(true);
            input4.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.15
                @Override // android.text.TextWatcher
                public void beforeTextChanged(CharSequence charSequence, int i8, int i9, int i10) {
                }

                @Override // android.text.TextWatcher
                public void onTextChanged(CharSequence charSequence, int i8, int i9, int i10) {
                }

                @Override // android.text.TextWatcher
                public void afterTextChanged(Editable editable) {
                    MainActivity.this.apiAuthVal = editable.toString();
                }
            });
            col7.addView(input4);
        }
        col.addView(col7);
        LinearLayout col8 = this.ui.col(this);
        LinearLayout row4 = this.ui.row(this);
        LinearLayout linearLayout7 = col8;
        TextView tv5 = this.ui.tv(this, "Markdown", 13.0f, this.ui.sub, false);
        tv5.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row4.addView(tv5);
        final boolean[] zArr = {false};
        final TextView tv6 = this.ui.tv(this, "", 13.5f, this.ui.text, false);
        tv6.setTextIsSelectable(true);
        tv6.setVisibility(8);
        final EditText input5 = this.ui.input(this, "使用Markdown编写API文档", this.apiDoc);
        input5.setMinLines(6);
        input5.setGravity(48);
        input5.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.16
            @Override // android.text.TextWatcher
            public void beforeTextChanged(CharSequence charSequence, int i8, int i9, int i10) {
            }

            @Override // android.text.TextWatcher
            public void onTextChanged(CharSequence charSequence, int i8, int i9, int i10) {
            }

            @Override // android.text.TextWatcher
            public void afterTextChanged(Editable editable) {
                MainActivity.this.apiDoc = editable.toString();
            }
        });
        final TextView chipView3 = this.ui.chipView(this, "预览", false);
        chipView3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda42
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m205lambda$renderApi$416$comyuezyucaptureMainActivity(zArr, tv6, input5, chipView3, view2);
            }
        });
        row4.addView(chipView3);
        TextView chipView4 = this.ui.chipView(this, "复制", false);
        chipView4.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda43
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m206lambda$renderApi$417$comyuezyucaptureMainActivity(view2);
            }
        });
        row4.addView(chipView4);
        linearLayout7.addView(row4);
        linearLayout7.addView(input5);
        linearLayout7.addView(tv6);
        col.addView(linearLayout7);
        final LinearLayout col9 = this.ui.col(this);
        col9.addView(this.ui.tv(this, "请求设置", 13.0f, this.ui.sub, false));
        col9.addView(space(6));
        col9.addView(this.ui.tv(this, "协议", 16.0f, this.ui.text, true));
        col9.addView(this.ui.tv(this, "自动/HTTP/1.1 直连发送；HTTP/2、HTTP/3 发送未做，不假装。", 12.5f, this.ui.sub, false));
        TextView tv7 = this.ui.tv(this, this.apiProtocol + "  ▾", 14.0f, this.ui.text, false);
        tv7.setPadding(0, this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 8.0f));
        tv7.setClickable(true);
        tv7.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda44
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m208lambda$renderApi$419$comyuezyucaptureMainActivity(view2);
            }
        });
        col9.addView(tv7);
        col9.addView(this.ui.tv(this, "重定向", 16.0f, this.ui.text, true));
        LinearLayout row5 = this.ui.row(this);
        row5.setPadding(0, this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 8.0f));
        int i8 = 0;
        while (i8 <= 10) {
            TextView chipView5 = this.ui.chipView(this, String.valueOf(i8), i8 == this.apiRedirects);
            final int cap12627i8 = i8;
            chipView5.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda12
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    MainActivity.this.m209lambda$renderApi$420$comyuezyucaptureMainActivity(cap12627i8, view2);
                }
            });
            row5.addView(chipView5);
            if (i8 == 7) {
                col9.addView(row5);
                row5 = this.ui.row(this);
                row5.setPadding(0, 0, 0, this.ui.dp(this, 8.0f));
            }
            i8++;
        }
        col9.addView(row5);
        col9.addView(this.ui.tv(this, "代理", 16.0f, this.ui.text, true));
        TextView tv8 = this.ui.tv(this, this.apiProxy + "  ▾", 14.0f, this.ui.text, false);
        tv8.setPadding(0, this.ui.dp(this, 8.0f), 0, this.ui.dp(this, 8.0f));
        tv8.setClickable(true);
        tv8.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda13
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m211lambda$renderApi$422$comyuezyucaptureMainActivity(view2);
            }
        });
        col9.addView(tv8);
        col9.addView(this.ui.tv(this, "自动保存", 16.0f, this.ui.text, true));
        col9.addView(switchRow2("自动保存到历史", "发送请求后是否自动保存到历史记录（调试列表）。", this.apiAutoSave, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda14
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m212lambda$renderApi$423$comyuezyucaptureMainActivity((Boolean) obj);
            }
        }));
        col9.addView(this.ui.tv(this, "使用Cookie", 16.0f, this.ui.text, true));
        col9.addView(switchRow2("使用 Cookie Jar", "自动保存响应Cookie到Cookie Jar，请求时自动带入相关Cookie。", this.apiUseCookie, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda15
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m213lambda$renderApi$424$comyuezyucaptureMainActivity((Boolean) obj);
            }
        }));
        col.addView(col9);
        final LinearLayout col10 = this.ui.col(this);
        LinearLayout row6 = this.ui.row(this);
        row6.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f));
        TextView tv9 = this.ui.tv(this, "已隐藏6项", 13.5f, this.ui.sub, false);
        tv9.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row6.addView(tv9);
        final IconView iconView2 = new IconView(this, "eye", this.ui.sub, 20.0f);
        row6.addView(iconView2);
        final TextView tv10 = this.ui.tv(this, "Host（自动）\nContent-Length（自动）\nConnection: close\nAccept-Encoding: gzip, deflate\nUser-Agent: YuCapture/0.1.0\nAccept: */*", 13.0f, this.ui.sub, false);
        char c2 = '\b';
        tv10.setVisibility(8);
        row6.setClickable(true);
        row6.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda16
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.lambda$renderApi$425(tv10, iconView2, view2);
            }
        });
        col10.addView(row6);
        col10.addView(tv10);
        String[] split2 = this.apiDraftHeaders.split("\n");
        int length2 = split2.length;
        int i9 = 0;
        while (i9 < length2) {
            String str11 = split2[i9];
            if (str11.trim().isEmpty()) {
                c = c2;
                strArr = split2;
                i = length2;
                linearLayout2 = linearLayout7;
                str2 = str10;
            } else {
                String str12 = str10;
                boolean z2 = !str11.trim().startsWith(str12);
                String trim2 = str11.trim();
                if (!z2) {
                    trim2 = trim2.substring(1).trim();
                }
                final String str13 = trim2;
                int indexOf2 = str13.indexOf(58);
                String substring2 = indexOf2 >= 0 ? str13.substring(0, indexOf2) : str13;
                String trim3 = indexOf2 >= 0 ? str13.substring(indexOf2 + 1).trim() : str9;
                LinearLayout row7 = this.ui.row(this);
                linearLayout2 = linearLayout7;
                strArr = split2;
                i = length2;
                row7.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 6.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 6.0f));
                CheckBox checkBox2 = new CheckBox(this);
                checkBox2.setChecked(z2);
                checkBox2.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda17
                    @Override // android.widget.CompoundButton.OnCheckedChangeListener
                    public final void onCheckedChanged(CompoundButton compoundButton, boolean z3) {
                        MainActivity.this.m214lambda$renderApi$426$comyuezyucaptureMainActivity(str13, compoundButton, z3);
                    }
                });
                row7.addView(checkBox2);
                str2 = str12;
                c = '\b';
                TextView tv11 = this.ui.tv(this, substring2, 14.0f, this.ui.text, false);
                tv11.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
                row7.addView(tv11);
                TextView tv12 = this.ui.tv(this, trim3, 14.0f, this.ui.sub, false);
                tv12.setSingleLine(true);
                tv12.setEllipsize(TextUtils.TruncateAt.END);
                tv12.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
                row7.addView(tv12);
                IconView iconView3 = new IconView(this, "trash", this.ui.sub, 18.0f);
                iconView3.setClickable(true);
                iconView3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda18
                    @Override // android.view.View.OnClickListener
                    public final void onClick(View view2) {
                        MainActivity.this.m215lambda$renderApi$427$comyuezyucaptureMainActivity(str13, view2);
                    }
                });
                row7.addView(iconView3);
                col10.addView(row7);
                col10.addView(this.ui.hairline(this));
            }
            i9++;
            str10 = str2;
            c2 = c;
            linearLayout7 = linearLayout2;
            split2 = strArr;
            length2 = i;
        }
        final LinearLayout linearLayout8 = linearLayout7;
        col.addView(col10);
        final EditText input6 = this.ui.input(this, "请求头（每行 名: 值）", this.apiDraftHeaders);
        input6.setMinLines(3);
        input6.setGravity(48);
        input6.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.17
            @Override // android.text.TextWatcher
            public void beforeTextChanged(CharSequence charSequence, int i10, int i11, int i12) {
            }

            @Override // android.text.TextWatcher
            public void onTextChanged(CharSequence charSequence, int i10, int i11, int i12) {
            }

            @Override // android.text.TextWatcher
            public void afterTextChanged(Editable editable) {
                MainActivity.this.apiDraftHeaders = editable.toString();
            }
        });
        col.addView(input6);
        final LinearLayout col11 = this.ui.col(this);
        TextView tv13 = this.ui.tv(this, "数据类型  Text  ▾", 13.5f, this.ui.sub, false);
        tv13.setClickable(true);
        tv13.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda19
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m217lambda$renderApi$429$comyuezyucaptureMainActivity(view2);
            }
        });
        tv13.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 4.0f));
        col11.addView(tv13);
        if (this.apiDraftBody.isEmpty()) {
            col11.addView(this.ui.tv(this, "编辑区（请求体/消息内容）", 13.0f, this.ui.sub, false));
        }
        col.addView(col11);
        final EditText input7 = this.ui.input(this, this.apiWsMode ? "消息内容（发送的文本帧）" : "请求体（POST/PUT 时）", this.apiDraftBody);
        input7.setMinLines(3);
        input7.setGravity(48);
        input7.addTextChangedListener(new TextWatcher() { // from class: com.yuez.yucapture.MainActivity.18
            @Override // android.text.TextWatcher
            public void beforeTextChanged(CharSequence charSequence, int i10, int i11, int i12) {
            }

            @Override // android.text.TextWatcher
            public void onTextChanged(CharSequence charSequence, int i10, int i11, int i12) {
            }

            @Override // android.text.TextWatcher
            public void afterTextChanged(Editable editable) {
                MainActivity.this.apiDraftBody = editable.toString();
            }
        });
        col.addView(input7);
        col.addView(space(10));
        final HashMap capHashMap = hashMap;
        final Runnable runnable2 = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda20
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m218lambda$renderApi$430$comyuezyucaptureMainActivity(col3, input7, col11, input6, col10, col5, col6, col7, linearLayout8, col9, strArr5, capHashMap, hashMap11, input2, input);
            }
        };
        for (int i10 = 0; i10 < 8; i10++) {
            final String str14 = strArr5[i10];
            ((TextView) hashMap.get(str14)).setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda21
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    MainActivity.this.m219lambda$renderApi$431$comyuezyucaptureMainActivity(str14, runnable2, view2);
                }
            });
        }
        runnable2.run();
        final Button button2 = this.ui.button(this, "发送请求", true);
        final TextView tv14 = this.ui.tv(this, "", 13.0f, this.ui.sub, false);
        tv14.setPadding(0, this.ui.dp(this, 12.0f), 0, 0);
        tv14.setTextIsSelectable(true);
        button2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda23
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m224lambda$renderApi$437$comyuezyucaptureMainActivity(input, button2, tv14, input6, input7, strArr6, view2);
            }
        });
        final Button button3 = this.ui.button(this, "保存到集合", false);
        button3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda24
            @Override // android.view.View.OnClickListener
            public final void onClick(View view2) {
                MainActivity.this.m225lambda$renderApi$440$comyuezyucaptureMainActivity(input, strArr6, input6, input7, view2);
            }
        });
        LinearLayout row8 = this.ui.row(this);
        button2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row8.addView(button2);
        row8.addView(iconBtn("dots", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda25
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m239lambda$renderApi$455$comyuezyucaptureMainActivity(button3, strArr6, input, input6, input7);
            }
        }));
        col.addView(row8);
        col.addView(space(8));
        col.addView(button3);
        // Reqable bottom bar: request / response jump.
        LinearLayout reqRespBar = this.ui.row(this);
        TextView reqJump = this.ui.tv(this, "\u2191 \u8bf7\u6c42", 15.0f, this.ui.accent, true);
        reqJump.setGravity(17); reqJump.setPadding(0,this.ui.dp(this,12.0f),0,this.ui.dp(this,12.0f));
        reqJump.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f)); reqJump.setClickable(true);
        reqJump.setOnClickListener(v->{ if(this.currentScaffoldScroll!=null)this.currentScaffoldScroll.smoothScrollTo(0,0); });
        TextView respJump = this.ui.tv(this, "\u2193 \u54cd\u5e94", 15.0f, this.ui.sub, false);
        respJump.setGravity(17); respJump.setPadding(0,this.ui.dp(this,12.0f),0,this.ui.dp(this,12.0f));
        respJump.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f)); respJump.setClickable(true);
        respJump.setOnClickListener(v->{
            if(tv14.getText().length()==0){showNotice("\u5c1a\u672a\u53d1\u9001\uff0c\u65e0\u54cd\u5e94");return;}
            if(this.currentScaffoldScroll!=null)this.currentScaffoldScroll.smoothScrollTo(0,tv14.getTop());
        });
        reqRespBar.addView(reqJump); reqRespBar.addView(respJump);
        col.addView(space(8)); col.addView(this.ui.hairline(this)); col.addView(reqRespBar);
        col.addView(tv14);
        col.setVisibility(this.apiComposerOpen ? 0 : 8);
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        LinkedHashMap linkedHashMap = new LinkedHashMap();
        Iterator<String> it2 = this.state.store.settings.apiFolders.iterator();
        while (it2.hasNext()) {
            linkedHashMap.put(it2.next(), 0);
        }
        for (Store.ApiItem apiItem : loadApiItemsCached) {
            linkedHashMap.put(apiItem.folder, Integer.valueOf(((Integer) linkedHashMap.getOrDefault(apiItem.folder, 0)).intValue() + 1));
        }
        if (this.apiDetail) {
            if (this.apiComposerOpen) {
                // Reqable 未命名页顶栏: 发送 + 保存 + 三点
                this.scaffoldBar.addView(iconBtn("plane", this.ui.text, ()->button2.performClick()));
                this.scaffoldBar.addView(iconBtn("save", this.ui.text, ()->button3.performClick()));
                this.scaffoldBar.addView(iconBtn("dots", this.ui.text, ()->m239lambda$renderApi$455$comyuezyucaptureMainActivity(button3, strArr6, input, input6, input7)));
            } else {
            this.scaffoldBar.addView(iconBtn("plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda26
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m242lambda$renderApi$458$comyuezyucaptureMainActivity();
                }
            }));
            this.scaffoldBar.addView(iconBtn("folder-plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda27
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m244lambda$renderApi$460$comyuezyucaptureMainActivity();
                }
            }));
            this.scaffoldBar.addView(iconBtn("gear", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda28
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m250lambda$renderApi$466$comyuezyucaptureMainActivity();
                }
            }));
            }
            linearLayout.addView(col);
            boolean z3 = false;
            for (final Store.ApiItem apiItem2 : loadApiItemsCached) {
                if (apiItem2.folder.equals(this.apiFolder)) {
                    final View menuRow = this.ui.menuRow(this, "code", apiItem2.name, "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda29
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.this.m251lambda$renderApi$467$comyuezyucaptureMainActivity(apiItem2);
                        }
                    });
                    final Runnable runnable3 = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda30
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.this.m253lambda$renderApi$470$comyuezyucaptureMainActivity(apiItem2);
                        }
                    };
                    menuRow.setOnLongClickListener(new View.OnLongClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda31
                        @Override // android.view.View.OnLongClickListener
                        public final boolean onLongClick(View view2) {
                            return MainActivity.this.m256lambda$renderApi$473$comyuezyucaptureMainActivity(menuRow, apiItem2, runnable3, view2);
                        }
                    });
                    linearLayout.addView(swipeLeftRemove(menuRow, runnable3));
                    linearLayout.addView(this.ui.hairline(this));
                    z3 = true;
                }
            }
            if (!z3 && !this.apiComposerOpen) {
                TextView tv15 = this.ui.tv(this, "此集合还没有请求\n点右上 + 新建，或从抓包记录长按「添加到集合」", 13.5f, this.ui.sub, false);
                tv15.setGravity(17);
                tv15.setPadding(this.ui.dp(this,24.0f), this.ui.dp(this,120.0f), this.ui.dp(this,24.0f), 0);
                linearLayout.addView(tv15);
                return;
            }
            return;
        }
        this.scaffoldBar.addView(iconBtn("folder-plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda32
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m258lambda$renderApi$475$comyuezyucaptureMainActivity();
            }
        }));
        this.scaffoldBar.addView(iconBtn("dots", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda34
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m264lambda$renderApi$481$comyuezyucaptureMainActivity();
            }
        }));
        if (linkedHashMap.isEmpty()) {
            IconView iconView4 = new IconView(this, "folder", this.ui.sub, 40.0f);
            LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(this.ui.dp(this, 40.0f), this.ui.dp(this, 40.0f));
            layoutParams.gravity = 1;
            layoutParams.topMargin = this.ui.dp(this, 190.0f);
            iconView4.setLayoutParams(layoutParams);
            linearLayout.addView(iconView4);
            TextView tv16 = this.ui.tv(this, "没有任何集合", 14.0f, this.ui.sub, false);
            tv16.setGravity(17);
            tv16.setPadding(0, this.ui.dp(this, 14.0f), 0, this.ui.dp(this, 18.0f));
            linearLayout.addView(tv16);
            TextView tv17 = this.ui.tv(this, "新建集合", 15.0f, this.ui.accent, false);
            tv17.setGravity(17);
            tv17.setBackground(this.ui.round(this, 0, this.ui.accent, 6.0f));
            tv17.setPadding(this.ui.dp(this, 28.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 28.0f), this.ui.dp(this, 10.0f));
            LinearLayout.LayoutParams layoutParams2 = new LinearLayout.LayoutParams(-2, -2);
            layoutParams2.gravity = 1;
            tv17.setLayoutParams(layoutParams2);
            tv17.setClickable(true);
            tv17.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda35
                @Override // android.view.View.OnClickListener
                public final void onClick(View view2) {
                    MainActivity.this.m266lambda$renderApi$483$comyuezyucaptureMainActivity(view2);
                }
            });
            linearLayout.addView(tv17);
            return;
        }
        for (String str15 : (java.util.Set<String>) linkedHashMap.keySet()) {
            final String folderName = str15;
            View folderRow = this.ui.menuRow(this, "stack", folderName, linkedHashMap.get(str15) + " 条", () -> {
                this.apiFolder = folderName; this.apiDetail = true; this.apiComposerOpen = false; renderApi();
            });
            folderRow.setOnLongClickListener(v -> m271lambda$renderApi$489$comyuezyucaptureMainActivity(folderName, v));
            linearLayout.addView(folderRow);
            linearLayout.addView(this.ui.hairline(this));
        }
        if (loadApiItemsCached.isEmpty()) {
            linearLayout.addView(this.ui.sectionTitle(this, "怎么用"));
            linearLayout.addView(this.ui.menuRowSub(this, "plus", "新建请求", "点进集合后点右上 +，填 URL 就能发送", null));
            linearLayout.addView(this.ui.menuRowSub(this, "plane", "从抓包添加", "抓包列表长按一条记录，选「添加到集合」", null));
            linearLayout.addView(this.ui.menuRowSub(this, "download", "导入 Postman", "右上菜单可导入 Postman Collection 文件", null));
        }
    }

    /* renamed from: lambda$renderApi$407$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m198lambda$renderApi$407$comyuezyucaptureMainActivity(String[] strArr, String str, LinearLayout linearLayout, View view) {
        strArr[0] = str;
        this.apiDraftMethod = str;
        for (int i = 0; i < linearLayout.getChildCount(); i++) {
            TextView textView = (TextView) linearLayout.getChildAt(i);
            boolean equals = textView.getText().toString().equals(str);
            Ui ui = this.ui;
            Ui ui2 = this.ui;
            textView.setBackground(ui.round(this, equals ? ui2.accent : ui2.chip, equals ? 0 : this.ui.line, 6.0f));
            textView.setTextColor(equals ? this.ui.dark ? -14606047 : -1 : this.ui.text);
        }
    }

    /* renamed from: lambda$renderApi$409$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m199lambda$renderApi$409$comyuezyucaptureMainActivity(LinearLayout linearLayout, final EditText editText, LinkedHashSet linkedHashSet, HorizontalScrollView horizontalScrollView) {
        linearLayout.removeAllViews();
        String trim = editText.getText().toString().trim();
        Iterator it = linkedHashSet.iterator();
        int i = 0;
        while (it.hasNext()) {
            String str = (String) it.next();
            if (i >= 8) {
                break;
            }
            if (trim.isEmpty() || str.toLowerCase(Locale.ROOT).contains(trim.toLowerCase(Locale.ROOT))) {
                if (!str.equals(trim)) {
                    String maskUrl = Export.maskUrl(str, true);
                    Ui ui = this.ui;
                    if (maskUrl.length() > 42) {
                        maskUrl = maskUrl.substring(0, 42) + "…";
                    }
                    TextView chipView = ui.chipView(this, maskUrl, false);
                    chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda644
                        @Override // android.view.View.OnClickListener
                        public final void onClick(View view) {
                            MainActivity.lambda$renderApi$408(editText, str, view);
                        }
                    });
                    linearLayout.addView(chipView);
                    i++;
                }
            }
        }
        horizontalScrollView.setVisibility(i <= 0 ? 8 : 0);
    }

    static /* synthetic */ void lambda$renderApi$408(EditText editText, String str, View view) {
        editText.setText(str);
        editText.setSelection(str.length());
    }

    static /* synthetic */ void lambda$renderApi$410(EditText editText, String str, CompoundButton compoundButton, boolean z) {
        StringBuilder sb = new StringBuilder();
        String[] split = editText.getText().toString().split("\n");
        int length = split.length;
        for (int i = 0; i < length; i++) {
            String str2 = split[i];
            if (!str2.trim().isEmpty()) {
                String trim = str2.trim().startsWith("#") ? str2.trim().substring(1).trim() : str2.trim();
                if (trim.equals(str)) {
                    str2 = z ? trim : "#" + trim;
                }
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(str2);
            }
        }
        editText.setText(sb.toString());
    }

    /* renamed from: lambda$renderApi$411$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m200lambda$renderApi$411$comyuezyucaptureMainActivity(EditText editText, String str, View view) {
        StringBuilder sb = new StringBuilder();
        for (String str2 : editText.getText().toString().split("\n")) {
            if (!(str2.trim().startsWith("#") ? str2.trim().substring(1).trim() : str2.trim()).equals(str) && !str2.trim().isEmpty()) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(str2);
            }
        }
        editText.setText(sb.toString());
        renderApi();
    }

    /* renamed from: lambda$renderApi$412$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m201lambda$renderApi$412$comyuezyucaptureMainActivity(EditText editText, EditText editText2, View view) {
        int indexOf;
        String trim = editText.getText().toString().trim();
        int indexOf2 = trim.indexOf(63);
        if (indexOf2 >= 0) {
            trim = trim.substring(0, indexOf2);
        }
        StringBuilder sb = new StringBuilder();
        for (String str : editText2.getText().toString().split("\n")) {
            String trim2 = str.trim();
            if (!trim2.isEmpty() && !trim2.startsWith("#") && (indexOf = trim2.indexOf(61)) >= 0) {
                if (sb.length() > 0) {
                    sb.append('&');
                }
                try {
                    sb.append(URLEncoder.encode(trim2.substring(0, indexOf).trim(), "UTF-8")).append('=').append(URLEncoder.encode(trim2.substring(indexOf + 1).trim(), "UTF-8"));
                } catch (Exception e) {
                }
            }
        }
        if (sb.length() > 0) {
            trim = trim + "?" + ((Object) sb);
        }
        editText.setText(trim);
        this.apiDraftUrl = trim;
        this.apiParamsDirty = false;
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("参数已应用到 URL");
    }

    /* renamed from: lambda$renderApi$413$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m202lambda$renderApi$413$comyuezyucaptureMainActivity(String[] strArr, View view) {
        String str = this.apiDraftHeaders;
        String substring = strArr[1].substring(0, strArr[1].indexOf(58));
        if (str.toLowerCase(Locale.ROOT).contains(substring.toLowerCase(Locale.ROOT) + ":")) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("请求头已有 " + substring);
            return;
        }
        this.apiDraftHeaders = str.isEmpty() ? strArr[1] : str + "\n" + strArr[1];
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已添加预设头 " + substring + "（请求头页签查看）");
        renderApi();
    }

    /* renamed from: lambda$renderApi$415$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m204lambda$renderApi$415$comyuezyucaptureMainActivity(View view) {
        final String[] strArr = {"继承", "无", "Bearer", "Basic", "API Key"};
        int i = 0;
        for (int i2 = 0; i2 < 5; i2++) {
            if (strArr[i2].equals(this.apiAuthType)) {
                i = i2;
            }
        }
        dialogBuilder().setTitle("授权类型").setSingleChoiceItems(strArr, i, new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda116
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i3) {
                MainActivity.this.m203lambda$renderApi$414$comyuezyucaptureMainActivity(strArr, dialogInterface, i3);
            }
        }).show();
    }

    /* renamed from: lambda$renderApi$414$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m203lambda$renderApi$414$comyuezyucaptureMainActivity(String[] strArr, DialogInterface dialogInterface, int i) {
        this.apiAuthType = strArr[i];
        dialogInterface.dismiss();
        syncDraftToTab();
        renderApi();
    }

    /* renamed from: lambda$renderApi$416$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m205lambda$renderApi$416$comyuezyucaptureMainActivity(boolean[] zArr, TextView textView, EditText editText, TextView textView2, View view) {
        zArr[0] = !zArr[0];
        if (zArr[0]) {
            StringBuilder sb = new StringBuilder();
            for (String str : this.apiDoc.split("\n")) {
                String trim = str.trim();
                if (trim.startsWith("#")) {
                    trim = trim.replaceAll("^#+\\s*", "");
                }
                sb.append(trim.replace("**", "").replace("`", "")).append('\n');
            }
            textView.setText(sb.toString().trim().isEmpty() ? "（空文档）" : sb.toString().trim());
        }
        textView.setVisibility(zArr[0] ? 0 : 8);
        editText.setVisibility(zArr[0] ? 8 : 0);
        textView2.setText(zArr[0] ? "编辑" : "预览");
    }

    /* renamed from: lambda$renderApi$417$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m206lambda$renderApi$417$comyuezyucaptureMainActivity(View view) {
        copy("API文档", this.apiDoc);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("文档已复制");
    }

    /* renamed from: lambda$renderApi$419$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m208lambda$renderApi$419$comyuezyucaptureMainActivity(View view) {
        final String[] strArr = {"自动", "HTTP/1.1"};
        boolean equals = this.apiProtocol.equals("HTTP/1.1");
        dialogBuilder().setTitle("协议").setSingleChoiceItems(strArr, equals ? 1 : 0, new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda628
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m207lambda$renderApi$418$comyuezyucaptureMainActivity(strArr, dialogInterface, i);
            }
        }).show();
    }

    /* renamed from: lambda$renderApi$418$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m207lambda$renderApi$418$comyuezyucaptureMainActivity(String[] strArr, DialogInterface dialogInterface, int i) {
        this.apiProtocol = strArr[i];
        dialogInterface.dismiss();
        syncDraftToTab();
        renderApi();
    }

    /* renamed from: lambda$renderApi$420$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m209lambda$renderApi$420$comyuezyucaptureMainActivity(int i, View view) {
        this.apiRedirects = i;
        syncDraftToTab();
        renderApi();
    }

    /* renamed from: lambda$renderApi$422$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m211lambda$renderApi$422$comyuezyucaptureMainActivity(View view) {
        final String[] strArr = {"不使用", "二级代理"};
        boolean equals = this.apiProxy.equals("二级代理");
        dialogBuilder().setTitle("代理").setSingleChoiceItems(strArr, equals ? 1 : 0, new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda219
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m210lambda$renderApi$421$comyuezyucaptureMainActivity(strArr, dialogInterface, i);
            }
        }).show();
    }

    /* renamed from: lambda$renderApi$421$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m210lambda$renderApi$421$comyuezyucaptureMainActivity(String[] strArr, DialogInterface dialogInterface, int i) {
        this.apiProxy = strArr[i];
        dialogInterface.dismiss();
        syncDraftToTab();
        renderApi();
        if (i == 1) {
            if (this.state.store.settings.upstreamHost == null || this.state.store.settings.upstreamHost.trim().isEmpty()) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("二级代理尚未配置上游主机，发送时会明确失败");
            }
        }
    }

    /* renamed from: lambda$renderApi$423$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m212lambda$renderApi$423$comyuezyucaptureMainActivity(Boolean bool) {
        this.apiAutoSave = bool.booleanValue();
        syncDraftToTab();
    }

    /* renamed from: lambda$renderApi$424$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m213lambda$renderApi$424$comyuezyucaptureMainActivity(Boolean bool) {
        this.apiUseCookie = bool.booleanValue();
        syncDraftToTab();
    }

    static /* synthetic */ void lambda$renderApi$425(TextView textView, IconView iconView, View view) {
        boolean z = textView.getVisibility() != 0;
        textView.setVisibility(z ? 0 : 8);
        iconView.setName(z ? "eye-off" : "eye");
    }

    /* renamed from: lambda$renderApi$426$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m214lambda$renderApi$426$comyuezyucaptureMainActivity(String str, CompoundButton compoundButton, boolean z) {
        StringBuilder sb = new StringBuilder();
        String[] split = this.apiDraftHeaders.split("\n");
        int length = split.length;
        for (int i = 0; i < length; i++) {
            String str2 = split[i];
            if (!str2.trim().isEmpty()) {
                String trim = str2.trim().startsWith("#") ? str2.trim().substring(1).trim() : str2.trim();
                if (trim.equals(str)) {
                    str2 = z ? trim : "#" + trim;
                }
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(str2);
            }
        }
        this.apiDraftHeaders = sb.toString();
    }

    /* renamed from: lambda$renderApi$427$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m215lambda$renderApi$427$comyuezyucaptureMainActivity(String str, View view) {
        StringBuilder sb = new StringBuilder();
        for (String str2 : this.apiDraftHeaders.split("\n")) {
            if (!(str2.trim().startsWith("#") ? str2.trim().substring(1).trim() : str2.trim()).equals(str) && !str2.trim().isEmpty()) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(str2);
            }
        }
        this.apiDraftHeaders = sb.toString();
        renderApi();
    }

    /* renamed from: lambda$renderApi$429$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m217lambda$renderApi$429$comyuezyucaptureMainActivity(View view) {
        final String[] strArr = {"无", "JSON", "XML", "表单", "文本"};
        final String[] strArr2 = {"", "application/json", "application/xml", "application/x-www-form-urlencoded", "text/plain"};
        menuItems(strArr, i -> m216lambda$renderApi$428$comyuezyucaptureMainActivity(strArr2, strArr, null, i));
    }

    /* renamed from: lambda$renderApi$428$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m216lambda$renderApi$428$comyuezyucaptureMainActivity(String[] strArr, String[] strArr2, DialogInterface dialogInterface, int i) {
        String str = this.apiDraftHeaders;
        StringBuilder sb = new StringBuilder();
        for (String str2 : str.split("\n")) {
            if (!str2.toLowerCase(Locale.ROOT).startsWith("content-type:")) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(str2);
            }
        }
        if (!strArr[i].isEmpty()) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append("Content-Type: ").append(strArr[i]);
        }
        this.apiDraftHeaders = sb.toString();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("数据类型已设为" + strArr2[i]);
        renderApi();
    }

    /* renamed from: lambda$renderApi$430$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m218lambda$renderApi$430$comyuezyucaptureMainActivity(LinearLayout linearLayout, EditText editText, LinearLayout linearLayout2, EditText editText2, LinearLayout linearLayout3, LinearLayout linearLayout4, LinearLayout linearLayout5, LinearLayout linearLayout6, LinearLayout linearLayout7, LinearLayout linearLayout8, String[] strArr, Map map, Map map2, EditText editText3, EditText editText4) {
        linearLayout.setVisibility(this.apiTab.equals("参数") ? 0 : 8);
        editText.setVisibility(this.apiTab.equals("消息") ? 0 : 8);
        linearLayout2.setVisibility(this.apiTab.equals("消息") ? 0 : 8);
        editText2.setVisibility(this.apiTab.equals("请求头") ? 0 : 8);
        linearLayout3.setVisibility(this.apiTab.equals("请求头") ? 0 : 8);
        linearLayout4.setVisibility(this.apiTab.equals("预设") ? 0 : 8);
        linearLayout5.setVisibility(this.apiTab.equals("脚本") ? 0 : 8);
        linearLayout6.setVisibility(this.apiTab.equals("授权") ? 0 : 8);
        linearLayout7.setVisibility(this.apiTab.equals("文档") ? 0 : 8);
        linearLayout8.setVisibility(this.apiTab.equals("设置") ? 0 : 8);
        int size = parseHeaders(this.apiDraftHeaders).size();
        for (String str : strArr) {
            TextView textView = (TextView) map.get(str);
            textView.setText(str.equals("请求头") ? "请求头(" + size + ")" : str);
            textView.setTextColor(str.equals(this.apiTab) ? this.ui.text : this.ui.sub);
            ((View) map2.get(str)).setBackgroundColor(str.equals(this.apiTab) ? this.ui.accent : 0);
        }
        if (this.apiTab.equals("请求头")) {
            editText2.setText(this.apiDraftHeaders);
        }
        if (this.apiTab.equals("参数") && !this.apiParamsDirty) {
            editText3.setText(queryParamsText(editText4.getText().toString()));
        }
    }

    /* renamed from: lambda$renderApi$431$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m219lambda$renderApi$431$comyuezyucaptureMainActivity(String str, Runnable runnable, View view) {
        this.apiTab = str;
        runnable.run();
    }

    /* renamed from: lambda$renderApi$437$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m224lambda$renderApi$437$comyuezyucaptureMainActivity(EditText editText, final Button button, final TextView textView, EditText editText2, EditText editText3, String[] strArr, View view) {
        String trim = editText.getText().toString().trim();
        if (this.apiParamsDirty && this.apiDraftParams != null) {
            trim = applyParamsToUrl(trim, this.apiDraftParams);
            editText.setText(trim);
            this.apiDraftUrl = trim;
            this.apiParamsDirty = false;
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("参数已合并到 URL 后发送");
        }
        if (this.apiWsMode || trim.startsWith("ws://") || trim.startsWith("wss://")) {
            if (!trim.startsWith("ws")) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("WebSocket 地址需以 ws:// 或 wss:// 开头");
                return;
            }
            button.setEnabled(false);
            button.setText("连接中…");
            textView.setText("连接中…");
            final String[] prepareApiSend = prepareApiSend(trim, editText2.getText().toString(), editText3.getText().toString());
            boolean z = this.apiUseCookie;
            final boolean z2 = this.apiAutoSave;
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda93
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m221lambda$renderApi$433$comyuezyucaptureMainActivity(prepareApiSend, z, z2, button, textView);
                }
            }).start();
            return;
        }
        if (!trim.startsWith("http")) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("URL 需以 http/https 开头");
            return;
        }
        button.setEnabled(false);
        button.setText("发送中…");
        textView.setText("发送中…");
        String[] prepareApiSend2 = prepareApiSend(trim, editText2.getText().toString(), editText3.getText().toString());
        final Record record = new Record();
        record.method = strArr[0];
        record.url = prepareApiSend2[0];
        record.reqHeaders = parseHeaders(prepareApiSend2[1]);
        record.reqBody = prepareApiSend2[2].getBytes(StandardCharsets.UTF_8);
        final boolean equals = "二级代理".equals(this.apiProxy);
        final boolean equals2 = "HTTP/1.1".equals(this.apiProtocol);
        int i = this.apiRedirects;
        final boolean z3 = this.apiUseCookie;
        final boolean z4 = this.apiAutoSave;
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda94
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m223lambda$renderApi$436$comyuezyucaptureMainActivity(record, equals, equals2, i, z3, button, z4, textView);
            }
        }).start();
    }

    /* renamed from: lambda$renderApi$433$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m221lambda$renderApi$433$comyuezyucaptureMainActivity(String[] strArr, boolean z, final boolean z2, final Button button, final TextView textView) {
        final Record sendWs = sendWs(strArr[0], strArr[1], strArr[2]);
        if (z) {
            saveResponseCookies(sendWs);
        }
        if (!z2) {
            this.state.store.markDeleted(sendWs);
            this.state.store.records.remove(sendWs);
        }
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda487
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m220lambda$renderApi$432$comyuezyucaptureMainActivity(button, textView, sendWs, z2);
            }
        });
    }

    /* renamed from: lambda$renderApi$432$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m220lambda$renderApi$432$comyuezyucaptureMainActivity(Button button, TextView textView, Record record, boolean z) {
        StringBuilder append;
        String str;
        button.setEnabled(true);
        button.setText("发送请求");
        StringBuilder append2 = new StringBuilder().append("状态：");
        if (record.statusCode > 0) {
            append = new StringBuilder().append(record.statusCode).append(" ");
            str = record.statusText;
        } else {
            append = new StringBuilder().append(record.state).append(" ");
            str = record.note;
        }
        textView.setText(append2.append(append.append(str).toString()).append("\n时长：").append(record.durationMs()).append(" ms\n\n").append(prettyPreview(record)).toString());
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(z ? "WebSocket 已发送，结果已记入调试列表" : "WebSocket 已发送（自动保存关，未记入列表）");
    }

    /* renamed from: lambda$renderApi$436$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m223lambda$renderApi$436$comyuezyucaptureMainActivity(Record record, boolean z, boolean z2, int i, final boolean z3, final Button button, final boolean z4, final TextView textView) {
        boolean z5;
        Record send = Sender.send(this.state.store, record.method, record.url, record.reqHeaders, record.reqBody, (this.state.capturing && "VPN".equals(this.state.mode)) ? this.state.vpnProtector : null, this.state.proxy.senderFactory(), z, z2);
        ArrayList arrayList = new ArrayList();
        arrayList.add(send);
        Record record2 = send;
        int i2 = 0;
        while (i2 < i && (record2.statusCode == 301 || record2.statusCode == 302 || record2.statusCode == 303 || record2.statusCode == 307 || record2.statusCode == 308)) {
            Iterator<String[]> it = record2.respHeaders.iterator();
            String str = null;
            while (true) {
                z5 = true;
                if (!it.hasNext()) {
                    break;
                }
                String[] next = it.next();
                if (next[0].equalsIgnoreCase("Location")) {
                    str = next[1];
                }
            }
            if (str == null || str.trim().isEmpty()) {
                break;
            }
            try {
                String uri = new URI(record2.url).resolve(str.trim()).toString();
                if (!uri.startsWith("http")) {
                    break;
                }
                try {
                    z5 = true ^ new URI(uri).getHost().equalsIgnoreCase(new URI(record2.url).getHost());
                } catch (Exception e) {
                }
                String str2 = (record2.statusCode == 307 || record2.statusCode == 308) ? record2.method : "GET";
                byte[] bArr = str2.equals("GET") ? new byte[0] : record2.reqBody;
                ArrayList arrayList2 = new ArrayList();
                for (String[] strArr : record2.reqHeaders) {
                    String lowerCase = strArr[0].toLowerCase(Locale.ROOT);
                    if (!lowerCase.equals("host") && !lowerCase.equals("content-length") && (!str2.equals("GET") || !lowerCase.equals("content-type"))) {
                        if (!z5 || (!lowerCase.equals("authorization") && !lowerCase.equals("cookie"))) {
                            arrayList2.add(strArr);
                        }
                    }
                }
                if (z3) {
                    saveResponseCookies(record2);
                    String headerFor = CookieJar.parse(this.state.prefs().getString("apiCookieJar", "")).headerFor(uri, System.currentTimeMillis());
                    if (!headerFor.isEmpty()) {
                        arrayList2.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda74
                            @Override // java.util.function.Predicate
                            public final boolean test(Object obj) {
                                boolean equalsIgnoreCase;
                                equalsIgnoreCase = ((String[]) obj)[0].equalsIgnoreCase("cookie");
                                return equalsIgnoreCase;
                            }
                        });
                        arrayList2.add(new String[]{"Cookie", headerFor});
                    }
                }
                record2 = Sender.send(this.state.store, str2, uri, arrayList2, bArr, (this.state.capturing && "VPN".equals(this.state.mode)) ? this.state.vpnProtector : null, this.state.proxy.senderFactory(), z, z2);
                arrayList.add(record2);
                i2++;
            } catch (Exception e2) {
            }
        }
        final Record cap13493record2 = record2;
        final int cap13493i2 = i2;
        final int cap13514i2 = i2;
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda75
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m222lambda$renderApi$435$comyuezyucaptureMainActivity(button, z3, cap13493record2, z4, arrayList, textView, cap13514i2);
            }
        });
    }

    /* renamed from: lambda$renderApi$435$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m222lambda$renderApi$435$comyuezyucaptureMainActivity(Button button, boolean z, Record record, boolean z2, List list, TextView textView, int i) {
        StringBuilder append;
        String str;
        button.setEnabled(true);
        button.setText("发送请求");
        if (z) {
            saveResponseCookies(record);
        }
        if (!z2) {
            Iterator it = list.iterator();
            while (it.hasNext()) {
                Record record2 = (Record) it.next();
                this.state.store.markDeleted(record2);
                this.state.store.records.remove(record2);
            }
        }
        StringBuilder append2 = new StringBuilder().append("状态：");
        if (record.statusCode > 0) {
            append = new StringBuilder().append(record.statusCode).append(" ");
            str = record.statusText;
        } else {
            append = new StringBuilder().append(record.state).append(" ");
            str = record.note;
        }
        textView.setText(append2.append(append.append(str).toString()).append("\n时长：").append(record.durationMs()).append(" ms\n\n").append(prettyPreview(record)).toString());
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(i > 0 ? "已发送，跟随重定向 " + i + " 次" : "已发送，结果已记入调试列表");
    }

    /* renamed from: lambda$renderApi$440$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m225lambda$renderApi$440$comyuezyucaptureMainActivity(EditText editText, String[] strArr, EditText editText2, EditText editText3, View view) {
        String trim = editText.getText().toString().trim();
        if (this.apiParamsDirty && this.apiDraftParams != null) {
            trim = applyParamsToUrl(trim, this.apiDraftParams);
            editText.setText(trim);
            this.apiDraftUrl = trim;
            this.apiParamsDirty = false;
        }
        if (!trim.startsWith("http") && !trim.startsWith("ws")) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("URL 需以 http/https 或 ws/wss 开头");
            return;
        }
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        final Store.ApiItem apiItem = new Store.ApiItem();
        apiItem.method = (this.apiWsMode || trim.startsWith("ws")) ? "WS" : strArr[0];
        apiItem.url = trim;
        apiItem.headers = editText2.getText().toString();
        apiItem.body = editText3.getText().toString();
        apiItem.script = this.apiDraftScript;
        apiItem.authType = this.apiAuthType;
        apiItem.authVal = this.apiAuthVal;
        apiItem.doc = this.apiDoc;
        apiItem.protocol = this.apiProtocol;
        apiItem.redirects = this.apiRedirects;
        apiItem.useCookie = this.apiUseCookie;
        apiItem.autoSave = this.apiAutoSave;
        apiItem.proxy = this.apiProxy;
        apiItem.updatedAt = System.currentTimeMillis();
        apiItem.name = this.apiDraftName.isEmpty() ? apiItem.method + " " + trim : this.apiDraftName;
        apiItem.folder = this.apiFolder.equals("全部") ? "默认集合" : this.apiFolder;
        ensureApiFolder(apiItem.folder);
        boolean anyMatch = loadApiItemsCached.stream().anyMatch(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda322
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$renderApi$438(apiItem, (Store.ApiItem) obj);
            }
        });
        loadApiItemsCached.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda323
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$renderApi$439(apiItem, (Store.ApiItem) obj);
            }
        });
        loadApiItemsCached.add(0, apiItem);
        this.apiDraftMethod = apiItem.method;
        this.apiDraftUrl = apiItem.url;
        this.apiDraftHeaders = apiItem.headers;
        this.apiDraftBody = apiItem.body;
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(saveApiItemsCached(loadApiItemsCached) ? anyMatch ? "已覆盖同 URL 请求" : "已保存到集合，重启后仍在" : "保存失败：内容过长或存储异常");
        renderApi();
    }

    static /* synthetic */ boolean lambda$renderApi$438(Store.ApiItem apiItem, Store.ApiItem apiItem2) {
        return apiItem2.method.equals(apiItem.method) && apiItem2.url.equals(apiItem.url) && apiItem2.folder.equals(apiItem.folder) && apiItem2.name.equals(apiItem.name);
    }

    static /* synthetic */ boolean lambda$renderApi$439(Store.ApiItem apiItem, Store.ApiItem apiItem2) {
        return apiItem2.method.equals(apiItem.method) && apiItem2.url.equals(apiItem.url) && apiItem2.folder.equals(apiItem.folder) && apiItem2.name.equals(apiItem.name);
    }

    /* renamed from: lambda$renderApi$455$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m239lambda$renderApi$455$comyuezyucaptureMainActivity(final Button button, final String[] strArr, final EditText editText, final EditText editText2, final EditText editText3) {
        anchoredMenu(new String[][]{new String[]{"download", "下载保存"}, new String[]{"refresh", "重置"}, new String[]{"edit", "重命名"}, new String[]{"file", "导入报文"}, new String[]{"code", "导入cURL"}, new String[]{"copy", "导出cURL"}, new String[]{"code", "生成代码"}, new String[]{"key", "管理Cookie"}, new String[]{"globe", "环境变量"}}, new Runnable[]{new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda174
            @Override // java.lang.Runnable
            public final void run() {
                button.performClick();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda175
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m226lambda$renderApi$442$comyuezyucaptureMainActivity();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda176
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m228lambda$renderApi$444$comyuezyucaptureMainActivity();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda177
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m230lambda$renderApi$446$comyuezyucaptureMainActivity();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda178
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m232lambda$renderApi$448$comyuezyucaptureMainActivity();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda179
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m233lambda$renderApi$449$comyuezyucaptureMainActivity(strArr, editText, editText2, editText3);
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda180
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m234lambda$renderApi$450$comyuezyucaptureMainActivity(strArr, editText, editText2, editText3);
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda181
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m236lambda$renderApi$452$comyuezyucaptureMainActivity(editText);
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda182
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m238lambda$renderApi$454$comyuezyucaptureMainActivity();
            }
        }});
    }

    /* renamed from: lambda$renderApi$442$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m226lambda$renderApi$442$comyuezyucaptureMainActivity() {
        resetApiDraft(this.apiWsMode);
        this.apiDraftUrl = this.apiWsMode ? "wss://" : "https://";
        renderApi();
    }

    /* renamed from: lambda$renderApi$443$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m227lambda$renderApi$443$comyuezyucaptureMainActivity(String str) {
        this.apiDraftName = str.trim();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(this.apiDraftName.isEmpty() ? "已清除自定义名称" : "保存时将命名为「" + this.apiDraftName + "」");
    }

    /* renamed from: lambda$renderApi$444$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m228lambda$renderApi$444$comyuezyucaptureMainActivity() {
        inputDialog("重命名请求", this.apiDraftName, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda526
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m227lambda$renderApi$443$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderApi$446$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m230lambda$renderApi$446$comyuezyucaptureMainActivity() {
        inputDialog("导入报文（粘贴原始 HTTP 请求）", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda136
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m229lambda$renderApi$445$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderApi$445$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m229lambda$renderApi$445$comyuezyucaptureMainActivity(String str) {
        String[] split = str.replace("\r\n", "\n").split("\n");
        if (split.length == 0) {
            return;
        }
        String[] split2 = split[0].trim().split("\\s+");
        if (split2.length >= 2) {
            this.apiDraftMethod = split2[0].toUpperCase(Locale.ROOT);
            String str2 = split2[1];
            StringBuilder sb = new StringBuilder();
            StringBuilder sb2 = new StringBuilder();
            String str3 = "";
            boolean z = false;
            for (int i = 1; i < split.length; i++) {
                if (split[i].isEmpty()) {
                    z = true;
                } else if (z) {
                    sb2.append(split[i]).append('\n');
                } else {
                    sb.append(split[i]).append('\n');
                    if (split[i].toLowerCase(Locale.ROOT).startsWith("host:")) {
                        str3 = split[i].substring(5).trim();
                    }
                }
            }
            if (!str2.startsWith("http")) {
                str2 = "http://" + str3 + str2;
            }
            this.apiDraftUrl = str2;
            this.apiDraftHeaders = sb.toString().trim();
            this.apiDraftBody = sb2.toString().trim();
            this.apiWsMode = false;
            renderApi();
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("报文已导入");
            return;
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("报文格式不对（首行应为 方法 路径 HTTP/1.1）");
    }

    /* renamed from: lambda$renderApi$448$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m232lambda$renderApi$448$comyuezyucaptureMainActivity() {
        inputDialog("导入cURL（粘贴 curl 命令）", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda198
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m231lambda$renderApi$447$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderApi$447$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m231lambda$renderApi$447$comyuezyucaptureMainActivity(String str) {
        Matcher matcher = Pattern.compile("https?://[^\\s'\"]+").matcher(str);
        if (!matcher.find()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("cURL 里没找到 URL");
            return;
        }
        this.apiDraftUrl = matcher.group();
        Matcher matcher2 = Pattern.compile("-X\\s+(\\w+)").matcher(str);
        this.apiDraftMethod = matcher2.find() ? matcher2.group(1).toUpperCase(Locale.ROOT) : "GET";
        StringBuilder sb = new StringBuilder();
        Matcher matcher3 = Pattern.compile("-H\\s+['\"]([^'\"]+)['\"]").matcher(str);
        while (matcher3.find()) {
            sb.append(matcher3.group(1)).append('\n');
        }
        this.apiDraftHeaders = sb.toString().trim();
        Matcher matcher4 = Pattern.compile("(?:-d|--data(?:-raw)?)\\s+['\"]([^'\"]*)['\"]").matcher(str);
        this.apiDraftBody = matcher4.find() ? matcher4.group(1) : "";
        if (!this.apiDraftBody.isEmpty() && this.apiDraftMethod.equals("GET")) {
            this.apiDraftMethod = "POST";
        }
        this.apiWsMode = false;
        renderApi();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("cURL 已导入");
    }

    /* renamed from: lambda$renderApi$449$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m233lambda$renderApi$449$comyuezyucaptureMainActivity(String[] strArr, EditText editText, EditText editText2, EditText editText3) {
        Record record = new Record();
        record.method = this.apiWsMode ? "WS" : strArr[0];
        record.url = editText.getText().toString().trim();
        record.reqHeaders = parseHeaders(editText2.getText().toString());
        record.reqBody = editText3.getText().toString().getBytes(StandardCharsets.UTF_8);
        copy("curl", Export.curl(record));
    }

    /* renamed from: lambda$renderApi$450$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m234lambda$renderApi$450$comyuezyucaptureMainActivity(String[] strArr, EditText editText, EditText editText2, EditText editText3) {
        Record record = new Record();
        record.method = this.apiWsMode ? "WS" : strArr[0];
        record.url = editText.getText().toString().trim();
        record.reqHeaders = parseHeaders(editText2.getText().toString());
        record.reqBody = editText3.getText().toString().getBytes(StandardCharsets.UTF_8);
        codeGenDialog(record);
    }

    /* renamed from: lambda$renderApi$452$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m236lambda$renderApi$452$comyuezyucaptureMainActivity(EditText editText) {
        String str;
        try {
            str = new URI(editText.getText().toString().trim()).getHost();
        } catch (Exception e) {
            str = "";
        }
        if (str != null && !str.isEmpty()) {
            final String cap13801str = str;
            inputDialog("管理Cookie（仅 " + str + "，名=值; 名2=值2）", CookieJar.parse(this.state.prefs().getString("apiCookieJar", "")).manualForHost(str), new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda633
                @Override // java.util.function.Consumer
                public final void accept(Object obj) {
                    MainActivity.this.m235lambda$renderApi$451$comyuezyucaptureMainActivity(cap13801str, (String) obj);
                }
            });
        } else {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("先填带域名的 URL，再管理该站 Cookie");
        }
    }

    /* renamed from: lambda$renderApi$451$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m235lambda$renderApi$451$comyuezyucaptureMainActivity(String str, String str2) {
        CookieJar parse = CookieJar.parse(this.state.prefs().getString("apiCookieJar", ""));
        parse.setManualForHost(str, str2.trim());
        this.state.prefs().edit().putString("apiCookieJar", parse.serialize()).apply();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(str2.trim().isEmpty() ? "该站 Cookie 已清空" : "Cookie 已保存");
    }

    /* renamed from: lambda$renderApi$454$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m238lambda$renderApi$454$comyuezyucaptureMainActivity() {
        inputDialog("环境变量（每行 名=值，URL/头/体里用 {{名}}）", this.state.prefs().getString("apiEnv", ""), new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda446
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m237lambda$renderApi$453$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderApi$453$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m237lambda$renderApi$453$comyuezyucaptureMainActivity(String str) {
        this.state.prefs().edit().putString("apiEnv", str.trim()).apply();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("环境变量已保存");
    }

    /* renamed from: lambda$renderApi$458$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m242lambda$renderApi$458$comyuezyucaptureMainActivity() {
        anchoredMenu(new String[][]{new String[]{"globe", "新建HTTP"}, new String[]{"link", "新建WebSocket"}}, new Runnable[]{new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda454
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m240lambda$renderApi$456$comyuezyucaptureMainActivity();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda455
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m241lambda$renderApi$457$comyuezyucaptureMainActivity();
            }
        }});
    }

    /* renamed from: lambda$renderApi$456$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m240lambda$renderApi$456$comyuezyucaptureMainActivity() {
        this.apiWsMode = false;
        this.apiComposerOpen = true;
        resetApiDraft(false);
        renderApi();
    }

    /* renamed from: lambda$renderApi$457$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m241lambda$renderApi$457$comyuezyucaptureMainActivity() {
        this.apiWsMode = true;
        this.apiComposerOpen = true;
        resetApiDraft(true);
        renderApi();
    }

    /* renamed from: lambda$renderApi$460$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m244lambda$renderApi$460$comyuezyucaptureMainActivity() {
        inputDialogValid("新建文件夹", "", new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda200
            @Override // java.util.function.Function
            public final Object apply(Object obj) {
                return MainActivity.this.m243lambda$renderApi$459$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderApi$459$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ String m243lambda$renderApi$459$comyuezyucaptureMainActivity(String str) {
        if (!validFolderName(str)) {
            return "文件夹名不能为「全部」或为空";
        }
        ensureApiFolder(str.trim());
        this.apiFolder = str.trim();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已新建文件夹「" + this.apiFolder + "」");
        renderApi();
        return null;
    }

    /* renamed from: lambda$renderApi$466$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m250lambda$renderApi$466$comyuezyucaptureMainActivity() {
        anchoredMenu(new String[][]{new String[]{"edit", "重命名文件夹"}, new String[]{"trash", "删除文件夹"}}, new Runnable[]{new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda237
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m246lambda$renderApi$462$comyuezyucaptureMainActivity();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda238
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m249lambda$renderApi$465$comyuezyucaptureMainActivity();
            }
        }});
    }

    /* renamed from: lambda$renderApi$462$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m246lambda$renderApi$462$comyuezyucaptureMainActivity() {
        inputDialogValid("重命名文件夹", this.apiFolder, new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda529
            @Override // java.util.function.Function
            public final Object apply(Object obj) {
                return MainActivity.this.m245lambda$renderApi$461$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderApi$461$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ String m245lambda$renderApi$461$comyuezyucaptureMainActivity(String str) {
        String trim = str.trim();
        if (trim.isEmpty()) {
            return "文件夹名不能为空";
        }
        if (trim.equals(this.apiFolder)) {
            return null;
        }
        if (this.state.store.settings.apiFolders.contains(trim)) {
            return "已有同名文件夹，换个名字";
        }
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        for (Store.ApiItem apiItem : loadApiItemsCached) {
            if (apiItem.folder.equals(this.apiFolder)) {
                apiItem.folder = trim;
            }
        }
        saveApiItemsCached(loadApiItemsCached);
        this.state.store.settings.apiFolders.remove(this.apiFolder);
        ensureApiFolder(trim);
        this.apiFolder = trim;
        renderApi();
        return null;
    }

    /* renamed from: lambda$renderApi$465$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m249lambda$renderApi$465$comyuezyucaptureMainActivity() {
        confirm("删除文件夹", "删除「" + this.apiFolder + "」及其中请求？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda608
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m248lambda$renderApi$464$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderApi$464$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m248lambda$renderApi$464$comyuezyucaptureMainActivity() {
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        loadApiItemsCached.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda518
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.this.m247lambda$renderApi$463$comyuezyucaptureMainActivity((Store.ApiItem) obj);
            }
        });
        saveApiItemsCached(loadApiItemsCached);
        this.state.store.settings.apiFolders.remove(this.apiFolder);
        this.state.saveSettings();
        this.apiDetail = false;
        this.apiFolder = "全部";
        renderApi();
    }

    /* renamed from: lambda$renderApi$463$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m247lambda$renderApi$463$comyuezyucaptureMainActivity(Store.ApiItem apiItem) {
        return apiItem.folder.equals(this.apiFolder);
    }

    /* renamed from: lambda$renderApi$467$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m251lambda$renderApi$467$comyuezyucaptureMainActivity(Store.ApiItem apiItem) {
        this.apiWsMode = "WS".equals(apiItem.method);
        this.apiDraftMethod = this.apiWsMode ? "GET" : apiItem.method;
        this.apiDraftUrl = apiItem.url;
        this.apiDraftHeaders = apiItem.headers;
        this.apiDraftBody = apiItem.body;
        this.apiDraftScript = apiItem.script == null ? "" : apiItem.script;
        this.apiAuthType = apiItem.authType == null ? "无" : apiItem.authType;
        this.apiAuthVal = (apiItem.authValLocked || apiItem.authVal == null) ? "" : apiItem.authVal;
        this.apiDoc = apiItem.doc != null ? apiItem.doc : "";
        this.apiProtocol = apiItem.protocol == null ? "自动" : apiItem.protocol;
        this.apiRedirects = apiItem.redirects;
        this.apiUseCookie = apiItem.useCookie;
        this.apiAutoSave = apiItem.autoSave;
        this.apiProxy = apiItem.proxy == null ? "不使用" : apiItem.proxy;
        this.apiDraftName = apiItem.name;
        this.apiComposerOpen = true;
        renderApi();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(apiItem.authValLocked ? "已载入集合请求（授权密文无法解密，已保留原密文未载入）" : "已载入集合请求");
    }

    /* renamed from: lambda$renderApi$470$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m253lambda$renderApi$470$comyuezyucaptureMainActivity(final Store.ApiItem apiItem) {
        confirm("删除集合请求", apiItem.name, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda488
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m252lambda$renderApi$469$comyuezyucaptureMainActivity(apiItem);
            }
        });
    }

    /* renamed from: lambda$renderApi$469$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m252lambda$renderApi$469$comyuezyucaptureMainActivity(final Store.ApiItem apiItem) {
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        loadApiItemsCached.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda559
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                return MainActivity.lambda$renderApi$468(apiItem, (Store.ApiItem) obj);
            }
        });
        saveApiItemsCached(loadApiItemsCached);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已删除");
        renderApi();
    }

    static /* synthetic */ boolean lambda$renderApi$468(Store.ApiItem apiItem, Store.ApiItem apiItem2) {
        return apiItem2.method.equals(apiItem.method) && apiItem2.url.equals(apiItem.url) && apiItem2.updatedAt == apiItem.updatedAt;
    }

    /* renamed from: lambda$renderApi$473$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m256lambda$renderApi$473$comyuezyucaptureMainActivity(final View view, final Store.ApiItem apiItem, final Runnable runnable, View view2) {
        menuItems(new String[]{"打开", "复制 cURL", "重命名", "删除"}, i -> m255lambda$renderApi$472$comyuezyucaptureMainActivity(view, apiItem, runnable, null, i));
        return true;
    }

    /* renamed from: lambda$renderApi$472$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m255lambda$renderApi$472$comyuezyucaptureMainActivity(View view, final Store.ApiItem apiItem, Runnable runnable, DialogInterface dialogInterface, int i) {
        if (i != 0) {
            if (i == 1) {
                Record record = new Record();
                record.method = apiItem.method;
                record.url = apiItem.url;
                record.reqHeaders = parseHeaders(apiItem.headers);
                record.reqBody = apiItem.body.getBytes(StandardCharsets.UTF_8);
                copy("curl", Export.curl(record));
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("cURL 已复制");
                return;
            }
            if (i != 2) {
                runnable.run();
                return;
            } else {
                inputDialog("重命名", apiItem.name, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda548
                    @Override // java.util.function.Consumer
                    public final void accept(Object obj) {
                        MainActivity.this.m254lambda$renderApi$471$comyuezyucaptureMainActivity(apiItem, (String) obj);
                    }
                });
                return;
            }
        }
        view.performClick();
    }

    /* renamed from: lambda$renderApi$471$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m254lambda$renderApi$471$comyuezyucaptureMainActivity(Store.ApiItem apiItem, String str) {
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        for (Store.ApiItem apiItem2 : loadApiItemsCached) {
            if (apiItem2.method.equals(apiItem.method) && apiItem2.url.equals(apiItem.url) && apiItem2.updatedAt == apiItem.updatedAt) {
                apiItem2.name = str.trim();
            }
        }
        saveApiItemsCached(loadApiItemsCached);
        renderApi();
    }

    /* renamed from: lambda$renderApi$475$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m258lambda$renderApi$475$comyuezyucaptureMainActivity() {
        inputDialog("新建集合", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda286
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m257lambda$renderApi$474$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderApi$474$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m257lambda$renderApi$474$comyuezyucaptureMainActivity(String str) {
        if (!validFolderName(str)) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("文件夹名不能为「全部」或为空");
            return;
        }
        ensureApiFolder(str.trim());
        this.apiFolder = str.trim();
        this.apiDetail = true;
        renderApi();
    }

    /* renamed from: lambda$renderApi$481$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m264lambda$renderApi$481$comyuezyucaptureMainActivity() {
        menuItems(new String[]{"导入 Postman Collection 文件", "粘贴 Postman JSON 导入", "复制 Postman Collection JSON"}, i -> m263lambda$renderApi$480$comyuezyucaptureMainActivity(null, i));
    }

    /* renamed from: lambda$renderApi$480$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m263lambda$renderApi$480$comyuezyucaptureMainActivity(DialogInterface dialogInterface, int i) {
        if (i == 0) {
            Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
            intent.setType("*/*");
            startActivityForResult(intent, 23);
        } else {
            if (i != 1) {
                List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
                if (loadApiItemsCached.isEmpty()) {
                    m574lambda$writeToUri$85$comyuezyucaptureMainActivity("集合为空，没有可导出的请求");
                    return;
                } else {
                    copy("postman", PostmanImport.exportCollection(loadApiItemsCached, "YuCapture 集合"));
                    m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已复制 Postman Collection JSON（" + loadApiItemsCached.size() + " 条）");
                    return;
                }
            }
            inputDialog("粘贴 Postman Collection JSON", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda315
                @Override // java.util.function.Consumer
                public final void accept(Object obj) {
                    MainActivity.this.m262lambda$renderApi$479$comyuezyucaptureMainActivity((String) obj);
                }
            });
        }
    }

    /* renamed from: lambda$renderApi$479$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m262lambda$renderApi$479$comyuezyucaptureMainActivity(final String str) {
        if (str.length() > 16777216) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：内容超过 16MB");
        } else {
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda236
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m261lambda$renderApi$478$comyuezyucaptureMainActivity(str);
                }
            }).start();
        }
    }

    /* renamed from: lambda$renderApi$478$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m261lambda$renderApi$478$comyuezyucaptureMainActivity(String str) {
        try {
            final PostmanImport.Result parse = PostmanImport.parse(str);
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda541
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m259lambda$renderApi$476$comyuezyucaptureMainActivity(parse);
                }
            });
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda542
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m260lambda$renderApi$477$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$renderApi$477$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m260lambda$renderApi$477$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：" + errText(exc));
    }

    /* renamed from: lambda$renderApi$483$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m266lambda$renderApi$483$comyuezyucaptureMainActivity(View view) {
        inputDialog("新建集合", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda194
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m265lambda$renderApi$482$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderApi$482$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m265lambda$renderApi$482$comyuezyucaptureMainActivity(String str) {
        if (!validFolderName(str)) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("文件夹名不能为「全部」或为空");
            return;
        }
        ensureApiFolder(str.trim());
        this.apiFolder = str.trim();
        this.apiDetail = true;
        renderApi();
    }

    /* renamed from: lambda$renderApi$484$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m267lambda$renderApi$484$comyuezyucaptureMainActivity(String str, View view) {
        this.apiFolder = str;
        this.apiDetail = true;
        this.apiComposerOpen = false;
        renderApi();
    }

    /* renamed from: lambda$renderApi$489$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ boolean m271lambda$renderApi$489$comyuezyucaptureMainActivity(final String str, View view) {
        menuItems(new String[]{"导出", "重命名", "删除"}, i -> m270lambda$renderApi$488$comyuezyucaptureMainActivity(str, null, i));
        return true;
    }

    /* renamed from: lambda$renderApi$488$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m270lambda$renderApi$488$comyuezyucaptureMainActivity(final String str, DialogInterface dialogInterface, int i) {
        if (i != 0) {
            if (i != 1) {
                confirm("删除文件夹", "删除「" + str + "」及其中请求？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda338
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m269lambda$renderApi$487$comyuezyucaptureMainActivity(str);
                    }
                });
                return;
            } else {
                inputDialogValid("重命名", str, new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda337
                    @Override // java.util.function.Function
                    public final Object apply(Object obj) {
                        return MainActivity.this.m268lambda$renderApi$485$comyuezyucaptureMainActivity(str, (String) obj);
                    }
                });
                return;
            }
        }
        ArrayList arrayList = new ArrayList();
        for (Store.ApiItem apiItem : loadApiItemsCached()) {
            if (apiItem.folder.equals(str)) {
                arrayList.add(apiItem);
            }
        }
        copy("postman", PostmanImport.exportCollection(arrayList, str));
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已复制集合「" + str + "」Postman JSON（" + arrayList.size() + " 条）");
    }

    /* renamed from: lambda$renderApi$485$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ String m268lambda$renderApi$485$comyuezyucaptureMainActivity(String str, String str2) {
        String trim = str2.trim();
        if (trim.isEmpty()) {
            return "文件夹名不能为空";
        }
        if (trim.equals(str)) {
            return null;
        }
        if (this.state.store.settings.apiFolders.contains(trim)) {
            return "已有同名文件夹";
        }
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        for (Store.ApiItem apiItem : loadApiItemsCached) {
            if (apiItem.folder.equals(str)) {
                apiItem.folder = trim;
            }
        }
        saveApiItemsCached(loadApiItemsCached);
        this.state.store.settings.apiFolders.remove(str);
        ensureApiFolder(trim);
        renderApi();
        return null;
    }

    /* renamed from: lambda$renderApi$487$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m269lambda$renderApi$487$comyuezyucaptureMainActivity(final String str) {
        List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
        loadApiItemsCached.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda95
            @Override // java.util.function.Predicate
            public final boolean test(Object obj) {
                boolean equals;
                equals = ((Store.ApiItem) obj).folder.equals(str);
                return equals;
            }
        });
        saveApiItemsCached(loadApiItemsCached);
        this.state.store.settings.apiFolders.remove(str);
        this.state.saveSettings();
        renderApi();
    }

    /* JADX INFO: Access modifiers changed from: package-private */
    /* renamed from: importPostmanParsed, reason: merged with bridge method [inline-methods] and merged with bridge method [inline-methods] */
    public void m259lambda$renderApi$476$comyuezyucaptureMainActivity(PostmanImport.Result result) {
        try {
            if (result.items.isEmpty()) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：没有可导入的请求");
                return;
            }
            List<Store.ApiItem> loadApiItemsCached = loadApiItemsCached();
            final HashSet hashSet = new HashSet();
            for (Store.ApiItem apiItem : result.items) {
                hashSet.add(apiItem.folder + "\u0000" + apiItem.method + "\u0000" + apiItem.url + "\u0000" + apiItem.name);
            }
            loadApiItemsCached.removeIf(new Predicate() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda374
                @Override // java.util.function.Predicate
                public final boolean test(Object obj) {
                    boolean contains;
                    contains = hashSet.contains(((Store.ApiItem) obj).folder + "\u0000" + ((Store.ApiItem) obj).method + "\u0000" + ((Store.ApiItem) obj).url + "\u0000" + ((Store.ApiItem) obj).name);
                    return contains;
                }
            });
            loadApiItemsCached.addAll(result.items);
            if (!saveApiItemsCached(loadApiItemsCached)) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：保存异常");
                return;
            }
            Iterator<Store.ApiItem> it = result.items.iterator();
            while (it.hasNext()) {
                ensureApiFolder(it.next().folder);
            }
            if (!result.variables.isEmpty()) {
                LinkedHashMap linkedHashMap = new LinkedHashMap();
                for (String str : this.state.prefs().getString("apiEnv", "").split("\n")) {
                    int indexOf = str.indexOf(61);
                    if (indexOf > 0) {
                        linkedHashMap.put(str.substring(0, indexOf).trim(), str.substring(indexOf + 1));
                    }
                }
                linkedHashMap.putAll(result.variables);
                StringBuilder sb = new StringBuilder();
                for (Map.Entry entry : (java.util.Set<Map.Entry>) linkedHashMap.entrySet()) {
                    if (sb.length() > 0) {
                        sb.append('\n');
                    }
                    sb.append((String) entry.getKey()).append('=').append((String) entry.getValue());
                }
                this.state.prefs().edit().putString("apiEnv", sb.toString()).apply();
            }
            StringBuilder sb2 = new StringBuilder("已导入 Postman「" + result.collectionName + "」" + result.items.size() + " 条请求");
            if (!result.variables.isEmpty()) {
                sb2.append("、").append(result.variables.size()).append(" 个变量");
            }
            if (result.skippedScripts > 0) {
                sb2.append("；脚本 ").append(result.skippedScripts).append(" 段未执行已跳过");
            }
            if (result.skippedFiles > 0) {
                sb2.append("；文件字段 ").append(result.skippedFiles).append(" 个跳过");
            }
            if (result.skippedDisabled > 0) {
                sb2.append("；禁用项 ").append(result.skippedDisabled).append(" 个跳过");
            }
            if (result.skippedNoUrl > 0) {
                sb2.append("；无URL ").append(result.skippedNoUrl).append(" 个跳过");
            }
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity(sb2.toString());
            this.apiDetail = false;
            renderApi();
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("导入失败：" + errText(e));
        }
    }

    void saveFavoriteCached(Record record) {
        this.state.store.saveFavorites(this.state.historyDir, record);
        invalidateFavorites();
    }

    void removeFavoriteCached(Record record) {
        this.state.store.removeFavorite(this.state.historyDir, record);
        invalidateFavorites();
    }

    void renderFavorites() {
        float f;
        LinearLayout pageScaffold = pageScaffold("我的收藏", this.favCache == null ? "" : this.favCache.size() + " 条");
        if (this.favCache == null) {
            TextView tv = this.ui.tv(this, "正在加载收藏...", 14.0f, this.ui.sub, false);
            tv.setGravity(17);
            tv.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 270.0f), this.ui.dp(this, 24.0f), 0);
            pageScaffold.addView(tv);
            if (!this.favLoading) {
                this.favLoading = true;
                int i = this.favLoadGen + 1;
                this.favLoadGen = i;
                new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda165
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m374lambda$renderFavorites$492$comyuezyucaptureMainActivity(i);
                    }
                }, "yc-load-favorites").start();
                return;
            }
            return;
        }
        List<Record> list = this.favCache;
        ArrayList arrayList = new ArrayList();
        for (Record record : list) {
            if (this.favSearch.isEmpty() || (record.url + " " + record.host + " " + record.method + " " + record.remark + " " + record.appName).toLowerCase(Locale.ROOT).contains(this.favSearch.toLowerCase(Locale.ROOT))) {
                if (!this.favFilter.equals("2xx") || (record.statusCode >= 200 && record.statusCode < 300)) {
                    if (!this.favFilter.equals("3xx") || (record.statusCode >= 300 && record.statusCode < 400)) {
                        if (!this.favFilter.equals("4xx") || (record.statusCode >= 400 && record.statusCode < 500)) {
                            if (!this.favFilter.equals("5xx") || (record.statusCode >= 500 && record.statusCode < 600)) {
                                if (!this.favFilter.equals("HTTPS") || "https".equalsIgnoreCase(record.scheme)) {
                                    if (!this.favFilter.equals("HTTP") || "http".equalsIgnoreCase(record.scheme)) {
                                        arrayList.add(record);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        final List<Record> apply = Query.apply(arrayList, new Query.Filter(), this.state.store.settings.sortField, this.state.store.settings.sortReverse);
        this.scaffoldBar.addView(iconBtn("dots", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda166
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m383lambda$renderFavorites$501$comyuezyucaptureMainActivity(apply);
            }
        }));
        if (this.favSearch.isEmpty() && this.favFilter.equals("全部")) {
            f = 16.0f;
        } else {
            f = 16.0f;
            TextView tv2 = this.ui.tv(this, "筛选中：" + this.favFilter + (this.favSearch.isEmpty() ? "" : " · \"" + this.favSearch + "\"") + "（点此清除）", 13.0f, this.ui.accent, false);
            tv2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 10.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f));
            tv2.setClickable(true);
            tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda167
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m384lambda$renderFavorites$502$comyuezyucaptureMainActivity(view);
                }
            });
            pageScaffold.addView(tv2);
        }
        if (apply.isEmpty()) {
            TextView tv3 = this.ui.tv(this, list.isEmpty() ? "没有记录" : "没有符合筛选的收藏", 14.0f, this.ui.sub, false);
            tv3.setGravity(17);
            tv3.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 270.0f), this.ui.dp(this, 24.0f), 0);
            pageScaffold.addView(tv3);
            return;
        }
        ArrayList<Record> arrayList2 = new ArrayList(apply);
        if (this.favGroup) {
            arrayList2.sort(Comparator.comparing(new Function() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda168
                @Override // java.util.function.Function
                public final Object apply(Object obj) {
                    return MainActivity.lambda$renderFavorites$503((Record) obj);
                }
            }));
        }
        String str = null;
        int i2 = 0;
        for (Record record2 : arrayList2) {
            int i3 = i2 + 1;
            if (i3 > 300) {
                TextView tv4 = this.ui.tv(this, "仅显示前 300 条，共 " + arrayList2.size() + " 条（用搜索/筛选缩小范围）", 13.0f, this.ui.sub, false);
                tv4.setGravity(17);
                tv4.setPadding(0, this.ui.dp(this, f), 0, this.ui.dp(this, f));
                pageScaffold.addView(tv4);
                return;
            }
            if (this.favGroup && !record2.host.equals(str)) {
                String str2 = record2.host;
                TextView tv5 = this.ui.tv(this, record2.host, 13.0f, this.ui.accent, true);
                tv5.setPadding(this.ui.dp(this, f), this.ui.dp(this, 12.0f), this.ui.dp(this, f), this.ui.dp(this, 4.0f));
                pageScaffold.addView(tv5);
                str = str2;
            }
            pageScaffold.addView(swipeLeftRemove(recordRow(record2), new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda169
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m386lambda$renderFavorites$505$comyuezyucaptureMainActivity(record2);
                }
            }));
            pageScaffold.addView(this.ui.hairline(this));
            i2 = i3;
        }
    }

    /* renamed from: lambda$renderFavorites$492$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m374lambda$renderFavorites$492$comyuezyucaptureMainActivity(final int i) {
        List<Record> arrayList;
        try {
            arrayList = this.state.store.loadFavorites(this.state.historyDir);
        } catch (Exception e) {
            arrayList = new ArrayList<>();
        }
        final List<Record> cap14484arrayList = arrayList;
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda316
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m373lambda$renderFavorites$491$comyuezyucaptureMainActivity(i, cap14484arrayList);
            }
        });
    }

    /* renamed from: lambda$renderFavorites$491$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m373lambda$renderFavorites$491$comyuezyucaptureMainActivity(int i, List list) {
        this.favLoading = false;
        if (i != this.favLoadGen) {
            return;
        }
        this.favCache = list;
        if (this.page.equals("favorites")) {
            renderFavorites();
        }
    }

    /* renamed from: lambda$renderFavorites$501$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m383lambda$renderFavorites$501$comyuezyucaptureMainActivity(final List list) {
        anchoredMenu(new String[][]{new String[]{"filter", "筛选"}, new String[]{"search", "搜索"}, new String[]{"sort", "排序"}, new String[]{"share", "分享"}, new String[]{"export", "导出"}, new String[]{"grid", "预览模式"}, new String[]{"link", "域名分组"}}, new Runnable[]{new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda84
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m376lambda$renderFavorites$494$comyuezyucaptureMainActivity();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda85
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m378lambda$renderFavorites$496$comyuezyucaptureMainActivity();
            }
        }, this::sortDialog, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda87
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m379lambda$renderFavorites$497$comyuezyucaptureMainActivity(list);
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda88
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m380lambda$renderFavorites$498$comyuezyucaptureMainActivity(list);
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda89
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m381lambda$renderFavorites$499$comyuezyucaptureMainActivity();
            }
        }, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda90
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m382lambda$renderFavorites$500$comyuezyucaptureMainActivity();
            }
        }});
    }

    /* renamed from: lambda$renderFavorites$494$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m376lambda$renderFavorites$494$comyuezyucaptureMainActivity() {
        final String[] strArr = {"全部", "2xx", "3xx", "4xx", "5xx", "HTTPS", "HTTP"};
        dialogBuilder().setTitle("筛选收藏").setSingleChoiceItems(strArr, Math.max(0, Arrays.asList(strArr).indexOf(this.favFilter)), new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda612
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m375lambda$renderFavorites$493$comyuezyucaptureMainActivity(strArr, dialogInterface, i);
            }
        }).show();
    }

    /* renamed from: lambda$renderFavorites$493$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m375lambda$renderFavorites$493$comyuezyucaptureMainActivity(String[] strArr, DialogInterface dialogInterface, int i) {
        this.favFilter = strArr[i];
        dialogInterface.dismiss();
        renderFavorites();
    }

    /* renamed from: lambda$renderFavorites$495$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m377lambda$renderFavorites$495$comyuezyucaptureMainActivity(String str) {
        this.favSearch = str.trim();
        renderFavorites();
    }

    /* renamed from: lambda$renderFavorites$496$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m378lambda$renderFavorites$496$comyuezyucaptureMainActivity() {
        inputDialog("搜索收藏（URL/域名/方法/备注/应用）", this.favSearch, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda285
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m377lambda$renderFavorites$495$comyuezyucaptureMainActivity((String) obj);
            }
        });
    }

    /* renamed from: lambda$renderFavorites$497$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m379lambda$renderFavorites$497$comyuezyucaptureMainActivity(List list) {
        if (list.isEmpty()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("没有可分享的收藏");
        } else {
            shareHarRecords(list, "yucapture-favorites.har");
        }
    }

    /* renamed from: lambda$renderFavorites$498$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m380lambda$renderFavorites$498$comyuezyucaptureMainActivity(List list) {
        if (list.isEmpty()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("没有可导出的收藏");
        } else {
            exportHarRecords(list, "yucapture-favorites.har");
        }
    }

    /* renamed from: lambda$renderFavorites$499$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m381lambda$renderFavorites$499$comyuezyucaptureMainActivity() {
        Store.Settings settings = this.state.store.settings;
        settings.previewCompact = !settings.previewCompact;
        this.state.saveSettings();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(settings.previewCompact ? "预览模式：紧凑行高" : "预览模式：标准行高");
        renderFavorites();
    }

    /* renamed from: lambda$renderFavorites$500$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m382lambda$renderFavorites$500$comyuezyucaptureMainActivity() {
        this.favGroup = !this.favGroup;
        renderFavorites();
    }

    /* renamed from: lambda$renderFavorites$502$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m384lambda$renderFavorites$502$comyuezyucaptureMainActivity(View view) {
        this.favSearch = "";
        this.favFilter = "全部";
        renderFavorites();
    }

    static /* synthetic */ String lambda$renderFavorites$503(Record record) {
        return record.host == null ? "" : record.host;
    }

    /* renamed from: lambda$renderFavorites$505$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m386lambda$renderFavorites$505$comyuezyucaptureMainActivity(final Record record) {
        confirm("取消收藏", "移除这条收藏？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda313
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m385lambda$renderFavorites$504$comyuezyucaptureMainActivity(record);
            }
        });
    }

    /* renamed from: lambda$renderFavorites$504$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m385lambda$renderFavorites$504$comyuezyucaptureMainActivity(Record record) {
        record.favorite = false;
        removeFavoriteCached(record);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已取消收藏");
        renderFavorites();
    }

    String ruleKindLabel(Rules.Rule r){
        r.normalize();
        if(r.type.equals("script"))return "动态 · 脚本";
        if(r.breakpointReq||r.breakpointResp)return "动态 · 断点手改";
        if(r.regex)return "动态 · 正则捕获";
        return "静态 · 固定替换";
    }
    String ruleTypeName(String str) {
        for (String[] strArr : RULE_TYPES) {
            if (strArr[0].equals(str)) {
                return strArr[1];
            }
        }
        return str;
    }

    void renderRules() {
        String str;
        float f;
        LinearLayout pageScaffold = pageScaffold("重写规则", "");
        this.scaffoldBar.addView(iconBtn("search", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda458
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m443lambda$renderRules$506$comyuezyucaptureMainActivity();
            }
        }));
        this.scaffoldBar.addView(iconBtn("plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda464
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m444lambda$renderRules$507$comyuezyucaptureMainActivity();
            }
        }));
        this.scaffoldBar.addView(iconBtn("dots", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda465
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m447lambda$renderRules$510$comyuezyucaptureMainActivity();
            }
        }));
        pageScaffold.addView(switchRow("断点总开关", this.state.store.rules.breakpointsOn, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda466
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m448lambda$renderRules$511$comyuezyucaptureMainActivity((Boolean) obj);
            }
        }));
        if (!this.state.store.rules.pendings.isEmpty()) {
            pageScaffold.addView(this.ui.sectionTitle(this, "等待处理的断点"));
            Iterator it = new ArrayList(this.state.store.rules.pendings).iterator();
            while (it.hasNext()) {
                final Rules.Pending pending = (Rules.Pending) it.next();
                pageScaffold.addView(this.ui.menuRow(this, "alert", "断点 · " + pending.stage + " · " + pending.record.method + " " + pending.record.host, "处理", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda467
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m449lambda$renderRules$512$comyuezyucaptureMainActivity(pending);
                    }
                }));
            }
        }
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 4.0f));
        final EditText input = this.ui.input(this, "搜索规则（名称/匹配/分组）", this.ruleSearch);
        input.setSingleLine(true);
        input.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(input);
        TextView chipView = this.ui.chipView(this, "搜索", false);
        chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda468
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m450lambda$renderRules$513$comyuezyucaptureMainActivity(input, view);
            }
        });
        row.addView(chipView);
        if (!this.ruleSearch.isEmpty()) {
            TextView chipView2 = this.ui.chipView(this, "清除", false);
            chipView2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda469
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m451lambda$renderRules$514$comyuezyucaptureMainActivity(view);
                }
            });
            row.addView(chipView2);
        }
        if (this.ruleSearchOpen || !this.ruleSearch.isEmpty()) {
            pageScaffold.addView(row);
        }
        LinkedHashSet<String> linkedHashSet = new LinkedHashSet();
        linkedHashSet.add("全部");
        for (Rules.Rule rule : this.state.store.rules.rules) {
            rule.normalize();
            if (!rule.group.isEmpty()) {
                linkedHashSet.add(rule.group);
            }
        }
        if (!linkedHashSet.contains(this.ruleGroupFilter)) {
            this.ruleGroupFilter = "全部";
        }
        HorizontalScrollView horizontalScrollView = new HorizontalScrollView(this);
        horizontalScrollView.setHorizontalScrollBarEnabled(false);
        LinearLayout row2 = this.ui.row(this);
        row2.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 4.0f));
        for (String str2 : linkedHashSet) {
            TextView chipView3 = this.ui.chipView(this, str2, str2.equals(this.ruleGroupFilter));
            chipView3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda470
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m452lambda$renderRules$515$comyuezyucaptureMainActivity(str2, view);
                }
            });
            row2.addView(chipView3);
        }
        horizontalScrollView.addView(row2);
        if (linkedHashSet.size() > 1) {
            pageScaffold.addView(horizontalScrollView);
        }
        pageScaffold.addView(this.ui.hairline(this));
        ArrayList<Rules.Rule> arrayList = new ArrayList(this.state.store.rules.rules);
        ArrayList<Rules.Rule> arrayList2 = new ArrayList();
        String lowerCase = this.ruleSearch.toLowerCase(Locale.ROOT);
        for (Rules.Rule rule2 : arrayList) {
            rule2.normalize();
            if (this.ruleGroupFilter.equals("全部") || rule2.group.equals(this.ruleGroupFilter)) {
                if (lowerCase.isEmpty() || (rule2.name + " " + rule2.match + " " + rule2.group + " " + ruleTypeName(rule2.type)).toLowerCase(Locale.ROOT).contains(lowerCase)) {
                    arrayList2.add(rule2);
                }
            }
        }
        if (arrayList2.isEmpty()) {
            str = "全部";
            f = 1.0f;
            TextView tv = this.ui.tv(this, arrayList.isEmpty() ? "" : "没有匹配的规则，换个搜索词或分组试试。", 14.0f, this.ui.sub, false);
            tv.setGravity(17);
            tv.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 150.0f), this.ui.dp(this, 24.0f), 0);
            pageScaffold.addView(tv);
            if (arrayList.isEmpty()) {
                TextView tv2 = this.ui.tv(this, "可做：URL 重定向、Map Remote 远程映射、请求/响应头增删改、Body 正则替换、状态码模拟、Map Local、弱网模拟（延迟/抖动/限速/丢包）、屏蔽（403/空响应/断开）、延迟模拟、脚本规则、断点暂停改放行。也可以在任意抓包记录上长按「生成重写规则」。", 12.5f, this.ui.sub, false);
                tv2.setGravity(17);
                tv2.setPadding(this.ui.dp(this, 32.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 32.0f), 0);
                pageScaffold.addView(tv2);
            }
        } else {
            str = "全部";
            f = 1.0f;
        }
        arrayList2.sort(Comparator.comparingInt(new ToIntFunction() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda471
            @Override // java.util.function.ToIntFunction
            public final int applyAsInt(Object obj) {
                int i;
                i = ((Rules.Rule) obj).priority;
                return i;
            }
        }));
        for (final Rules.Rule rule3 : arrayList2) {
            LinearLayout row3 = this.ui.row(this);
            row3.setPadding(this.ui.dp(this, 14.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f));
            row3.setMinimumHeight(this.ui.dp(this,64.0f));
            LinearLayout col = this.ui.col(this);
            col.setLayoutParams(new LinearLayout.LayoutParams(0, -2, f));
            TextView _rt=this.ui.tv(this, (rule3.name.isEmpty() ? ruleTypeName(rule3.type) : rule3.name) + ((rule3.breakpointReq || rule3.breakpointResp) ? "  · 断点" : ""), 15.0f, rule3.enabled?this.ui.text:this.ui.readGrey, true);
            _rt.setSingleLine(true);_rt.setEllipsize(android.text.TextUtils.TruncateAt.END);col.addView(_rt);
            TextView _rm=this.ui.tv(this, ruleTypeName(rule3.type) + " · " + (rule3.stage.equals("request") ? "请求" : rule3.stage.equals("response") ? "响应" : "双向") + (rule3.group.isEmpty() ? "" : " · " + rule3.group) + (rule3.priority!=0 ? " · 优先级 " + rule3.priority : "") + (rule3.hitCount > 0 ? " · 命中 " + rule3.hitCount : ""), 12.0f, this.ui.accentText, false);
            _rm.setSingleLine(true);_rm.setEllipsize(android.text.TextUtils.TruncateAt.END);col.addView(_rm);
            TextView _ru=this.ui.tv(this, (rule3.methodMatch.isEmpty() ? "" : rule3.methodMatch + "  ") + (rule3.match.isEmpty() ? str : rule3.match) + (rule3.hostMatch.isEmpty() ? "" : "  ·  " + rule3.hostMatch), 12.0f, this.ui.sub, false);
            _ru.setSingleLine(true);_ru.setEllipsize(android.text.TextUtils.TruncateAt.END);_ru.setTypeface(android.graphics.Typeface.MONOSPACE);col.addView(_ru);
            row3.addView(col);
            col.setClickable(true);
            col.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda472
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m453lambda$renderRules$517$comyuezyucaptureMainActivity(rule3, view);
                }
            });
            Switch switchView = this.ui.switchView(this, rule3.enabled);
            switchView.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda459
                @Override // android.widget.CompoundButton.OnCheckedChangeListener
                public final void onCheckedChanged(CompoundButton compoundButton, boolean z) {
                    MainActivity.this.m454lambda$renderRules$518$comyuezyucaptureMainActivity(rule3, compoundButton, z);
                }
            });
            row3.addView(switchView);
            row3.addView(iconBtn("edit", this.ui.sub, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda460
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m455lambda$renderRules$519$comyuezyucaptureMainActivity(rule3);
                }
            }));
            final Runnable runnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda461
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m458lambda$renderRules$522$comyuezyucaptureMainActivity(rule3);
                }
            };
            row3.setOnLongClickListener(new View.OnLongClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda462
                @Override // android.view.View.OnLongClickListener
                public final boolean onLongClick(View view) {
                    return MainActivity.lambda$renderRules$523(runnable, view);
                }
            });
            pageScaffold.addView(swipeLeftRemove(row3, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda463
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m460lambda$renderRules$525$comyuezyucaptureMainActivity(rule3);
                }
            }));
            pageScaffold.addView(this.ui.hairline(this));
            f = 1.0f;
        }
    }

    /* renamed from: lambda$renderRules$506$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m443lambda$renderRules$506$comyuezyucaptureMainActivity() {
        this.ruleSearchOpen = !this.ruleSearchOpen;
        renderRules();
    }

    /* renamed from: lambda$renderRules$507$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m444lambda$renderRules$507$comyuezyucaptureMainActivity() {
        m455lambda$renderRules$519$comyuezyucaptureMainActivity(null);
    }

    /* renamed from: lambda$renderRules$510$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m447lambda$renderRules$510$comyuezyucaptureMainActivity() {
        menuItems(new String[]{"导出规则 JSON", "导入规则 JSON", "复制规则 JSON", "粘贴 JSON 导入"}, i -> m446lambda$renderRules$509$comyuezyucaptureMainActivity(null, i));
    }

    /* renamed from: lambda$renderRules$509$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m446lambda$renderRules$509$comyuezyucaptureMainActivity(DialogInterface dialogInterface, int i) {
        if (i == 0) {
            Intent intent = new Intent("android.intent.action.CREATE_DOCUMENT");
            intent.setType("application/json");
            intent.putExtra("android.intent.extra.TITLE", "yucapture-rules.json");
            startActivityForResult(intent, 20);
            return;
        }
        if (i == 1) {
            Intent intent2 = new Intent("android.intent.action.OPEN_DOCUMENT");
            intent2.setType("*/*");
            startActivityForResult(intent2, 19);
        } else if (i != 2) {
            inputDialog("粘贴规则 JSON", "", new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda69
                @Override // java.util.function.Consumer
                public final void accept(Object obj) {
                    MainActivity.this.m445lambda$renderRules$508$comyuezyucaptureMainActivity((String) obj);
                }
            });
        } else {
            copy("rules", this.state.store.rules.toJson());
        }
    }

    /* renamed from: lambda$renderRules$508$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m445lambda$renderRules$508$comyuezyucaptureMainActivity(String str) {
        int importJson = this.state.store.rules.importJson(str);
        saveRules();
        renderRules();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(importJson > 0 ? "已导入 " + importJson + " 条重写规则（默认禁用，检查后手动启用）" : "导入失败：没有有效规则");
    }

    /* renamed from: lambda$renderRules$511$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m448lambda$renderRules$511$comyuezyucaptureMainActivity(Boolean bool) {
        this.state.store.rules.breakpointsOn = bool.booleanValue();
        this.state.prefs().edit().putBoolean("bpOn", bool.booleanValue()).apply();
    }

    /* renamed from: lambda$renderRules$513$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m450lambda$renderRules$513$comyuezyucaptureMainActivity(EditText editText, View view) {
        this.ruleSearch = editText.getText().toString().trim();
        renderRules();
    }

    /* renamed from: lambda$renderRules$514$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m451lambda$renderRules$514$comyuezyucaptureMainActivity(View view) {
        this.ruleSearch = "";
        renderRules();
    }

    /* renamed from: lambda$renderRules$515$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m452lambda$renderRules$515$comyuezyucaptureMainActivity(String str, View view) {
        this.ruleGroupFilter = str;
        renderRules();
    }

    /* renamed from: lambda$renderRules$517$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m453lambda$renderRules$517$comyuezyucaptureMainActivity(Rules.Rule rule, View view) {
        m455lambda$renderRules$519$comyuezyucaptureMainActivity(rule);
    }

    /* renamed from: lambda$renderRules$518$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m454lambda$renderRules$518$comyuezyucaptureMainActivity(Rules.Rule rule, CompoundButton compoundButton, boolean z) {
        rule.enabled = z;
        saveRules();
    }

    /* renamed from: lambda$renderRules$522$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m458lambda$renderRules$522$comyuezyucaptureMainActivity(final Rules.Rule rule) {
        menuItems(new String[]{"上移（提高优先级）", "下移（降低优先级）", "复制规则", "删除规则"}, i -> m457lambda$renderRules$521$comyuezyucaptureMainActivity(rule, null, i));
    }

    /* renamed from: lambda$renderRules$521$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m457lambda$renderRules$521$comyuezyucaptureMainActivity(final Rules.Rule rule, DialogInterface dialogInterface, int i) {
        if (i != 0) {
            if (i == 1) {
                moveRule(rule, 1);
                return;
            }
            if (i == 2) {
                Rules.Rule copyRule = copyRule(rule);
                copyRule.id = System.currentTimeMillis();
                copyRule.name = (rule.name.isEmpty() ? ruleTypeName(rule.type) : rule.name) + " 副本";
                copyRule.hitCount = 0L;
                copyRule.lastHitAt = 0L;
                this.state.store.rules.rules.add(this.state.store.rules.rules.indexOf(rule) + 1, copyRule);
                saveRules();
                renderRules();
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已复制规则");
                return;
            }
            confirm("删除规则", "删除这条规则？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda339
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m456lambda$renderRules$520$comyuezyucaptureMainActivity(rule);
                }
            });
            return;
        }
        moveRule(rule, -1);
    }

    /* renamed from: lambda$renderRules$520$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m456lambda$renderRules$520$comyuezyucaptureMainActivity(Rules.Rule rule) {
        this.state.store.rules.rules.remove(rule);
        saveRules();
        renderRules();
    }

    static /* synthetic */ boolean lambda$renderRules$523(Runnable runnable, View view) {
        runnable.run();
        return true;
    }

    /* renamed from: lambda$renderRules$525$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m460lambda$renderRules$525$comyuezyucaptureMainActivity(final Rules.Rule rule) {
        confirm("删除规则", "删除这条规则？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda376
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m459lambda$renderRules$524$comyuezyucaptureMainActivity(rule);
            }
        });
    }

    /* renamed from: lambda$renderRules$524$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m459lambda$renderRules$524$comyuezyucaptureMainActivity(Rules.Rule rule) {
        this.state.store.rules.rules.remove(rule);
        saveRules();
        renderRules();
    }

    static int parseIntOr0(EditText editText) {
        String trim = editText.getText().toString().trim();
        if (trim.isEmpty()) {
            return 0;
        }
        return Integer.parseInt(trim);
    }

    Rules.Rule copyRule(Rules.Rule rule) {
        rule.normalize();
        Rules.Rule rule2 = new Rules.Rule();
        rule2.enabled = rule.enabled;
        rule2.name = rule.name;
        rule2.type = rule.type;
        rule2.match = rule.match;
        rule2.regex = rule.regex;
        rule2.arg1 = rule.arg1;
        rule2.arg2 = rule.arg2;
        rule2.breakpointReq = rule.breakpointReq;
        rule2.breakpointResp = rule.breakpointResp;
        rule2.group = rule.group;
        rule2.methodMatch = rule.methodMatch;
        rule2.hostMatch = rule.hostMatch;
        rule2.stage = rule.stage;
        rule2.priority = rule.priority;
        rule2.delayMs = rule.delayMs;
        rule2.mapFile = rule.mapFile;
        rule2.downKbps = rule.downKbps;
        rule2.upKbps = rule.upKbps;
        rule2.jitterMs = rule.jitterMs;
        rule2.dropPercent = rule.dropPercent;
        return rule2;
    }

    void moveRule(Rules.Rule rule, int i) {
        List<Rules.Rule> list = this.state.store.rules.rules;
        int indexOf = list.indexOf(rule);
        int i2 = indexOf + i;
        if (indexOf < 0 || i2 < 0 || i2 >= list.size()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity(i < 0 ? "已经是第一条" : "已经是最后一条");
            return;
        }
        int i3 = list.get(indexOf).priority;
        int i4 = list.get(i2).priority;
        Collections.swap(list, indexOf, i2);
        list.get(indexOf).priority = i3;
        list.get(i2).priority = i4;
        saveRules();
        renderRules();
    }

    void saveRules() {
        if (this.state.store.rules.save(this.state.historyDir)) {
            return;
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("规则保存失败（磁盘异常），重启可能丢失");
    }

    String headerLines(java.util.List<String[]> headers) {
        StringBuilder sb = new StringBuilder();
        for (String[] h : headers) {
            String n = h[0].toLowerCase(java.util.Locale.ROOT);
            if (n.equals("authorization") || n.equals("cookie") || n.equals("proxy-authorization") || n.equals("set-cookie")) continue;
            if (sb.length() > 0) sb.append("\n");
            sb.append(h[0]).append(": ").append(h[1]);
        }
        return sb.toString();
    }

    String bodySnippet(byte[] b) {
        String body = bodyText(b == null ? new byte[0] : b);
        if (body.startsWith("[二进制") || body.trim().isEmpty()) return "";
        return body.length() > 524288 ? body.substring(0, 524288) : body;
    }

    void applyRuleDraft(String type, EditText arg1, EditText arg2) {
        if (!this.ruleDraftFromRecord) return;
        if (type.equals("respHeader") && !this.ruleDraftRespHeaders.isEmpty()) { arg1.setText(this.ruleDraftRespHeaders); arg2.setText(""); }
        else if (type.equals("reqHeader") && !this.ruleDraftReqHeaders.isEmpty()) { arg1.setText(this.ruleDraftReqHeaders); arg2.setText(""); }
        else if (type.equals("respBody")) { arg1.setText(this.ruleDraftRespBody); arg2.setText(this.ruleDraftRespBody); }
        else if (type.equals("reqBody")) { arg1.setText(this.ruleDraftReqBody); arg2.setText(this.ruleDraftReqBody); }
    }

    String ruleEditOrigin = "rules";
    Rules.Rule ruleEditTarget = null;
    boolean ruleEditOriginalEnabled = true;
    void ruleFromRecord(Record record) {
        this.ruleDraftFromRecord = true;
        this.ruleEditOrigin = this.page;
        Rules.Rule rule = new Rules.Rule();
        rule.name = record.host + " 重写";
        rule.type = "respBody";
        rule.match = record.url == null || record.url.isEmpty() ? record.host : record.url;
        rule.methodMatch = record.method == null ? "" : record.method;
        rule.hostMatch = record.host;
        rule.stage = "response";
        this.ruleDraftReqHeaders = headerLines(record.reqHeaders);
        if (this.ruleDraftReqHeaders.isEmpty()) this.ruleDraftReqHeaders = "Host: " + record.host + "\nUser-Agent: YuCapture\nAccept: */*";
        this.ruleDraftRespHeaders = headerLines(record.respHeaders);
        this.ruleDraftReqBody = bodySnippet(record.reqBody);
        this.ruleDraftRespBody = bodySnippet(record.respBody);
        if (!this.ruleDraftRespBody.isEmpty()) {
            rule.arg1 = this.ruleDraftRespBody;
            rule.arg2 = this.ruleDraftRespBody;
        }
        if (!this.page.equals("rules")) {
            gotoPage("rules");
        }
        ruleEditDialog(rule, true);
    }

    /* JADX INFO: Access modifiers changed from: package-private */
    /* renamed from: ruleEditDialog, reason: merged with bridge method [inline-methods] */
    public void m455lambda$renderRules$519$comyuezyucaptureMainActivity(Rules.Rule rule) {
        this.ruleDraftFromRecord = false;
        this.ruleEditOrigin = "rules";
        ruleEditDialog(rule, false);
    }

    void ruleEditDialog(final Rules.Rule rule, final boolean z) {
        TextView textView;
        Rules.Rule rule2 = rule != null ? rule : new Rules.Rule();
        rule2.normalize();
        this.ruleEditTarget = rule2;
        this.ruleEditOriginalEnabled = rule2.enabled;
        this.page = "ruleEdit";
        LinearLayout pageScaffold = pageScaffold((rule == null || z) ? "新建规则" : "编辑规则", "");
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 24.0f));
        pageScaffold.addView(col);
        col.addView(space(2));
        final EditText input = this.ui.input(this, "名称", rule2.name);
        input.setSingleLine(true);
        col.addView(input);
        col.addView(space(8));
        final String[] strArr = {rule2.type};
        TextView tv = this.ui.tv(this, "行为：" + ruleTypeName(strArr[0]) + "", 14.5f, this.ui.accent, false);
        tv.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f));
        final EditText input2 = this.ui.input(this, "URL（包含文本，空=全部）", rule2.match);
        input2.setSingleLine(true);
        final EditText input3 = this.ui.input(this, "方法条件（空=全部，如 GET 或 GET,POST）", rule2.methodMatch);
        input3.setSingleLine(true);
        input3.setSingleLine(true);
        final EditText input4 = this.ui.input(this, "域名条件（空=全部，如 example.com 或 *.example.com）", rule2.hostMatch);
        input4.setSingleLine(true);
        input4.setSingleLine(true);
        final EditText input5 = this.ui.input(this, "分组/标签（可空）", rule2.group);
        input5.setSingleLine(true);
        input5.setSingleLine(true);
        final String[] strArr2 = {rule2.stage};
        final TextView tv2 = this.ui.tv(this, "", 14.5f, this.ui.accent, false);
        tv2.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f));
        final Runnable runnable = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda501
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.lambda$ruleEditDialog$526(tv2, strArr2);
            }
        };
        tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda502
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m536lambda$ruleEditDialog$528$comyuezyucaptureMainActivity(strArr2, runnable, view);
            }
        });
        runnable.run();
        final EditText input6 = this.ui.input(this, "优先级（小先执行，默认 0）", String.valueOf(rule2.priority));
        input6.setSingleLine(true);
        input6.setInputType(4098);
        final EditText input7 = this.ui.input(this, "参数1", rule2.arg1);
        input7.setMinLines(2);input7.setMaxLines(3);
        input7.setGravity(48);
        final EditText input8 = this.ui.input(this, "参数2", rule2.arg2);
        input8.setMinLines(2);input8.setMaxLines(3);
        final EditText input9 = this.ui.input(this, "延迟毫秒（1-30000）", rule2.delayMs > 0 ? String.valueOf(rule2.delayMs) : rule2.type.equals("delay") ? "1000" : "");
        input9.setSingleLine(true);
        input9.setInputType(2);
        final EditText input10 = this.ui.input(this, "下行限速 kbps（0=不限）", rule2.downKbps > 0 ? String.valueOf(rule2.downKbps) : "");
        final EditText input11 = this.ui.input(this, "上行限速 kbps（0=不限）", rule2.upKbps > 0 ? String.valueOf(rule2.upKbps) : "");
        final EditText input12 = this.ui.input(this, "延迟抖动 ±毫秒（0=无）", rule2.jitterMs > 0 ? String.valueOf(rule2.jitterMs) : "");
        final EditText input13 = this.ui.input(this, "丢包断开概率 %（0-100，100=离线）", rule2.dropPercent > 0 ? String.valueOf(rule2.dropPercent) : "");
        EditText[] editTextArr = {input10, input11, input12, input13};
        int i = 0;
        while (true) {
            textView = tv;
            if (i >= 4) {
                break;
            }
            EditText editText = editTextArr[i];
            editText.setSingleLine(true);
            editText.setInputType(2);
            i++;
            editTextArr = editTextArr;
            tv = textView;
        }
        final LinearLayout row = this.ui.row(this);
        String[][] strArr3 = {new String[]{"离线", "0", "0", "0", "0", "100"}, new String[]{"2G", "300", "50", "20", "100", "0"}, new String[]{"3G", "100", "750", "250", "40", "0"}, new String[]{"4G", "20", "10000", "5000", "10", "0"}, new String[]{"WiFi", "5", "50000", "20000", "2", "0"}};
        for (int i2 = 0; i2 < 5; i2++) {
            String[] strArr4 = strArr3[i2];
            TextView chipView = this.ui.chipView(this, strArr4[0], false);
            chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda503
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.lambda$ruleEditDialog$529(input9, strArr4, input10, input11, input12, input13, view);
                }
            });
            row.addView(chipView);
        }
        final EditText input14 = this.ui.input(this, "Map Local 本地文件路径（优先于响应内容）", rule2.mapFile);
        input14.setSingleLine(true);
        input14.setSingleLine(true);
        final TextView chipView2 = this.ui.chipView(this, "选择本地文件", false);
        chipView2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda504
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m537lambda$ruleEditDialog$530$comyuezyucaptureMainActivity(input14, view);
            }
        });
        final String[] strArr5 = {rule2.arg1.isEmpty() ? "403" : rule2.arg1};
        final TextView tv3 = this.ui.tv(this, "", 14.5f, this.ui.accent, false);
        tv3.setPadding(this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 4.0f), this.ui.dp(this, 8.0f));
        final Runnable runnable2 = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda505
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.lambda$ruleEditDialog$531(tv3, strArr5);
            }
        };
        tv3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda506
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m538lambda$ruleEditDialog$533$comyuezyucaptureMainActivity(strArr5, runnable2, view);
            }
        });
        runnable2.run();
        final Rules.Rule rule3 = rule2;
        final TextView cap15178textView = textView;
        final Runnable runnable3 = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda507
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m539lambda$ruleEditDialog$534$comyuezyucaptureMainActivity(strArr, input7, input8, input9, input10, input11, input12, input13, row, input14, chipView2, tv3, cap15178textView);
            }
        };
        textView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda508
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m540lambda$ruleEditDialog$536$comyuezyucaptureMainActivity(strArr, strArr2, runnable, () -> { runnable3.run(); applyRuleDraft(strArr[0], input7, input8); }, view);
            }
        });
        LinearLayout segRow = this.ui.row(this);
        final TextView segReq = this.ui.chipView(this, "请求", "request".equals(strArr2[0]));
        final TextView segResp = this.ui.chipView(this, "响应", "response".equals(strArr2[0]));
        segReq.setOnClickListener(v -> { strArr2[0] = "request"; if (strArr[0].equals("respBody")) strArr[0] = "reqBody"; if (strArr[0].equals("respHeader")) strArr[0] = "reqHeader"; cap15178textView.setText("行为：" + ruleTypeName(strArr[0])); runnable.run(); runnable3.run(); applyRuleDraft(strArr[0], input7, input8); this.ui.chipSelected(this, segReq, true); this.ui.chipSelected(this, segResp, false); });
        segResp.setOnClickListener(v -> { strArr2[0] = "response"; if (strArr[0].equals("reqBody")) strArr[0] = "respBody"; if (strArr[0].equals("reqHeader")) strArr[0] = "respHeader"; cap15178textView.setText("行为：" + ruleTypeName(strArr[0])); runnable.run(); runnable3.run(); applyRuleDraft(strArr[0], input7, input8); this.ui.chipSelected(this, segResp, true); this.ui.chipSelected(this, segReq, false); });
        segRow.addView(segReq); segRow.addView(segResp);
        Space segSp = new Space(this); segSp.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1.0f)); segRow.addView(segSp);
        segRow.addView(this.ui.tv(this, "启用", 14.0f, this.ui.text, false));
        final Switch enableSw = this.ui.switchView(this, rule3.enabled);
        enableSw.setOnCheckedChangeListener((b, checked) -> rule3.enabled = checked);
        segRow.addView(enableSw);
        col.addView(segRow);
        col.addView(textView);
        col.addView(this.ui.sectionTitle(this, "匹配条件"));
        col.addView(this.ui.tv(this, "匹配 URL（包含文本，空=全部）", 12.5f, this.ui.sub, false));
        col.addView(input2);
        col.addView(space(8));
        LinearLayout row2 = this.ui.row(this);
        row2.addView(this.ui.tv(this, "匹配用正则", 14.0f, this.ui.text, false));
        Space space = new Space(this);
        space.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1.0f));
        row2.addView(space);
        final Switch switchView = this.ui.switchView(this, rule3.regex);
        row2.addView(switchView);
        col.addView(row2);
        LinearLayout methodRow = this.ui.row(this);
        final java.util.List<TextView> methodChips = new java.util.ArrayList<>();
        for (String m : new String[]{"ANY", "GET", "POST", "PUT", "DELETE", "PATCH"}) {
            TextView mc = this.ui.chipView(this, m, m.equals("ANY") ? input3.getText().toString().trim().isEmpty() : m.equalsIgnoreCase(input3.getText().toString().trim()));
            mc.setOnClickListener(v -> {
                input3.setText(m.equals("ANY") ? "" : m);
                for (TextView c : methodChips) this.ui.chipSelected(this, c, c == mc);
            });
            methodChips.add(mc);
            methodRow.addView(mc);
        }
        col.addView(methodRow);
        col.addView(this.ui.tv(this, "方法条件（空=全部）", 12.5f, this.ui.sub, false));
        col.addView(input3);
        col.addView(space(8));
        col.addView(this.ui.tv(this, "域名条件（空=全部）", 12.5f, this.ui.sub, false));
        col.addView(input4);
        col.addView(space(8));
        col.addView(this.ui.tv(this, "分组/标签", 12.5f, this.ui.sub, false));
        col.addView(input5);
        col.addView(space(8));
        col.addView(tv2);
        col.addView(this.ui.tv(this, "优先级（小先执行）", 12.5f, this.ui.sub, false));
        col.addView(input6);
        col.addView(space(8));
        col.addView(this.ui.sectionTitle(this, "内容参数（请求/响应分侧）"));
        final TextView arg1Label = this.ui.tv(this, "参数1", 12.5f, this.ui.sub, false);
        col.addView(arg1Label);
        col.addView(input7);
        TextView arg1EditBtn=this.ui.chipView(this,"独立编辑器打开",true);
        arg1EditBtn.setOnClickListener(v->openTextEditor(arg1Label.getText().toString(),input7));
        col.addView(arg1EditBtn);
        col.addView(space(8));
        final TextView arg2Label = this.ui.tv(this, "参数2", 12.5f, this.ui.sub, false);
        col.addView(arg2Label);
        col.addView(input8);
        TextView arg2EditBtn=this.ui.chipView(this,"独立编辑器打开",true);
        arg2EditBtn.setOnClickListener(v->openTextEditor(arg2Label.getText().toString(),input8));
        col.addView(arg2EditBtn);
        // labels follow the selected behaviour
        final Runnable labelSync = () -> {
            for (String[] rt : RULE_TYPES) if (rt[0].equals(strArr[0])) {
                arg1Label.setText(rt[2].isEmpty() ? "参数1（本行为不用）" : rt[2]);
                arg2Label.setText(rt[3].isEmpty() ? "参数2（本行为不用）" : rt[3]);
            }
        };
        labelSync.run();
        textView.addOnLayoutChangeListener((v, a, b, c, d, e, f, g, h) -> labelSync.run());
        col.addView(space(8));
        col.addView(input9);
        col.addView(row);
        col.addView(input10);
        col.addView(input11);
        col.addView(input12);
        col.addView(input13);
        col.addView(input14);
        col.addView(chipView2);
        col.addView(tv3);
        col.addView(this.ui.sectionTitle(this, "断点"));
        LinearLayout row3 = this.ui.row(this);
        row3.addView(this.ui.tv(this, "请求断点（暂停改放行）", 14.0f, this.ui.text, false));
        Space space2 = new Space(this);
        space2.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1.0f));
        row3.addView(space2);
        final Switch switchView2 = this.ui.switchView(this, rule3.breakpointReq);
        row3.addView(switchView2);
        col.addView(row3);
        LinearLayout row4 = this.ui.row(this);
        row4.addView(this.ui.tv(this, "响应断点（暂停改放行）", 14.0f, this.ui.text, false));
        Space space3 = new Space(this);
        space3.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1.0f));
        row4.addView(space3);
        final Switch switchView3 = this.ui.switchView(this, rule3.breakpointResp);
        row4.addView(switchView3);
        col.addView(row4);
        col.addView(this.ui.tv(this, "断点超时 " + this.state.store.rules.breakpointTimeoutSec + " 秒自动放行，不会卡死目标应用。" + (rule3.hitCount > 0 ? "\n这条规则已命中 " + rule3.hitCount + " 次。" : ""), 12.0f, this.ui.sub, false));
        runnable3.run();
        col.addView(space(16));
        LinearLayout row5 = this.ui.row(this);
        Button button = this.ui.button(this, "取消", false);
        button.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        button.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda509
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m541lambda$ruleEditDialog$537$comyuezyucaptureMainActivity(view);
            }
        });
        row5.addView(button);
        Space space4 = new Space(this);
        space4.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 12.0f), 1));
        row5.addView(space4);
        Button button2 = this.ui.button(this, "保存", true);
        button2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row5.addView(button2);
        col.addView(row5);
        button2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda510
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m542lambda$ruleEditDialog$538$comyuezyucaptureMainActivity(rule3, input, strArr, input2, switchView, input3, input4, input5, strArr2, input6, strArr5, input7, input8, input9, input10, input11, input12, input13, input14, switchView2, switchView3, rule, z, view);
            }
        });
        // Sub-pages: 匹配 / 请求 / 响应 / 高级. Duplicate method-condition input hidden (chips above cover it).
        input3.setVisibility(8);
        final int total = col.getChildCount();
        final int[] marks = {-1, -1, -1};
        for (int ci = 0; ci < total; ci++) {
            String t = viewText(col.getChildAt(ci));
            if (marks[0] < 0 && t.contains("匹配条件")) marks[0] = ci;
            if (marks[1] < 0 && t.contains("内容参数")) marks[1] = ci;
            if (marks[2] < 0 && col.getChildAt(ci) == input9) marks[2] = ci;
            if (t.startsWith("方法条件")) col.getChildAt(ci).setVisibility(8);
        }
        if (marks[0] > 0 && marks[1] > marks[0] && marks[2] > marks[1]) {
            LinearLayout tabRow = this.ui.row(this);
            final TextView[] tabs = new TextView[4];
            String[] names = {"匹配", "请求头/体", "响应头/体", "高级"};
            final Runnable[] show = new Runnable[1];
            final int[] cur = {0};
            show[0] = () -> {
                for (int ci = 0; ci < total + 1; ci++) {
                    int g = ci < marks[0] ? -1 : ci < marks[1] ? 0 : ci < marks[2] ? 1 : ci < total - 1 ? 3 : -1;
                    int want = cur[0] == 1 || cur[0] == 2 ? 1 : cur[0];
                    if (g >= 0) col.getChildAt(ci).setVisibility(g == want && col.getChildAt(ci) != input3 && !viewText(col.getChildAt(ci)).startsWith("方法条件") ? 0 : 8);
                }
                for (int ci = 0; ci < 4; ci++) this.ui.chipSelected(this, tabs[ci], ci == cur[0]);
            };
            for (int ci = 0; ci < 4; ci++) {
                final int idx = ci;
                tabs[ci] = this.ui.chipView(this, names[ci], ci == 0);
                tabs[ci].setOnClickListener(v -> { cur[0] = idx; if (idx == 1) segReq.performClick(); if (idx == 2) segResp.performClick(); show[0].run(); });
                tabRow.addView(tabs[ci]);
            }
            col.addView(tabRow, 1);
            marks[0]++; marks[1]++; marks[2]++;
            show[0].run();
        }
    }


    void openTextEditor(String title, final EditText target){
        LinearLayout root=this.ui.col(this);
        root.setBackgroundColor(this.ui.bg);
        root.setPadding(this.ui.dp(this,14.0f),this.ui.dp(this,10.0f),this.ui.dp(this,14.0f),this.ui.dp(this,12.0f));
        TextView head=this.ui.tv(this,title,18.0f,this.ui.text,true);root.addView(head);
        final TextView status=this.ui.tv(this,"",12.0f,this.ui.sub,false);
        status.setPadding(0,this.ui.dp(this,4.0f),0,this.ui.dp(this,6.0f));root.addView(status);
        final EditText ed=new EditText(this);
        ed.setText(target.getText().toString());
        ed.setTextSize(13.5f*Ui.scale);ed.setTextColor(this.ui.text);ed.setHintTextColor(this.ui.sub);
        ed.setTypeface(android.graphics.Typeface.MONOSPACE);
        ed.setGravity(48);ed.setBackground(this.ui.round(this,this.ui.surface,this.ui.line,10.0f));
        ed.setPadding(this.ui.dp(this,12.0f),this.ui.dp(this,10.0f),this.ui.dp(this,12.0f),this.ui.dp(this,10.0f));
        ed.setHighlightColor(0x66F5A623);
        final HorizontalScrollView hscroll=new HorizontalScrollView(this);
        hscroll.setLayoutParams(new LinearLayout.LayoutParams(-1,0,1.0f));
        final boolean[] wrap={true};
        final Runnable applyWrap=()->{
            if(ed.getParent()!=null)((android.view.ViewGroup)ed.getParent()).removeView(ed);
            if(wrap[0]){ed.setHorizontallyScrolling(false);ed.setLayoutParams(new LinearLayout.LayoutParams(-1,0,1.0f));root.addView(ed,2);}
            else{ed.setHorizontallyScrolling(true);ed.setLayoutParams(new FrameLayout.LayoutParams(-2,-1));hscroll.addView(ed);root.addView(hscroll,2);}
        };
        final java.util.ArrayDeque<String> undoStack=new java.util.ArrayDeque<>(),redoStack=new java.util.ArrayDeque<>();
        final boolean[] suppress={false};
        final Runnable updateStatus=()->{
            String t=ed.getText().toString();
            int lines=t.isEmpty()?0:t.split("\n",-1).length;
            status.setText(t.length()+" 字 · "+lines+" 行"+(t.length()>80000?" · 大文本已关高亮防卡":" · 高亮开")+" · "+(wrap[0]?"自动换行":"不换行"));
        };
        final Runnable highlight=()->{
            if(suppress[0])return;
            String t=ed.getText().toString();
            if(t.length()>80000||t.isEmpty()){updateStatus.run();return;}
            int selS=ed.getSelectionStart(),selE=ed.getSelectionEnd();
            suppress[0]=true;
            CharSequence hl=monoCode(t).getText();
            ed.setText(hl);
            try{ed.setSelection(Math.max(0,Math.min(selS,t.length())),Math.max(0,Math.min(selE,t.length())));}catch(Exception ignored){}
            suppress[0]=false;updateStatus.run();
        };
        final android.os.Handler hh=new android.os.Handler(android.os.Looper.getMainLooper());
        final Runnable[] pending={null};
        ed.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence c,int a,int b,int d){}
            public void onTextChanged(CharSequence c,int a,int b,int d){}
            public void afterTextChanged(android.text.Editable e){
                if(suppress[0])return;
                updateStatus.run();
                if(pending[0]!=null)hh.removeCallbacks(pending[0]);
                pending[0]=()->{highlight.run();};
                hh.postDelayed(pending[0],700);
            }
        });
        // find/replace panel
        LinearLayout findPanel=this.ui.col(this);findPanel.setVisibility(8);
        LinearLayout findRow=this.ui.row(this);
        final EditText findIn=this.ui.input(this,"查找", "");findIn.setSingleLine(true);
        findIn.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f));findRow.addView(findIn);
        final TextView findCount=this.ui.tv(this,"",12.0f,this.ui.sub,false);
        findCount.setPadding(this.ui.dp(this,8.0f),0,this.ui.dp(this,4.0f),0);findRow.addView(findCount);
        findPanel.addView(findRow);
        LinearLayout replRow=this.ui.row(this);replRow.setPadding(0,this.ui.dp(this,6.0f),0,0);
        final EditText replIn=this.ui.input(this,"替换为","");replIn.setSingleLine(true);
        replIn.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f));replRow.addView(replIn);
        findPanel.addView(replRow);
        final int[] findIdx={-1};
        final Runnable doFind=(Runnable)null;
        LinearLayout findBtns=this.ui.row(this);findBtns.setPadding(0,this.ui.dp(this,6.0f),0,this.ui.dp(this,4.0f));
        String[] fb={"上一个","下一个","替换当前","全部替换"};
        for(String name:fb){
            TextView chip=this.ui.chipView(this,name,false);
            chip.setOnClickListener(v->{
                String q=findIn.getText().toString();if(q.isEmpty()){showNotice("先输入查找文本");return;}
                String t=ed.getText().toString();
                java.util.List<Integer> hits=new java.util.ArrayList<>();
                for(int i=t.indexOf(q);i>=0;i=t.indexOf(q,i+Math.max(1,q.length())))hits.add(i);
                findCount.setText(hits.size()+" 处");
                if(hits.isEmpty()){showNotice("没找到");return;}
                if(name.equals("全部替换")){
                    undoStack.push(t);redoStack.clear();
                    suppress[0]=true;ed.setText(t.replace(q,replIn.getText().toString()));suppress[0]=false;
                    highlight.run();showNotice("已替换 "+hits.size()+" 处");return;
                }
                if(name.equals("替换当前")&&findIdx[0]>=0&&findIdx[0]<hits.size()){
                    undoStack.push(t);redoStack.clear();
                    int at=hits.get(findIdx[0]);
                    suppress[0]=true;
                    ed.getText().replace(at,at+q.length(),replIn.getText().toString());
                    suppress[0]=false;highlight.run();showNotice("已替换当前处");return;
                }
                if(name.equals("下一个"))findIdx[0]=(findIdx[0]+1)%hits.size();
                else if(name.equals("上一个"))findIdx[0]=(findIdx[0]-1+hits.size())%hits.size();
                else findIdx[0]=0;
                int at=hits.get(findIdx[0]);
                ed.requestFocus();ed.setSelection(at,at+q.length());
                findCount.setText((findIdx[0]+1)+"/"+hits.size());
            });
            findBtns.addView(chip);
        }
        findPanel.addView(findBtns);
        root.addView(findPanel);
        // toolbar
        LinearLayout toolsWrap=this.ui.col(this);toolsWrap.setPadding(0,this.ui.dp(this,6.0f),0,this.ui.dp(this,6.0f));
        LinearLayout tools=this.ui.row(this);toolsWrap.addView(tools);
        final int[] toolCount={0};
        String[][] acts={{"查找替换","find"},{"格式化","format"},{"撤销","undo"},{"重做","redo"},{"复制","copy"},{"全选","all"},{"换行","wrap"},{"清空","clear"}};
        for(String[] a:acts){
            TextView chip=this.ui.chipView(this,a[0],false);
            chip.setOnClickListener(v->{
                String t=ed.getText().toString();
                switch(a[1]){
                    case "find": findPanel.setVisibility(findPanel.getVisibility()==0?8:0); if(findPanel.getVisibility()==0)findIn.requestFocus(); break;
                    case "format": {
                        String pretty=Query.prettyJson(t);
                        if(pretty==null)pretty=Query.prettyCss(t);
                        if(pretty==null)pretty=Query.prettyXml(t);
                        if(pretty==null)pretty=Query.prettyHtml(t);
                        if(pretty==null){showNotice("认不出 JSON/CSS/XML/HTML，没格式化");break;}
                        undoStack.push(t);redoStack.clear();suppress[0]=true;ed.setText(pretty);suppress[0]=false;highlight.run();showNotice("已格式化");break;}
                    case "undo": if(!undoStack.isEmpty()){redoStack.push(t);suppress[0]=true;ed.setText(undoStack.pop());suppress[0]=false;highlight.run();}else showNotice("没有可撤销的");break;
                    case "redo": if(!redoStack.isEmpty()){undoStack.push(t);suppress[0]=true;ed.setText(redoStack.pop());suppress[0]=false;highlight.run();}else showNotice("没有可重做的");break;
                    case "copy": copy("editor",t);showNotice("已复制 "+t.length()+" 字");break;
                    case "all": ed.requestFocus();ed.selectAll();break;
                    case "wrap": wrap[0]=!wrap[0];applyWrap.run();updateStatus.run();break;
                    case "clear": undoStack.push(t);redoStack.clear();suppress[0]=true;ed.setText("");suppress[0]=false;updateStatus.run();break;
                }
            });
            chip.setGravity(android.view.Gravity.CENTER);
            chip.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f));
            if(toolCount[0]==4){LinearLayout tools2=this.ui.row(this);tools2.setPadding(0,this.ui.dp(this,6.0f),0,0);toolsWrap.addView(tools2);tools=tools2;}
            toolCount[0]++;
            tools.addView(chip);
        }
        root.addView(toolsWrap);
        applyWrap.run();
        // snapshot before edits for undo (debounced via focus loss of typing bursts: push on first change)
        final String[] lastSnap={ed.getText().toString()};
        ed.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence c,int a,int b,int d){
                if(!suppress[0]&&!c.toString().equals(lastSnap[0])){
                    if(undoStack.isEmpty()||!undoStack.peek().equals(c.toString())){
                        undoStack.push(c.toString());if(undoStack.size()>50)undoStack.removeLast();redoStack.clear();
                    }
                    lastSnap[0]=c.toString();
                }
            }
            public void onTextChanged(CharSequence c,int a,int b,int d){}
            public void afterTextChanged(android.text.Editable e){}
        });
        LinearLayout btns=this.ui.row(this);btns.setPadding(0,this.ui.dp(this,8.0f),0,0);
        final android.app.AlertDialog[] dlg={null};
        Button cancel=this.ui.button(this,"取消",false);cancel.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f));
        cancel.setOnClickListener(v->{if(dlg[0]!=null)dlg[0].dismiss();});
        btns.addView(cancel);
        Space sp=new Space(this);sp.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this,12.0f),1));btns.addView(sp);
        Button save=this.ui.button(this,"保存",true);save.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f));
        save.setOnClickListener(v->{
            target.setText(ed.getText().toString());
            showNotice("已保存到规则（"+ed.getText().length()+" 字），点规则页保存生效");
            if(dlg[0]!=null)dlg[0].dismiss();
        });
        btns.addView(save);root.addView(btns);
        dlg[0]=dialogBuilder().setView(root).create();
        dlg[0].show();
        android.view.Window w=dlg[0].getWindow();
        if(w!=null){android.view.WindowManager.LayoutParams at=w.getAttributes();at.width=-1;at.height=-1;at.dimAmount=0f;w.setAttributes(at);
            w.addFlags(android.view.WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
            w.setStatusBarColor(this.ui.bg);w.setNavigationBarColor(this.ui.bg);
            w.getDecorView().setSystemUiVisibility(this.ui.dark?0:8208);
            w.setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(this.ui.bg));}
        highlight.run();updateStatus.run();
    }

    String viewText(View v) {
        if (v instanceof TextView) return String.valueOf(((TextView) v).getText());
        if (v instanceof android.view.ViewGroup) {
            android.view.ViewGroup g = (android.view.ViewGroup) v;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < g.getChildCount(); i++) sb.append(viewText(g.getChildAt(i)));
            return sb.toString();
        }
        return "";
    }

    static /* synthetic */ void lambda$ruleEditDialog$526(TextView textView, String[] strArr) {
        String str;
        StringBuilder append = new StringBuilder().append("阶段：");
        if (strArr[0].equals("request")) {
            str = "请求";
        } else {
            str = strArr[0].equals("response") ? "响应" : "双向";
        }
        textView.setText(append.append(str).append("").toString());
    }

    /* renamed from: lambda$ruleEditDialog$528$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m536lambda$ruleEditDialog$528$comyuezyucaptureMainActivity(final String[] strArr, final Runnable runnable, View view) {
        menuItems(new String[]{"请求阶段", "响应阶段", "双向"}, i -> lambda$ruleEditDialog$527(strArr, runnable, null, i));
    }

    static /* synthetic */ void lambda$ruleEditDialog$527(String[] strArr, Runnable runnable, DialogInterface dialogInterface, int i) {
        strArr[0] = i == 0 ? "request" : i == 1 ? "response" : "both";
        runnable.run();
    }

    static /* synthetic */ void lambda$ruleEditDialog$529(EditText editText, String[] strArr, EditText editText2, EditText editText3, EditText editText4, EditText editText5, View view) {
        editText.setText(strArr[1]);
        editText2.setText(strArr[2]);
        editText3.setText(strArr[3]);
        editText4.setText(strArr[4]);
        editText5.setText(strArr[5]);
    }

    /* renamed from: lambda$ruleEditDialog$530$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m537lambda$ruleEditDialog$530$comyuezyucaptureMainActivity(EditText editText, View view) {
        this.pendingMapFileInput = editText;
        Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
        intent.setType("*/*");
        startActivityForResult(intent, 21);
    }

    static /* synthetic */ void lambda$ruleEditDialog$531(TextView textView, String[] strArr) {
        String str;
        StringBuilder append = new StringBuilder().append("屏蔽方式：");
        if (strArr[0].equals("empty")) {
            str = "空响应 200";
        } else {
            str = strArr[0].equals("disconnect") ? "断开连接" : "403 Forbidden";
        }
        textView.setText(append.append(str).append("").toString());
    }

    /* renamed from: lambda$ruleEditDialog$533$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m538lambda$ruleEditDialog$533$comyuezyucaptureMainActivity(final String[] strArr, final Runnable runnable, View view) {
        menuItems(new String[]{"403 Forbidden", "空响应 200", "断开连接"}, i -> lambda$ruleEditDialog$532(strArr, runnable, null, i));
    }

    static /* synthetic */ void lambda$ruleEditDialog$532(String[] strArr, Runnable runnable, DialogInterface dialogInterface, int i) {
        strArr[0] = i == 0 ? "403" : i == 1 ? "empty" : "disconnect";
        runnable.run();
    }

    /* renamed from: lambda$ruleEditDialog$534$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m539lambda$ruleEditDialog$534$comyuezyucaptureMainActivity(String[] strArr, EditText editText, EditText editText2, EditText editText3, EditText editText4, EditText editText5, EditText editText6, EditText editText7, LinearLayout linearLayout, EditText editText8, TextView textView, TextView textView2, TextView textView3) {
        String[][] strArr2 = RULE_TYPES;
        int length = strArr2.length;
        int i = 0;
        while (true) {
            if (i >= length) {
                break;
            }
            String[] strArr3 = strArr2[i];
            if (strArr3[0].equals(strArr[0])) {
                editText.setHint(strArr3[2].isEmpty() ? "（无参数）" : strArr3[2]);
                editText2.setHint(strArr3[3].isEmpty() ? "（无参数）" : strArr3[3]);
                editText.setVisibility(strArr3[2].isEmpty() ? 8 : 0);
                editText2.setVisibility(strArr3[3].isEmpty() ? 8 : 0);
            }
            i++;
        }
        editText3.setVisibility((strArr[0].equals("delay") || strArr[0].equals("throttle")) ? 0 : 8);
        editText3.setHint(strArr[0].equals("throttle") ? "基础延迟毫秒（0-30000）" : "延迟毫秒（1-30000）");
        EditText[] editTextArr = {editText4, editText5, editText6, editText7};
        for (int i2 = 0; i2 < 4; i2++) {
            editTextArr[i2].setVisibility(strArr[0].equals("throttle") ? 0 : 8);
        }
        linearLayout.setVisibility(strArr[0].equals("throttle") ? 0 : 8);
        editText8.setVisibility(strArr[0].equals("mapLocal") ? 0 : 8);
        textView.setVisibility(strArr[0].equals("mapLocal") ? 0 : 8);
        textView2.setVisibility(strArr[0].equals("block") ? 0 : 8);
        textView3.setText("行为：" + ruleTypeName(strArr[0]) + "");
    }

    /* renamed from: lambda$ruleEditDialog$536$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m540lambda$ruleEditDialog$536$comyuezyucaptureMainActivity(final String[] strArr, final String[] strArr2, final Runnable runnable, final Runnable runnable2, View view) {
        int length = RULE_TYPES.length;
        String[] strArr3 = new String[length];
        for (int i = 0; i < length; i++) {
            strArr3[i] = RULE_TYPES[i][1];
        }
        menuItems(strArr3, i2 -> lambda$ruleEditDialog$535(strArr, strArr2, runnable, runnable2, null, i2));
    }

    static /* synthetic */ void lambda$ruleEditDialog$535(String[] strArr, String[] strArr2, Runnable runnable, Runnable runnable2, DialogInterface dialogInterface, int i) {
        strArr[0] = RULE_TYPES[i][0];
        strArr2[0] = Rules.stageOf(strArr[0]);
        runnable.run();
        runnable2.run();
    }

    /* renamed from: lambda$ruleEditDialog$537$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m541lambda$ruleEditDialog$537$comyuezyucaptureMainActivity(View view) {
        if (this.ruleEditTarget != null) this.ruleEditTarget.enabled = this.ruleEditOriginalEnabled;
        this.ruleEditTarget = null;
        renderPage("rules".equals(this.ruleEditOrigin) ? "rules" : "home");
    }

    /* renamed from: lambda$ruleEditDialog$538$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m542lambda$ruleEditDialog$538$comyuezyucaptureMainActivity(Rules.Rule rule, EditText editText, String[] strArr, EditText editText2, Switch r11, EditText editText3, EditText editText4, EditText editText5, String[] strArr2, EditText editText6, String[] strArr3, EditText editText7, EditText editText8, EditText editText9, EditText editText10, EditText editText11, EditText editText12, EditText editText13, EditText editText14, Switch r26, Switch r27, Rules.Rule rule2, boolean z, View view) {
        Rules.Rule copyRule = copyRule(rule);
        copyRule.name = editText.getText().toString().trim();
        copyRule.type = strArr[0];
        copyRule.match = editText2.getText().toString().trim();
        copyRule.regex = r11.isChecked();
        copyRule.methodMatch = editText3.getText().toString().trim().toUpperCase(Locale.ROOT);
        copyRule.hostMatch = editText4.getText().toString().trim();
        copyRule.group = editText5.getText().toString().trim();
        copyRule.stage = strArr2[0];
        try {
            copyRule.priority = Integer.parseInt(editText6.getText().toString().trim());
            copyRule.arg1 = strArr[0].equals("block") ? strArr3[0] : editText7.getText().toString();
            copyRule.arg2 = editText8.getText().toString();
            if (strArr[0].equals("delay") || strArr[0].equals("throttle")) {
                try {
                    copyRule.delayMs = Integer.parseInt(editText9.getText().toString().trim());
                } catch (Exception e) {
                    m574lambda$writeToUri$85$comyuezyucaptureMainActivity("延迟必须是毫秒整数");
                    return;
                }
            }
            if (strArr[0].equals("throttle")) {
                try {
                    copyRule.downKbps = parseIntOr0(editText10);
                    copyRule.upKbps = parseIntOr0(editText11);
                    copyRule.jitterMs = parseIntOr0(editText12);
                    copyRule.dropPercent = parseIntOr0(editText13);
                } catch (Exception e2) {
                    m574lambda$writeToUri$85$comyuezyucaptureMainActivity("弱网参数必须是整数");
                    return;
                }
            }
            copyRule.mapFile = editText14.getText().toString().trim();
            copyRule.breakpointReq = r26.isChecked();
            copyRule.breakpointResp = r27.isChecked();
            String validate = Rules.validate(copyRule);
            if (validate != null) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity(validate);
                return;
            }
            rule.name = copyRule.name;
            rule.type = copyRule.type;
            rule.match = copyRule.match;
            rule.regex = copyRule.regex;
            rule.arg1 = copyRule.arg1;
            rule.arg2 = copyRule.arg2;
            rule.group = copyRule.group;
            rule.methodMatch = copyRule.methodMatch;
            rule.hostMatch = copyRule.hostMatch;
            rule.stage = copyRule.stage;
            rule.priority = copyRule.priority;
            rule.delayMs = copyRule.delayMs;
            rule.mapFile = copyRule.mapFile;
            rule.downKbps = copyRule.downKbps;
            rule.upKbps = copyRule.upKbps;
            rule.jitterMs = copyRule.jitterMs;
            rule.dropPercent = copyRule.dropPercent;
            rule.breakpointReq = copyRule.breakpointReq;
            rule.breakpointResp = copyRule.breakpointResp;
            if (rule2 == null || z) {
                rule.id = System.currentTimeMillis();
                this.state.store.rules.rules.add(rule);
            }
            saveRules();
            this.ruleEditTarget = null;
            renderPage("rules".equals(this.ruleEditOrigin) ? "rules" : "home");
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("规则已保存，抓包时生效");
        } catch (Exception e3) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("优先级必须是整数");
        }
    }

    /* JADX INFO: Access modifiers changed from: package-private */
    /* renamed from: breakpointDialog, reason: merged with bridge method [inline-methods] */
    public void m449lambda$renderRules$512$comyuezyucaptureMainActivity(final Rules.Pending pending) {
        final EditText editText;
        EditText editText2;
        byte[] bArr;
        if (this.bpDialogShowing) {
            this.bpQueue.add(pending);
            return;
        }
        this.bpDialogShowing = true;
        final Record record = pending.record;
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 20.0f), 0);
        col.addView(this.ui.tv(this, pending.stage + "断点命中：" + record.method + " " + record.url + "\n超时 " + this.state.store.rules.breakpointTimeoutSec + " 秒自动放行", 13.0f, this.ui.sub, false));
        col.addView(space(8));
        final EditText input = this.ui.input(this, pending.stage.equals("请求") ? "方法（如 GET/POST）" : "状态码（如 200）", pending.stage.equals("请求") ? record.method : String.valueOf(record.statusCode));
        input.setSingleLine(true);
        col.addView(input);
        col.addView(space(8));
        if (pending.stage.equals("请求")) {
            EditText input2 = this.ui.input(this, "URL", record.url);
            input2.setSingleLine(true);
            col.addView(input2);
            col.addView(space(8));
            editText = input2;
        } else {
            editText = null;
        }
        final EditText input3 = this.ui.input(this, "头（每行 名: 值）", headersText(pending.currentHeaders != null ? pending.currentHeaders : pending.stage.equals("请求") ? record.reqHeaders : record.respHeaders));
        input3.setMinLines(4);
        input3.setGravity(48);
        col.addView(input3);
        col.addView(space(8));
        byte[] bArr2 = pending.currentBody != null ? pending.currentBody : pending.stage.equals("请求") ? record.reqBody : record.respBody;
        final boolean isBinary = isBinary(bArr2);
        EditText input4 = this.ui.input(this, isBinary ? "Body 为二进制（" + bArr2.length + " B），留空保持原样" : "Body", isBinary ? "" : new String(bArr2, StandardCharsets.UTF_8));
        input4.setMinLines(3);
        input4.setGravity(48);
        if (isBinary) {
            editText2 = input4;
            bArr = bArr2;
            col.addView(this.ui.tv(this, "原 Body 含二进制字节，留空原样放行；填写则以 UTF-8 整体替换。", 12.0f, this.ui.warnText, false));
        } else {
            editText2 = input4;
            bArr = bArr2;
        }
        col.addView(editText2);
        final AlertDialog create = dialogBuilder().setTitle("断点 · " + pending.stage).setView(scrollWrap(col)).setNegativeButton("中断", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda639
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m10lambda$breakpointDialog$539$comyuezyucaptureMainActivity(pending, dialogInterface, i);
            }
        }).setNeutralButton("原样放行", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda640
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m11lambda$breakpointDialog$540$comyuezyucaptureMainActivity(pending, dialogInterface, i);
            }
        }).setPositiveButton("修改后放行", (DialogInterface.OnClickListener) null).create();
        final EditText editText3 = editText2;
        final byte[] bArr3 = bArr;
        create.setOnShowListener(new DialogInterface.OnShowListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda641
            @Override // android.content.DialogInterface.OnShowListener
            public final void onShow(DialogInterface dialogInterface) {
                MainActivity.this.m13lambda$breakpointDialog$542$comyuezyucaptureMainActivity(create, pending, input, input3, editText3, isBinary, bArr3, editText, record, dialogInterface);
            }
        });
        create.setCancelable(false);
        create.setOnDismissListener(new DialogInterface.OnDismissListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda642
            @Override // android.content.DialogInterface.OnDismissListener
            public final void onDismiss(DialogInterface dialogInterface) {
                MainActivity.this.m14lambda$breakpointDialog$543$comyuezyucaptureMainActivity(dialogInterface);
            }
        });
        try {
            create.show();
            final Runnable[] runnableArr = new Runnable[1];
            runnableArr[0] = new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda643
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m15lambda$breakpointDialog$544$comyuezyucaptureMainActivity(create, pending, runnableArr);
                }
            };
            this.handler.postDelayed(runnableArr[0], 500L);
        } catch (Exception e) {
            this.bpDialogShowing = false;
            this.state.store.rules.decide(pending, "放行");
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("断点弹窗失败，已原样放行");
        }
    }

    /* renamed from: lambda$breakpointDialog$539$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m10lambda$breakpointDialog$539$comyuezyucaptureMainActivity(Rules.Pending pending, DialogInterface dialogInterface, int i) {
        this.state.store.rules.decide(pending, "中断");
    }

    /* renamed from: lambda$breakpointDialog$540$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m11lambda$breakpointDialog$540$comyuezyucaptureMainActivity(Rules.Pending pending, DialogInterface dialogInterface, int i) {
        this.state.store.rules.decide(pending, "放行");
    }

    /* renamed from: lambda$breakpointDialog$542$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m13lambda$breakpointDialog$542$comyuezyucaptureMainActivity(final AlertDialog alertDialog, final Rules.Pending pending, final EditText editText, final EditText editText2, final EditText editText3, final boolean z, final byte[] bArr, final EditText editText4, final Record record, DialogInterface dialogInterface) {
        alertDialog.getButton(-1).setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda52
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m12lambda$breakpointDialog$541$comyuezyucaptureMainActivity(pending, editText, editText2, editText3, z, bArr, editText4, record, alertDialog, view);
            }
        });
    }

    /* renamed from: lambda$breakpointDialog$541$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m12lambda$breakpointDialog$541$comyuezyucaptureMainActivity(Rules.Pending pending, EditText editText, EditText editText2, EditText editText3, boolean z, byte[] bArr, EditText editText4, Record record, AlertDialog alertDialog, View view) {
        int i = -1;
        if (!pending.stage.equals("请求")) {
            try {
                i = Integer.parseInt(editText.getText().toString().trim());
            } catch (Exception e) {
            }
            if (i < 100 || i > 599) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("状态码需在 100-599");
                return;
            }
        }
        pending.editedHeaders = parseHeaders(editText2.getText().toString());
        String obj = editText3.getText().toString();
        if (!z || !obj.isEmpty()) {
            bArr = obj.getBytes(StandardCharsets.UTF_8);
        }
        pending.editedBody = bArr;
        if (pending.stage.equals("请求")) {
            String validateMethodUrl = validateMethodUrl(editText.getText().toString().trim(), editText4 != null ? editText4.getText().toString().trim() : record.url);
            if (validateMethodUrl != null) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity(validateMethodUrl);
                return;
            } else {
                pending.editedMethod = editText.getText().toString().trim().toUpperCase(Locale.ROOT);
                if (editText4 != null) {
                    pending.editedUrl = editText4.getText().toString().trim();
                }
            }
        } else {
            pending.editedStatus = i;
        }
        int countBadHeaderLines = countBadHeaderLines(editText2.getText().toString());
        if (countBadHeaderLines > 0) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("有 " + countBadHeaderLines + " 行头格式无效已忽略（需 名: 值）");
        }
        this.state.store.rules.decide(pending, "放行");
        alertDialog.dismiss();
    }

    /* renamed from: lambda$breakpointDialog$543$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m14lambda$breakpointDialog$543$comyuezyucaptureMainActivity(DialogInterface dialogInterface) {
        this.bpDialogShowing = false;
        while (true) {
            Rules.Pending poll = this.bpQueue.poll();
            if (poll != null) {
                if (!poll.decided.get() && System.currentTimeMillis() <= poll.deadlineAt) {
                    m449lambda$renderRules$512$comyuezyucaptureMainActivity(poll);
                    return;
                }
            } else {
                return;
            }
        }
    }

    /* renamed from: lambda$breakpointDialog$544$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m15lambda$breakpointDialog$544$comyuezyucaptureMainActivity(AlertDialog alertDialog, Rules.Pending pending, Runnable[] runnableArr) {
        if (isDestroyed()) {
            try {
                alertDialog.dismiss();
                return;
            } catch (Exception e) {
                return;
            }
        }
        if (alertDialog.isShowing()) {
            boolean z = false;
            if (pending.decided.get() || System.currentTimeMillis() > pending.deadlineAt) {
                if (System.currentTimeMillis() > pending.deadlineAt && !pending.decided.get()) {
                    z = true;
                }
                alertDialog.dismiss();
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity(z ? "断点已超时自动放行" : "断点已处理");
                return;
            }
            this.handler.postDelayed(runnableArr[0], 500L);
        }
    }

    String lanIp() {
        int i;
        String str = null;
        try {
            Enumeration<NetworkInterface> networkInterfaces = NetworkInterface.getNetworkInterfaces();
            int i2 = -1;
            while (networkInterfaces.hasMoreElements()) {
                NetworkInterface nextElement = networkInterfaces.nextElement();
                if (nextElement.isUp() && !nextElement.isLoopback()) {
                    String lowerCase = nextElement.getName() == null ? "" : nextElement.getName().toLowerCase(Locale.ROOT);
                    if (!lowerCase.startsWith("tun") && !lowerCase.startsWith("ppp") && !lowerCase.startsWith("wg") && !lowerCase.contains("vpn")) {
                        Enumeration<InetAddress> inetAddresses = nextElement.getInetAddresses();
                        while (inetAddresses.hasMoreElements()) {
                            InetAddress nextElement2 = inetAddresses.nextElement();
                            if (nextElement2 instanceof Inet4Address) {
                                if (lowerCase.startsWith("wlan")) {
                                    i = 4;
                                } else if (lowerCase.startsWith("eth")) {
                                    i = 3;
                                } else {
                                    if (!lowerCase.startsWith("rmnet") && !lowerCase.startsWith("ccmni")) {
                                        i = 0;
                                    }
                                    i = 1;
                                }
                                if (nextElement2.isSiteLocalAddress()) {
                                    i += 2;
                                }
                                if (i > i2) {
                                    str = nextElement2.getHostAddress();
                                    i2 = i;
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
        }
        return str == null ? "未知" : str;
    }

    int effectiveProxyPort() {
        return (!this.state.capturing || this.state.proxy.boundPort <= 0) ? this.state.store.settings.proxyPort : this.state.proxy.boundPort;
    }
    String proxyPortLabel() {
        int e = effectiveProxyPort();
        return e != this.state.store.settings.proxyPort ? e + "（设置" + this.state.store.settings.proxyPort + "待重启）" : String.valueOf(e);
    }
    void renderUpstream() {
        LinearLayout pageScaffold = pageScaffold("二级代理", "");
        final Store.Settings settings = this.state.store.settings;
        this.scaffoldBar.addView(iconBtn("plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda613
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m524lambda$renderUpstream$570$comyuezyucaptureMainActivity();
            }
        }));
        Switch r0 = topSwitch(settings.upstreamOn);
        r0.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda614
            @Override // android.widget.CompoundButton.OnCheckedChangeListener
            public final void onCheckedChanged(CompoundButton compoundButton, boolean z) {
                MainActivity.this.m525lambda$renderUpstream$571$comyuezyucaptureMainActivity(settings, compoundButton, z);
            }
        });
        this.scaffoldBar.addView(r0);
        if (!this.upstreamFormOpen && settings.upstreamHost.trim().isEmpty()) {
            TextView tv = this.ui.tv(this, "", 14.0f, this.ui.sub, false);
            tv.setGravity(17);
            tv.setPadding(0, this.ui.dp(this, 120.0f), 0, 0);
            pageScaffold.addView(tv);
            renderReverseSection(pageScaffold, settings);
            return;
        }
        if (!this.upstreamFormOpen) {
            pageScaffold.addView(this.ui.menuRow(this, "remote", settings.upstreamType + "  " + settings.upstreamHost + ":" + settings.upstreamPort, settings.upstreamOn ? "已开启" : "未开启", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda615
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m526lambda$renderUpstream$572$comyuezyucaptureMainActivity();
                }
            }));
            renderReverseSection(pageScaffold, settings);
            return;
        }
        pageScaffold.addView(this.ui.menuRow(this, "remote", "类型", settings.upstreamType, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda616
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m528lambda$renderUpstream$574$comyuezyucaptureMainActivity(settings);
            }
        }));
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), 0);
        final EditText input = this.ui.input(this, "上游主机（如 192.168.1.10）", this.upstreamHostDraft != null ? this.upstreamHostDraft : settings.upstreamHost);
        final EditText input2 = this.ui.input(this, "上游端口", this.upstreamPortDraft != null ? this.upstreamPortDraft : String.valueOf(settings.upstreamPort));
        input.addTextChangedListener(draftWatcher(new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda617
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m529lambda$renderUpstream$575$comyuezyucaptureMainActivity((String) obj);
            }
        }));
        input2.addTextChangedListener(draftWatcher(new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda618
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m530lambda$renderUpstream$576$comyuezyucaptureMainActivity((String) obj);
            }
        }));
        input2.setInputType(2);
        final EditText input3 = this.ui.input(this, "用户名（无认证留空）", settings.upstreamUser);
        final EditText input4 = this.ui.input(this, "密码（加密保存）", settings.upstreamPass);
        input4.setInputType(129);
        col.addView(input);
        col.addView(space(8));
        col.addView(input2);
        col.addView(space(8));
        col.addView(input3);
        col.addView(space(8));
        col.addView(input4);
        col.addView(space(10));
        Button button = this.ui.button(this, "保存", true);
        button.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda619
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m531lambda$renderUpstream$577$comyuezyucaptureMainActivity(input, input2, settings, input3, input4, view);
            }
        });
        col.addView(button);
        pageScaffold.addView(col);
        TextView tv2 = this.ui.tv(this, "说明：二级代理只转发已解密/直通后的出站连接；上游不可达时请求会失败并在列表标注原因。", 12.5f, this.ui.sub, false);
        tv2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), 0);
        pageScaffold.addView(tv2);
        renderReverseSection(pageScaffold, settings);
    }

    /* renamed from: lambda$renderUpstream$570$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m524lambda$renderUpstream$570$comyuezyucaptureMainActivity() {
        this.upstreamFormOpen = true;
        renderUpstream();
    }

    /* renamed from: lambda$renderUpstream$571$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m525lambda$renderUpstream$571$comyuezyucaptureMainActivity(Store.Settings settings, CompoundButton compoundButton, boolean z) {
        settings.upstreamOn = z;
        this.state.saveSettings();
        if (z && settings.upstreamHost.trim().isEmpty()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已开启但未配置上游主机，点 + 填写后才转发");
        }
    }

    /* renamed from: lambda$renderUpstream$572$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m526lambda$renderUpstream$572$comyuezyucaptureMainActivity() {
        this.upstreamFormOpen = true;
        renderUpstream();
    }

    /* renamed from: lambda$renderUpstream$574$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m528lambda$renderUpstream$574$comyuezyucaptureMainActivity(final Store.Settings settings) {
        final String[] strArr = {"SOCKS5", "HTTP CONNECT"};
        dialogBuilder().setTitle("二级代理类型").setSingleChoiceItems(strArr, Arrays.asList(strArr).indexOf(settings.upstreamType), new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda240
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m527lambda$renderUpstream$573$comyuezyucaptureMainActivity(settings, strArr, dialogInterface, i);
            }
        }).show();
    }

    /* renamed from: lambda$renderUpstream$573$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m527lambda$renderUpstream$573$comyuezyucaptureMainActivity(Store.Settings settings, String[] strArr, DialogInterface dialogInterface, int i) {
        settings.upstreamType = strArr[i];
        this.state.saveSettings();
        dialogInterface.dismiss();
        renderUpstream();
    }

    /* renamed from: lambda$renderUpstream$575$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m529lambda$renderUpstream$575$comyuezyucaptureMainActivity(String str) {
        this.upstreamHostDraft = str;
    }

    /* renamed from: lambda$renderUpstream$576$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m530lambda$renderUpstream$576$comyuezyucaptureMainActivity(String str) {
        this.upstreamPortDraft = str;
    }

    /* renamed from: lambda$renderUpstream$577$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m531lambda$renderUpstream$577$comyuezyucaptureMainActivity(EditText editText, EditText editText2, Store.Settings settings, EditText editText3, EditText editText4, View view) {
        String trim = editText.getText().toString().trim();
        try {
            int parseInt = Integer.parseInt(editText2.getText().toString().trim());
            if (parseInt < 1 || parseInt > 65535) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("上游端口需在 1-65535");
                return;
            }
            if (settings.upstreamOn && trim.isEmpty()) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已开启二级代理，上游主机不能为空");
                return;
            }
            settings.upstreamHost = trim;
            settings.upstreamPort = parseInt;
            settings.upstreamUser = editText3.getText().toString().trim();
            settings.upstreamPass = editText4.getText().toString();
            this.upstreamHostDraft = null;
            this.upstreamPortDraft = null;
            this.state.saveSettings();
            this.upstreamFormOpen = false;
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存，新的连接生效");
            renderUpstream();
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("上游端口必须是数字");
        }
    }

    void renderReverseSection(LinearLayout linearLayout, final Store.Settings settings) {
        linearLayout.addView(this.ui.sectionTitle(this, "反向代理"));
        linearLayout.addView(switchRow("反向代理监听", settings.reverseOn, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda568
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m440lambda$renderReverseSection$578$comyuezyucaptureMainActivity(settings, (Boolean) obj);
            }
        }));
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), 0);
        col.addView(this.ui.tv(this, "每行一条：监听端口>目标URL，如 18081>http://127.0.0.1:8080/api\n访问本机 18081 的请求会转发到目标并记入抓包列表。", 12.5f, this.ui.sub, false));
        final EditText input = this.ui.input(this, "18081>http://127.0.0.1:8080", this.reverseRulesDraft != null ? this.reverseRulesDraft : settings.reverseRules);
        input.addTextChangedListener(draftWatcher(new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda569
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m441lambda$renderReverseSection$579$comyuezyucaptureMainActivity((String) obj);
            }
        }));
        input.setMinLines(2);
        input.setGravity(48);
        col.addView(input);
        col.addView(space(10));
        Button button = this.ui.button(this, "保存反向代理", true);
        button.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda570
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m442lambda$renderReverseSection$580$comyuezyucaptureMainActivity(settings, input, view);
            }
        });
        col.addView(button);
        if (!this.state.proxy.reverseStatus.isEmpty()) {
            TextView tv = this.ui.tv(this, this.state.proxy.reverseStatus, 12.5f, this.ui.sub, false);
            tv.setPadding(0, this.ui.dp(this, 10.0f), 0, 0);
            col.addView(tv);
        }
        linearLayout.addView(col);
    }

    /* renamed from: lambda$renderReverseSection$578$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m440lambda$renderReverseSection$578$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.reverseOn = bool.booleanValue();
        this.state.saveSettings();
        if (this.state.proxy.running) {
            this.state.proxy.startReverse();
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(bool.booleanValue() ? "反向代理已开启（抓包运行时监听）" : "反向代理已关闭");
        renderUpstream();
    }

    /* renamed from: lambda$renderReverseSection$579$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m441lambda$renderReverseSection$579$comyuezyucaptureMainActivity(String str) {
        this.reverseRulesDraft = str;
    }

    /* renamed from: lambda$renderReverseSection$580$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m442lambda$renderReverseSection$580$comyuezyucaptureMainActivity(Store.Settings settings, EditText editText, View view) {
        settings.reverseRules = editText.getText().toString().trim();
        this.reverseRulesDraft = null;
        this.state.saveSettings();
        if (this.state.proxy.running) {
            this.state.proxy.startReverse();
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(this.state.proxy.running ? "已保存并重启监听" : "已保存，开始抓包后监听");
        renderUpstream();
    }

    void renderAccess() {
        LinearLayout pageScaffold = pageScaffold("访问控制", "");
        final Store.Settings settings = this.state.store.settings;
        this.scaffoldBar.addView(iconBtn("plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda108
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m193lambda$renderAccess$581$comyuezyucaptureMainActivity();
            }
        }));
        Switch r2 = topSwitch(settings.accessOn);
        r2.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda109
            @Override // android.widget.CompoundButton.OnCheckedChangeListener
            public final void onCheckedChanged(CompoundButton compoundButton, boolean z) {
                MainActivity.this.m194lambda$renderAccess$582$comyuezyucaptureMainActivity(settings, compoundButton, z);
            }
        });
        this.scaffoldBar.addView(r2);
        if (!this.accessFormOpen && settings.accessAllow.trim().isEmpty() && settings.accessToken.trim().isEmpty()) {
            TextView tv = this.ui.tv(this, "", 14.0f, this.ui.sub, false);
            tv.setGravity(17);
            tv.setPadding(0, this.ui.dp(this, 264.0f), 0, 0);
            pageScaffold.addView(tv);
            return;
        }
        if (!this.accessFormOpen) {
            if (!settings.accessAllow.trim().isEmpty()) {
                pageScaffold.addView(this.ui.menuRow(this, "access", "允许 IP", settings.accessAllow, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda110
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m195lambda$renderAccess$583$comyuezyucaptureMainActivity();
                    }
                }));
            }
            if (!settings.accessToken.trim().isEmpty()) {
                pageScaffold.addView(this.ui.menuRow(this, "key", "代理令牌", "已设置", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda111
                    @Override // java.lang.Runnable
                    public final void run() {
                        MainActivity.this.m196lambda$renderAccess$584$comyuezyucaptureMainActivity();
                    }
                }));
                return;
            }
            return;
        }
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), 0);
        col.addView(this.ui.tv(this, "允许的客户端 IP（逗号分隔，空=不限制 IP）", 12.5f, this.ui.sub, false));
        final EditText input = this.ui.input(this, "如 192.168.1.20, 192.168.1.21", settings.accessAllow);
        input.setSingleLine(true);
        col.addView(input);
        col.addView(space(10));
        col.addView(this.ui.tv(this, "代理令牌（HTTP Proxy-Authorization / SOCKS5 密码，空=不校验）", 12.5f, this.ui.sub, false));
        final EditText input2 = this.ui.input(this, "令牌", settings.accessToken);
        col.addView(input2);
        col.addView(space(10));
        Button button = this.ui.button(this, "保存", true);
        button.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda112
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m197lambda$renderAccess$585$comyuezyucaptureMainActivity(input, settings, input2, view);
            }
        });
        col.addView(button);
        pageScaffold.addView(col);
        TextView tv2 = this.ui.tv(this, "本机（127.0.0.1）永远允许。局域网代理模式下建议开启并只填自己的电脑 IP，避免被同网段他人滥用。", 12.5f, this.ui.sub, false);
        tv2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), 0);
        pageScaffold.addView(tv2);
    }

    /* renamed from: lambda$renderAccess$581$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m193lambda$renderAccess$581$comyuezyucaptureMainActivity() {
        this.accessFormOpen = true;
        renderAccess();
    }

    /* renamed from: lambda$renderAccess$582$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m194lambda$renderAccess$582$comyuezyucaptureMainActivity(Store.Settings settings, CompoundButton compoundButton, boolean z) {
        settings.accessOn = z;
        this.state.saveSettings();
        if (z && settings.accessAllow.trim().isEmpty() && settings.accessToken.trim().isEmpty()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已开启但 IP 名单与令牌都空，当前不限制任何客户端");
        }
    }

    /* renamed from: lambda$renderAccess$583$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m195lambda$renderAccess$583$comyuezyucaptureMainActivity() {
        this.accessFormOpen = true;
        renderAccess();
    }

    /* renamed from: lambda$renderAccess$584$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m196lambda$renderAccess$584$comyuezyucaptureMainActivity() {
        this.accessFormOpen = true;
        renderAccess();
    }

    /* renamed from: lambda$renderAccess$585$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m197lambda$renderAccess$585$comyuezyucaptureMainActivity(EditText editText, Store.Settings settings, EditText editText2, View view) {
        String trim = editText.getText().toString().trim();
        for (String str : trim.split("[,;，；\\s]+")) {
            if (!str.isEmpty()) {
                boolean matches = str.matches("\\d{1,3}(\\.\\d{1,3}){3}");
                if (matches) {
                    for (String str2 : str.split("\\.")) {
                        if (Integer.parseInt(str2) > 255) {
                            matches = false;
                        }
                    }
                }
                if (!matches && !str.contains(":")) {
                    m574lambda$writeToUri$85$comyuezyucaptureMainActivity("IP 格式不对：" + str + "（填如 192.168.1.20）");
                    return;
                }
            }
        }
        settings.accessAllow = trim;
        settings.accessToken = editText2.getText().toString().trim();
        this.state.saveSettings();
        this.accessFormOpen = false;
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存");
        renderAccess();
    }

    void renderReport() {
        String str;
        LinearLayout pageScaffold = pageScaffold("报告服务器", "");
        final Store.Settings settings = this.state.store.settings;
        this.scaffoldBar.addView(iconBtn("plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda201
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m433lambda$renderReport$586$comyuezyucaptureMainActivity();
            }
        }));
        Switch r2 = topSwitch(settings.reportOn);
        r2.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda202
            @Override // android.widget.CompoundButton.OnCheckedChangeListener
            public final void onCheckedChanged(CompoundButton compoundButton, boolean z) {
                MainActivity.this.m434lambda$renderReport$587$comyuezyucaptureMainActivity(settings, compoundButton, z);
            }
        });
        this.scaffoldBar.addView(r2);
        if (!this.reportFormOpen && settings.reportUrl.trim().isEmpty()) {
            TextView tv = this.ui.tv(this, "配置服务器接收HTTP Archive格式的报告", 14.0f, this.ui.sub, false);
            tv.setGravity(17);
            tv.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 264.0f), this.ui.dp(this, 16.0f), 0);
            pageScaffold.addView(tv);
            return;
        }
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 16.0f), 0);
        final EditText input = this.ui.input(this, "上报地址 https://your-server/upload", settings.reportUrl);
        input.setSingleLine(true);
        col.addView(input);
        col.addView(space(10));
        Button button = this.ui.button(this, "保存", false);
        button.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda203
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m435lambda$renderReport$588$comyuezyucaptureMainActivity(input, settings, view);
            }
        });
        col.addView(button);
        col.addView(space(8));
        Button button2 = this.ui.button(this, settings.maskData ? "立即上报当前记录（HAR，敏感头与 URL 敏感参数打码）" : "立即上报当前记录（HAR，数据脱敏已关、未打码）", true);
        button2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda204
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m439lambda$renderReport$592$comyuezyucaptureMainActivity(input, settings, view);
            }
        });
        col.addView(button2);
        pageScaffold.addView(col);
        Ui ui = this.ui;
        if (settings.maskData) {
            str = "默认关闭，不会自动上报。点上方按钮才发送当前记录，Authorization/Cookie/Set-Cookie/Token 类头与 URL 敏感参数已打码。";
        } else {
            str = "默认关闭，不会自动上报。点上方按钮才发送当前记录；数据脱敏已关，敏感头与 URL 参数将原样发送，请确认接收服务器可信。";
        }
        TextView tv2 = ui.tv(this, str, 12.5f, this.ui.sub, false);
        tv2.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), 0);
        pageScaffold.addView(tv2);
    }

    /* renamed from: lambda$renderReport$586$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m433lambda$renderReport$586$comyuezyucaptureMainActivity() {
        this.reportFormOpen = true;
        renderReport();
    }

    /* renamed from: lambda$renderReport$587$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m434lambda$renderReport$587$comyuezyucaptureMainActivity(Store.Settings settings, CompoundButton compoundButton, boolean z) {
        settings.reportOn = z;
        this.state.saveSettings();
        if (z && settings.reportUrl.trim().isEmpty()) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已开启但未填上报地址，填写并保存后才能上报");
        }
    }

    /* renamed from: lambda$renderReport$588$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m435lambda$renderReport$588$comyuezyucaptureMainActivity(EditText editText, Store.Settings settings, View view) {
        String trim = editText.getText().toString().trim();
        if (!trim.isEmpty()) {
            try {
                URL url = new URL(trim);
                if (!url.getProtocol().equals("http") && !url.getProtocol().equals("https")) {
                    throw new Exception("protocol");
                }
            } catch (Exception e) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("上报地址需为有效的 http/https URL");
                return;
            }
        }
        settings.reportUrl = trim;
        this.state.saveSettings();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存");
    }

    /* renamed from: lambda$renderReport$592$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m439lambda$renderReport$592$comyuezyucaptureMainActivity(EditText editText, Store.Settings settings, View view) {
        final String trim = editText.getText().toString().trim();
        if (!settings.reportOn) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("先开启右上角报告服务器开关");
            return;
        }
        try {
            URL url = new URL(trim);
            if (!url.getProtocol().equals("http") && !url.getProtocol().equals("https")) {
                throw new Exception("protocol");
            }
            settings.reportUrl = trim;
            this.state.saveSettings();
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在上报…");
            new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda511
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m438lambda$renderReport$591$comyuezyucaptureMainActivity(trim);
                }
            }).start();
        } catch (Exception e) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("上报地址需为有效的 http/https URL");
        }
    }

    /* renamed from: lambda$renderReport$591$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m438lambda$renderReport$591$comyuezyucaptureMainActivity(String str) {
        try {
            HttpURLConnection httpURLConnection = (HttpURLConnection) new URL(str).openConnection();
            httpURLConnection.setRequestMethod("POST");
            httpURLConnection.setInstanceFollowRedirects(false);
            httpURLConnection.setDoOutput(true);
            httpURLConnection.setRequestProperty("Content-Type", "application/json");
            httpURLConnection.setConnectTimeout(10000);
            httpURLConnection.setReadTimeout(15000);
            httpURLConnection.setChunkedStreamingMode(PKIFailureInfo.certRevoked);
            OutputStream outputStream = httpURLConnection.getOutputStream();
            try {
                BufferedWriter bufferedWriter = new BufferedWriter(new OutputStreamWriter(outputStream, StandardCharsets.UTF_8));
                try {
                    Export.writeHar(bufferedWriter, new ArrayList(this.state.store.records), this.state.store.settings.maskData);
                    bufferedWriter.close();
                    if (outputStream != null) {
                        outputStream.close();
                    }
                    final int responseCode = httpURLConnection.getResponseCode();
                    postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda629
                        @Override // java.lang.Runnable
                        public final void run() {
                            MainActivity.this.m436lambda$renderReport$589$comyuezyucaptureMainActivity(responseCode);
                        }
                    });
                } finally {
                }
            } finally {
            }
        } catch (Exception e) {
            postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda630
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m437lambda$renderReport$590$comyuezyucaptureMainActivity(e);
                }
            });
        }
    }

    /* renamed from: lambda$renderReport$589$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m436lambda$renderReport$589$comyuezyucaptureMainActivity(int i) {
        StringBuilder sb;
        String str;
        if (i < 200 || i >= 300) {
            sb = new StringBuilder();
            str = "上报失败，服务器返回 ";
        } else {
            sb = new StringBuilder();
            str = "上报完成，服务器返回 ";
        }
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(sb.append(str).append(i).toString());
    }

    /* renamed from: lambda$renderReport$590$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m437lambda$renderReport$590$comyuezyucaptureMainActivity(Exception exc) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("上报失败：" + errText(exc));
    }

    void compareDialog() {
        final List<Store.SessionInfo> listSessions = this.state.store.listSessions(this.state.historyDir);
        if (listSessions.size() < 1) {
            dialogBuilder().setTitle("会话对比").setMessage("至少需要一个历史会话（与当前记录对比）。也可以导入 HAR 文件查看。").setNeutralButton("导入HAR", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda575
                @Override // android.content.DialogInterface.OnClickListener
                public final void onClick(DialogInterface dialogInterface, int i) {
                    MainActivity.this.m27lambda$compareDialog$593$comyuezyucaptureMainActivity(dialogInterface, i);
                }
            }).setNegativeButton("关闭", (DialogInterface.OnClickListener) null).show();
            return;
        }
        String[] strArr = new String[listSessions.size() + 1];
        for (int i = 0; i < listSessions.size(); i++) {
            strArr[i] = fmtTime(listSessions.get(i).id) + "（" + listSessions.get(i).count + " 条）";
        }
        strArr[listSessions.size()] = "导入HAR对比";
        menuItems(strArr, i2 -> {
            if (i2 < listSessions.size()) m31lambda$compareDialog$597$comyuezyucaptureMainActivity(listSessions, null, i2);
            else m32lambda$compareDialog$598$comyuezyucaptureMainActivity(null, i2);
        });
    }

    /* renamed from: lambda$compareDialog$593$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m27lambda$compareDialog$593$comyuezyucaptureMainActivity(DialogInterface dialogInterface, int i) {
        Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
        intent.setType("*/*");
        startActivityForResult(intent, 15);
    }

    /* renamed from: lambda$compareDialog$597$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m31lambda$compareDialog$597$comyuezyucaptureMainActivity(List list, DialogInterface dialogInterface, int i) {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("正在对比…");
        final long j = ((Store.SessionInfo) list.get(i)).id;
        ArrayList arrayList = new ArrayList(this.state.store.records);
        new Thread(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda51
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m30lambda$compareDialog$596$comyuezyucaptureMainActivity(j, arrayList);
            }
        }).start();
    }

    /* renamed from: lambda$compareDialog$596$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m30lambda$compareDialog$596$comyuezyucaptureMainActivity(long j, List list) {
        final String compare = HarImport.compare(this.state.store.loadSession(this.state.historyDir, j), list);
        postAlive(new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda364
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m29lambda$compareDialog$595$comyuezyucaptureMainActivity(compare);
            }
        });
    }

    /* renamed from: lambda$compareDialog$595$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m29lambda$compareDialog$595$comyuezyucaptureMainActivity(final String str) {
        dialogBuilder().setTitle("会话对比（A=历史 B=当前）").setMessage(str).setPositiveButton("复制", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda78
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m28lambda$compareDialog$594$comyuezyucaptureMainActivity(str, dialogInterface, i);
            }
        }).setNegativeButton("关闭", (DialogInterface.OnClickListener) null).show();
    }

    /* renamed from: lambda$compareDialog$594$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m28lambda$compareDialog$594$comyuezyucaptureMainActivity(String str, DialogInterface dialogInterface, int i) {
        copy("compare", str);
    }

    /* renamed from: lambda$compareDialog$598$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m32lambda$compareDialog$598$comyuezyucaptureMainActivity(DialogInterface dialogInterface, int i) {
        Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
        intent.setType("*/*");
        startActivityForResult(intent, 15);
    }

    /* JADX INFO: Access modifiers changed from: package-private */
    /* renamed from: genMcpToken, reason: merged with bridge method [inline-methods] */
    public void m425lambda$renderMcp$603$comyuezyucaptureMainActivity(Store.Settings settings) {
        byte[] bArr = new byte[18];
        new SecureRandom().nextBytes(bArr);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 18; i++) {
            sb.append(String.format(Locale.ROOT, "%02x", Byte.valueOf(bArr[i])));
        }
        settings.mcpToken = sb.toString();
        this.state.saveSettings();
        copy("mcp-token", settings.mcpToken);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已生成并复制令牌，请求头 Authorization: Bearer <令牌>" + (this.state.mcpServer.running ? "，重启 MCP 服务后生效" : ""));
        renderMcp();
    }

    void renderMcp() {
        LinearLayout pageScaffold = pageScaffold("MCP服务", "");
        final Store.Settings settings = this.state.store.settings;
        boolean z = this.state.mcpServer.running;
        final String lanIp = lanIp();
        String str = settings.mcpHttps ? "https" : "http";
        this.scaffoldBar.addView(iconBtn("link", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda489
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m421lambda$renderMcp$599$comyuezyucaptureMainActivity(str);
            }
        }));
        this.scaffoldBar.addView(iconBtn("help", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda490
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m422lambda$renderMcp$600$comyuezyucaptureMainActivity();
            }
        }));
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 4.0f));
        TextView tv = this.ui.tv(this, "把下方地址填到 AI 助手的 MCP 配置里，即可让它看记录、改规则、控制抓包。点地址可复制。", 13.0f, this.ui.sub, false);
        tv.setGravity(3);
        tv.setLineSpacing(this.ui.dp(this, 4.0f), 1.0f);
        col.addView(tv);
        col.addView(space(16));
        col.addView(this.ui.tv(this, "本机地址：", 15.0f, this.ui.sub, false));
        col.addView(space(8));
        TextView tv2 = this.ui.tv(this, str + "://127.0.0.1:18765/mcp" + (settings.mcpToken.isEmpty() ? "" : "?token=" + settings.mcpToken), 15.0f, this.ui.sub, false);
        tv2.setBackground(this.ui.round(this, 0, this.ui.line, 4.0f));
        tv2.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f));
        tv2.setClickable(true);
        tv2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda491
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m423lambda$renderMcp$601$comyuezyucaptureMainActivity(str, view);
            }
        });
        col.addView(tv2);
        col.addView(space(14));
        col.addView(this.ui.tv(this, "局域网地址：", 15.0f, this.ui.sub, false));
        col.addView(space(8));
        String str2 = str + "://" + lanIp + ":18765/mcp" + (settings.mcpToken.isEmpty() ? "" : "?token=" + settings.mcpToken);
        TextView tv3 = this.ui.tv(this, str2, 15.0f, this.ui.sub, false);
        tv3.setSingleLine(true);
        tv3.setEllipsize(TextUtils.TruncateAt.END);
        tv3.setBackground(this.ui.round(this, 0, this.ui.line, 4.0f));
        tv3.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f));
        tv3.setClickable(true);
        tv3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda492
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m424lambda$renderMcp$602$comyuezyucaptureMainActivity(str2, view);
            }
        });
        col.addView(tv3);
        col.addView(space(16));
        LinearLayout row = this.ui.row(this);
        TextView tv4 = this.ui.tv(this, "MCP令牌", 15.0f, this.ui.accent, true);
        tv4.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv4);
        TextView tv5 = this.ui.tv(this, "生成令牌", 14.0f, this.ui.accent, false);
        tv5.setClickable(true);
        tv5.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda493
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m426lambda$renderMcp$604$comyuezyucaptureMainActivity(settings, view);
            }
        });
        row.addView(tv5);
        col.addView(row);
        col.addView(space(6));
        TextView tv6 = this.ui.tv(this, "写工具需令牌。令牌明文存入配置时不要提交到版本控制。", 13.5f, this.ui.sub, false);
        tv6.setLineSpacing(0.0f, 1.35f);
        col.addView(tv6);
        col.addView(space(8));
        TextView tv7 = this.ui.tv(this, "\"Authorization\": \"Bearer 您的令牌\"", 15.0f, this.ui.sub, false);
        tv7.setBackground(this.ui.round(this, 0, this.ui.line, 4.0f));
        tv7.setPadding(this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 12.0f));
        col.addView(tv7);
        col.addView(space(14));
        int disN=0; for(String d:(settings.mcpDisabledTools==null?"":settings.mcpDisabledTools).split(",")) if(!d.trim().isEmpty()) disN++;
        TextView tv8 = this.ui.tv(this, "状态：" + (z ? "运行中" : "未开启") + "。" + (disN==0?"全部 22 个工具可用":"已禁用 "+disN+" 个工具，其余可用") + "（写工具需令牌）。", 13.5f, this.ui.sub, false);
        tv8.setLineSpacing(0.0f, 1.35f);
        col.addView(tv8);
        col.addView(space(14));
        col.addView(this.ui.tv(this, "URL可选参数：", 15.0f, this.ui.sub, false));
        col.addView(space(6));
        TextView tv9 = this.ui.tv(this, "?token=您的令牌（不方便设置请求头时可用，仍建议优先用 Authorization）", 13.5f, this.ui.sub, false);
        tv9.setLineSpacing(0.0f, 1.35f);
        col.addView(tv9);
        pageScaffold.addView(switchRow2("MCP服务开关", z?"运行中 · 18765 端口，关掉立即停":"关掉时其他软件连不上，打开立即监听 18765", z, v->{ if(v!=this.state.mcpServer.running) m432lambda$renderMcp$610$comyuezyucaptureMainActivity(settings,str,lanIp,null); }));
        pageScaffold.addView(col);
        pageScaffold.addView(switchRow("局域网监听（重启 MCP 生效，必须设令牌）", settings.mcpLan, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda494
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m427lambda$renderMcp$605$comyuezyucaptureMainActivity(settings, (Boolean) obj);
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "key", "访问令牌（Bearer）", settings.mcpToken.isEmpty() ? "未设置" : "已设置（点此查看/更换）", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda495
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m430lambda$renderMcp$608$comyuezyucaptureMainActivity(settings);
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "copy", "复制 MCP 配置示例", settings.mcpToken.isEmpty() ? "" : "含令牌", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda496
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m431lambda$renderMcp$609$comyuezyucaptureMainActivity(settings, str);
            }
        }));
        pageScaffold.addView(this.ui.sectionTitle(this,"当前状态"));
        pageScaffold.addView(this.ui.menuRow(this,"info","服务状态",z?"运行中 · 端口 18765":"未开启",()->renderMcp()));
        pageScaffold.addView(this.ui.menuRow(this,"plane","抓包状态",this.state.capturing?"抓包中（"+this.state.mode+"）":"未抓包",()->renderMcp()));
        pageScaffold.addView(this.ui.menuRow(this,"apps9","指定应用",settings.captureAllApps?"全部应用":(settings.appsExcludeMode?"排除 ":"仅抓 ")+settings.selectedApps.size()+" 个",()->gotoPage("apps")));
        pageScaffold.addView(this.ui.menuRow(this,"globe","代理端口",String.valueOf(settings.proxyPort),this::portDialog));
        pageScaffold.addView(this.ui.sectionTitle(this,"工具清单（其他软件可调用）"));
        String[][] toolGroups={
            {"看状态","status,health,cert_status,get_apps,proxy_status,stats"},
            {"看记录","list_records,get_record,export_har,list_favorites,list_history"},
            {"集合与代码","list_collections,generate_code,resend_record"},
            {"控制抓包","start_capture,stop_capture,set_apps,pause_record,clear_records"},
            {"改规则","list_rules,set_rule_enabled,set_proxy_port"}};
        for(String[] g:toolGroups){
            final String[] gg=g;
            boolean grpOn=true;
            for(String tn:gg[1].split(","))for(String d:(settings.mcpDisabledTools==null?"":settings.mcpDisabledTools).split(","))if(d.trim().equals(tn))grpOn=false;
            pageScaffold.addView(switchRow2(gg[0],gg[1].replace(",", " · "),grpOn,on->{
                java.util.LinkedHashSet<String> dis=new java.util.LinkedHashSet<>();
                for(String d:(settings.mcpDisabledTools==null?"":settings.mcpDisabledTools).split(","))if(!d.trim().isEmpty())dis.add(d.trim());
                for(String tn:gg[1].split(",")){if(on)dis.remove(tn);else dis.add(tn);}
                settings.mcpDisabledTools=String.join(",",dis);
                this.state.saveSettings();
                showNotice(gg[0]+(on?" 已开启":" 已关闭，调用会被拒绝"));
            }));
        }
        TextView gate=this.ui.tv(this,"关掉的分组调用会被拒绝；写工具另需 MCP 令牌。",13.0f,this.ui.sub,false);
        gate.setPadding(this.ui.dp(this,16.0f),this.ui.dp(this,8.0f),this.ui.dp(this,16.0f),0);
        pageScaffold.addView(gate);
        pageScaffold.addView(this.ui.sectionTitle(this,"调用日志"));
        pageScaffold.addView(this.ui.menuRow(this,"refresh","刷新调用日志",this.state.mcpServer.callLog.size()+" 条",()->renderMcp()));
        if(this.state.mcpServer.callLog.isEmpty()){
            TextView e=this.ui.tv(this,"暂无调用。其他软件连上并调用工具后，这里会显示时间、工具名和结果。",13.0f,this.ui.sub,false);
            e.setPadding(this.ui.dp(this,16.0f),this.ui.dp(this,8.0f),this.ui.dp(this,16.0f),this.ui.dp(this,16.0f));
            pageScaffold.addView(e);
        }else{
            StringBuilder sb=new StringBuilder();
            for(String l:this.state.mcpServer.callLog)sb.append(l).append('\n');
            TextView t=monoText(sb.toString().trim());
            t.setPadding(this.ui.dp(this,16.0f),this.ui.dp(this,4.0f),this.ui.dp(this,16.0f),this.ui.dp(this,16.0f));
            pageScaffold.addView(t);
        }
    }

    /* renamed from: lambda$renderMcp$599$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m421lambda$renderMcp$599$comyuezyucaptureMainActivity(String str) {
        copy("mcp", str + "://127.0.0.1:18765/mcp" + (this.state.store.settings.mcpToken.isEmpty() ? "" : "?token=" + this.state.store.settings.mcpToken));
    }

    /* renamed from: lambda$renderMcp$600$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m422lambda$renderMcp$600$comyuezyucaptureMainActivity() {
        dialogBuilder().setTitle("MCP服务").setMessage("将本机地址添加到 AI 助手的 MCP 配置中即可只读查询抓包记录。设置令牌后请求需带 Authorization: Bearer <令牌>。局域网监听开启时必须设令牌。").setPositiveButton("好", (DialogInterface.OnClickListener) null).show();
    }

    /* renamed from: lambda$renderMcp$601$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m423lambda$renderMcp$601$comyuezyucaptureMainActivity(String str, View view) {
        copy("mcp", str + "://127.0.0.1:18765/mcp" + (this.state.store.settings.mcpToken.isEmpty() ? "" : "?token=" + this.state.store.settings.mcpToken));
    }

    /* renamed from: lambda$renderMcp$602$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m424lambda$renderMcp$602$comyuezyucaptureMainActivity(String str, View view) {
        copy("mcp-lan", str);
    }

    /* renamed from: lambda$renderMcp$604$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m426lambda$renderMcp$604$comyuezyucaptureMainActivity(final Store.Settings settings, View view) {
        if (!settings.mcpToken.isEmpty()) {
            confirm("生成新令牌", "已有令牌将被覆盖，旧配置将失效。继续？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda378
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m425lambda$renderMcp$603$comyuezyucaptureMainActivity(settings);
                }
            });
        } else {
            m425lambda$renderMcp$603$comyuezyucaptureMainActivity(settings);
        }
    }

    /* renamed from: lambda$renderMcp$605$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m427lambda$renderMcp$605$comyuezyucaptureMainActivity(Store.Settings settings, Boolean bool) {
        settings.mcpLan = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderMcp$608$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m430lambda$renderMcp$608$comyuezyucaptureMainActivity(final Store.Settings settings) {
        LinearLayout col = this.ui.col(this);
        col.setPadding(this.ui.dp(this, 20.0f), this.ui.dp(this, 8.0f), this.ui.dp(this, 20.0f), 0);
        final EditText input = this.ui.input(this, "令牌（留空且未设设备令牌时仅本机免校验）", settings.mcpToken);
        col.addView(input);
        dialogBuilder().setTitle("MCP 访问令牌").setView(col).setNeutralButton("随机生成", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda234
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m428lambda$renderMcp$606$comyuezyucaptureMainActivity(settings, dialogInterface, i);
            }
        }).setNegativeButton("取消", (DialogInterface.OnClickListener) null).setPositiveButton("保存", new DialogInterface.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda235
            @Override // android.content.DialogInterface.OnClickListener
            public final void onClick(DialogInterface dialogInterface, int i) {
                MainActivity.this.m429lambda$renderMcp$607$comyuezyucaptureMainActivity(settings, input, dialogInterface, i);
            }
        }).show();
    }

    /* renamed from: lambda$renderMcp$606$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m428lambda$renderMcp$606$comyuezyucaptureMainActivity(Store.Settings settings, DialogInterface dialogInterface, int i) {
        byte[] bArr = new byte[18];
        new SecureRandom().nextBytes(bArr);
        StringBuilder sb = new StringBuilder();
        for (int i2 = 0; i2 < 18; i2++) {
            sb.append(String.format(Locale.ROOT, "%02x", Byte.valueOf(bArr[i2])));
        }
        settings.mcpToken = sb.toString();
        this.state.saveSettings();
        copy("mcp-token", settings.mcpToken);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已生成并复制令牌，请求头 Authorization: Bearer <令牌>" + (this.state.mcpServer.running ? "，重启 MCP 服务后生效" : ""));
        renderMcp();
    }

    /* renamed from: lambda$renderMcp$607$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m429lambda$renderMcp$607$comyuezyucaptureMainActivity(Store.Settings settings, EditText editText, DialogInterface dialogInterface, int i) {
        settings.mcpToken = editText.getText().toString().trim();
        this.state.saveSettings();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity((settings.mcpToken.isEmpty() ? "已清空令牌（仅本机可用）" : "令牌已保存") + (this.state.mcpServer.running ? "，重启 MCP 服务后生效" : ""));
        renderMcp();
    }

    /* renamed from: lambda$renderMcp$609$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m431lambda$renderMcp$609$comyuezyucaptureMainActivity(Store.Settings settings, String str) {
        String str2;
        if (settings.mcpToken.isEmpty()) {
            str2 = "{\"mcpServers\":{\"yucapture\":{\"url\":\"" + str + "://127.0.0.1:18765/mcp\"}}}}";
        } else {
            str2 = "{\"mcpServers\":{\"yucapture\":{\"url\":\"" + str + "://127.0.0.1:18765/mcp\",\"headers\":{\"Authorization\":\"Bearer " + settings.mcpToken + "\"}}}}";
        }
        copy("mcp-config", str2);
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(settings.mcpToken.isEmpty() ? "配置已复制" : "配置已复制（含令牌，勿外传）");
    }

    /* renamed from: lambda$renderMcp$610$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m432lambda$renderMcp$610$comyuezyucaptureMainActivity(Store.Settings settings, String str, String str2, View view) {
        if (this.state.mcpServer.running) {
            this.state.mcpServer.stop();
            this.state.prefs().edit().putBoolean("mcpOn",false).apply();
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已关闭");
            this.state.store.log("MCP 服务关闭");
        } else {
            if (settings.mcpLan && settings.mcpToken.isEmpty()) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("局域网监听必须先设置访问令牌");
                return;
            }
            try {
                this.state.mcpServer.start(18765);this.state.prefs().edit().putBoolean("mcpOn",true).apply();
                StringBuilder append = new StringBuilder().append("已开启 ").append(str).append("://");
                if (!settings.mcpLan) {
                    str2 = "127.0.0.1";
                }
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity(append.append(str2).append(":18765/mcp").toString());
                this.state.store.log("MCP 服务开启 lan=" + settings.mcpLan);
            } catch (Exception e) {
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("开启失败：" + errText(e));
            }
        }
        renderMcp();
    }

    void renderEnhance() {
        LinearLayout pageScaffold = pageScaffold("增强模式", "");
        this.scaffoldBar.addView(iconBtn("check-plain", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda564
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m369lambda$renderEnhance$611$comyuezyucaptureMainActivity();
            }
        }));
        final Store.Settings settings = this.state.store.settings;
        boolean z = caInstalled() || RootMode.systemCertInstalled(this.state);
        LinearLayout row = this.ui.row(this);
        View view = new View(this);
        view.setBackgroundColor(this.ui.accent);
        view.setLayoutParams(new LinearLayout.LayoutParams(this.ui.dp(this, 3.0f), -1));
        row.addView(view);
        LinearLayout row2 = this.ui.row(this);
        row2.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row2.setPadding(this.ui.dp(this, 13.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 4.0f));
        LinearLayout col = this.ui.col(this);
        col.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        col.addView(this.ui.tv(this, "增强模式", 16.0f, this.ui.text, true));
        col.addView(this.ui.tv(this, "开启后，对符合 SSL 代理配置的 HTTPS 连接做解密并记录明文（需根证书已被目标 App 信任；证书锁定的 App 仍直通）。关闭后 HTTPS 只记录连接（域名/直通），不解密。是否拦截流量由抓包模式与应用程序选择决定，与此开关无关。", 13.0f, this.ui.sub, false));
        row2.addView(col);
        Switch switchView = this.ui.switchView(this, settings.decrypt);
        switchView.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda565
            @Override // android.widget.CompoundButton.OnCheckedChangeListener
            public final void onCheckedChanged(CompoundButton compoundButton, boolean z2) {
                MainActivity.this.m370lambda$renderEnhance$612$comyuezyucaptureMainActivity(settings, compoundButton, z2);
            }
        });
        row2.addView(switchView);
        row.addView(row2);
        pageScaffold.addView(row);
        pageScaffold.addView(this.ui.sectionTitle(this, "根证书状态"));
        pageScaffold.addView(this.ui.menuRow(this, "cert", z ? "根证书已安装" : "根证书未安装", z ? "已装" : "未装", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda566
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m371lambda$renderEnhance$613$comyuezyucaptureMainActivity();
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "shield", "SSL代理配置", settings.sslProfile, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda567
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m372lambda$renderEnhance$614$comyuezyucaptureMainActivity();
            }
        }));
    }

    /* renamed from: lambda$renderEnhance$611$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m369lambda$renderEnhance$611$comyuezyucaptureMainActivity() {
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已保存");
        goBack();
    }

    /* renamed from: lambda$renderEnhance$612$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m370lambda$renderEnhance$612$comyuezyucaptureMainActivity(Store.Settings settings, CompoundButton compoundButton, boolean z) {
        settings.decrypt = z;
        this.state.saveSettings();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(z ? "HTTPS 解密已开" : "HTTPS 解密已关，仅记录连接");
    }

    /* renamed from: lambda$renderEnhance$613$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m371lambda$renderEnhance$613$comyuezyucaptureMainActivity() {
        gotoPage("cert");
    }

    /* renamed from: lambda$renderEnhance$614$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m372lambda$renderEnhance$614$comyuezyucaptureMainActivity() {
        gotoPage("ssl");
    }

    void renderDebugLog() {
        LinearLayout pageScaffold = pageScaffold("调试日志", "");
        pageScaffold.addView(switchRow("记录调试日志", this.state.store.settings.debugLogOn, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda295
            @Override // java.util.function.Consumer
            public final void accept(Object obj) {
                MainActivity.this.m337lambda$renderDebugLog$615$comyuezyucaptureMainActivity((Boolean) obj);
            }
        }));
        LinearLayout row = this.ui.row(this);
        row.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f));
        TextView chipView = this.ui.chipView(this, "复制日志", false);
        chipView.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda296
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m338lambda$renderDebugLog$616$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView);
        TextView chipView2 = this.ui.chipView(this, "清空", false);
        chipView2.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda297
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m339lambda$renderDebugLog$617$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView2);
        TextView chipView3 = this.ui.chipView(this, "刷新", false);
        chipView3.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda298
            @Override // android.view.View.OnClickListener
            public final void onClick(View view) {
                MainActivity.this.m340lambda$renderDebugLog$618$comyuezyucaptureMainActivity(view);
            }
        });
        row.addView(chipView3);
        pageScaffold.addView(row);
        if (this.state.store.debugLog.isEmpty()) {
            TextView tv = this.ui.tv(this, "暂无日志。开启上方开关后，代理连接、MITM 直通、MCP 启停等事件会记录在这里（最多 500 条）。", 13.0f, this.ui.sub, false);
            tv.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 16.0f), this.ui.dp(this, 16.0f), 0);
            pageScaffold.addView(tv);
            return;
        }
        StringBuilder sb = new StringBuilder();
        synchronized (this.state.store.debugLog) {
            Iterator<String> it = this.state.store.debugLog.iterator();
            while (it.hasNext()) {
                sb.append(it.next()).append('\n');
            }
        }
        TextView monoText = monoText(sb.toString());
        monoText.setPadding(this.ui.dp(this, 16.0f), 0, this.ui.dp(this, 16.0f), 0);
        pageScaffold.addView(monoText);
    }

    /* renamed from: lambda$renderDebugLog$615$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m337lambda$renderDebugLog$615$comyuezyucaptureMainActivity(Boolean bool) {
        this.state.store.settings.debugLogOn = bool.booleanValue();
        this.state.saveSettings();
    }

    /* renamed from: lambda$renderDebugLog$616$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m338lambda$renderDebugLog$616$comyuezyucaptureMainActivity(View view) {
        StringBuilder sb = new StringBuilder();
        synchronized (this.state.store.debugLog) {
            Iterator<String> it = this.state.store.debugLog.iterator();
            while (it.hasNext()) {
                sb.append(it.next()).append('\n');
            }
        }
        if (sb.length() == 0) {
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("暂无日志");
        } else {
            copy("debuglog", sb.toString());
        }
    }

    /* renamed from: lambda$renderDebugLog$617$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m339lambda$renderDebugLog$617$comyuezyucaptureMainActivity(View view) {
        this.state.store.debugLog.clear();
        renderDebugLog();
    }

    /* renamed from: lambda$renderDebugLog$618$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m340lambda$renderDebugLog$618$comyuezyucaptureMainActivity(View view) {
        renderDebugLog();
    }

    void renderSslCert() {
        String str;
        String str2;
        LinearLayout pageScaffold = pageScaffold("SSL证书", "");
        this.scaffoldBar.addView(iconBtn("help", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda151
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m511lambda$renderSslCert$619$comyuezyucaptureMainActivity();
            }
        }));
        this.scaffoldBar.addView(iconBtn("plus", this.ui.text, new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda152
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m512lambda$renderSslCert$620$comyuezyucaptureMainActivity();
            }
        }));
        LinearLayout row = this.ui.row(this);
        String[] strArr = {"客户端", "服务端"};
        for (int i = 0; i < 2; i++) {
            final String str3 = strArr[i];
            TextView tv = this.ui.tv(this, str3, 15.0f, str3.equals(this.sslCertTab) ? this.ui.text : this.ui.sub, str3.equals(this.sslCertTab));
            tv.setGravity(17);
            tv.setPadding(0, this.ui.dp(this, 10.0f), 0, this.ui.dp(this, 10.0f));
            tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
            tv.setClickable(true);
            tv.setOnClickListener(new View.OnClickListener() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda153
                @Override // android.view.View.OnClickListener
                public final void onClick(View view) {
                    MainActivity.this.m513lambda$renderSslCert$621$comyuezyucaptureMainActivity(str3, view);
                }
            });
            row.addView(tv);
        }
        pageScaffold.addView(row);
        LinearLayout row2 = this.ui.row(this);
        String[] strArr2 = {"客户端", "服务端"};
        for (int i2 = 0; i2 < 2; i2++) {
            String str4 = strArr2[i2];
            View view = new View(this);
            view.setLayoutParams(new LinearLayout.LayoutParams(0, this.ui.dp(this, 2.5f), 1.0f));
            view.setBackgroundColor(str4.equals(this.sslCertTab) ? this.ui.accent : 0);
            row2.addView(view);
        }
        pageScaffold.addView(row2);
        if (this.sslCertTab.equals("服务端")) {
            if (!(this.state.serverCertP12 != null)) {
                TextView tv2 = this.ui.tv(this, "", 14.0f, this.ui.sub, false);
                tv2.setGravity(17);
                tv2.setPadding(0, this.ui.dp(this, 270.0f), 0, 0);
                pageScaffold.addView(tv2);
                TextView tv3 = this.ui.tv(this, "点右上角 + 导入服务端证书（.p12），导入后可开启 MCP HTTPS。", 13.0f, this.ui.sub, false);
                tv3.setGravity(17);
                tv3.setPadding(this.ui.dp(this, 24.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 24.0f), 0);
                pageScaffold.addView(tv3);
                return;
            }
            pageScaffold.addView(this.ui.sectionTitle(this, "服务端证书"));
            TextView tv4 = this.ui.tv(this, "已导入服务端证书（.p12）。开启下方开关并重启 MCP 服务后，MCP 地址变为 https://…:18765/mcp，客户端需信任该证书。", 13.0f, this.ui.sub, false);
            tv4.setPadding(this.ui.dp(this, 16.0f), 0, this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f));
            pageScaffold.addView(tv4);
            pageScaffold.addView(switchRow("MCP HTTPS（重启 MCP 生效）", this.state.store.settings.mcpHttps, new Consumer() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda154
                @Override // java.util.function.Consumer
                public final void accept(Object obj) {
                    MainActivity.this.m514lambda$renderSslCert$622$comyuezyucaptureMainActivity((Boolean) obj);
                }
            }));
            pageScaffold.addView(this.ui.menuRow(this, "export", "重新导入服务端证书 (.p12)", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda155
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m515lambda$renderSslCert$623$comyuezyucaptureMainActivity();
                }
            }));
            pageScaffold.addView(this.ui.menuRow(this, "trash", "移除服务端证书", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda156
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m517lambda$renderSslCert$625$comyuezyucaptureMainActivity();
                }
            }));
            return;
        }
        boolean z = this.state.proxy.clientCertP12 != null;
        boolean z2 = this.state.proxy.extraTrustCert != null;
        pageScaffold.addView(this.ui.sectionTitle(this, "客户端证书（双向 TLS / mTLS）"));
        Ui ui = this.ui;
        if (z) {
            str = "已导入客户端证书（.p12）。上游要求客户端证书时，YuCapture 会自动出示。";
        } else {
            str = "未导入。导入 .p12 后，解密转发到要求双向认证的服务器时自动出示。";
        }
        TextView tv5 = ui.tv(this, str, 13.0f, this.ui.sub, false);
        tv5.setPadding(this.ui.dp(this, 16.0f), 0, this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f));
        pageScaffold.addView(tv5);
        pageScaffold.addView(this.ui.menuRow(this, "export", "导入客户端证书 (.p12)", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda157
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m518lambda$renderSslCert$626$comyuezyucaptureMainActivity();
            }
        }));
        if (z) {
            pageScaffold.addView(this.ui.menuRow(this, "trash", "移除客户端证书", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda158
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m520lambda$renderSslCert$628$comyuezyucaptureMainActivity();
                }
            }));
        }
        pageScaffold.addView(this.ui.sectionTitle(this, "上游信任 CA（自签服务器）"));
        Ui ui2 = this.ui;
        if (z2) {
            str2 = "已导入上游信任 CA：" + this.state.proxy.extraTrustCert.getSubjectX500Principal().getName();
        } else {
            str2 = "未导入。服务器使用自签证书时，导入其 CA（.crt/.pem）后解密转发不再因证书不受信任而失败。";
        }
        TextView tv6 = ui2.tv(this, str2, 13.0f, this.ui.sub, false);
        tv6.setPadding(this.ui.dp(this, 16.0f), 0, this.ui.dp(this, 16.0f), this.ui.dp(this, 6.0f));
        pageScaffold.addView(tv6);
        pageScaffold.addView(this.ui.menuRow(this, "export", "导入上游信任 CA (.crt)", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda159
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m521lambda$renderSslCert$629$comyuezyucaptureMainActivity();
            }
        }));
        if (z2) {
            pageScaffold.addView(this.ui.menuRow(this, "trash", "移除上游信任 CA", "", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda160
                @Override // java.lang.Runnable
                public final void run() {
                    MainActivity.this.m523lambda$renderSslCert$631$comyuezyucaptureMainActivity();
                }
            }));
        }
        TextView tv7 = this.ui.tv(this, "说明：这里的证书只用于 YuCapture 向真实服务器转发时验证/出示身份，与解密用的根 CA（证书管理）是两回事。证书锁定的 App 仍解不开。", 12.5f, this.ui.sub, false);
        tv7.setPadding(this.ui.dp(this, 16.0f), this.ui.dp(this, 14.0f), this.ui.dp(this, 16.0f), 0);
        pageScaffold.addView(tv7);
    }

    /* renamed from: lambda$renderSslCert$619$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m511lambda$renderSslCert$619$comyuezyucaptureMainActivity() {
        dialogBuilder().setTitle("SSL证书").setMessage("客户端：双向 TLS 时向服务器出示的证书，及验证自签服务器的上游信任 CA。\n服务端：MCP 服务开启 HTTPS 时出示的证书（导入 .p12）。\n与解密用的根 CA（证书管理）是两回事。").setPositiveButton("好", (DialogInterface.OnClickListener) null).show();
    }

    /* renamed from: lambda$renderSslCert$620$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m512lambda$renderSslCert$620$comyuezyucaptureMainActivity() {
        Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
        intent.setType("*/*");
        startActivityForResult(intent, this.sslCertTab.equals("服务端") ? 22 : 17);
    }

    /* renamed from: lambda$renderSslCert$621$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m513lambda$renderSslCert$621$comyuezyucaptureMainActivity(String str, View view) {
        this.sslCertTab = str;
        renderSslCert();
    }

    /* renamed from: lambda$renderSslCert$622$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m514lambda$renderSslCert$622$comyuezyucaptureMainActivity(Boolean bool) {
        this.state.store.settings.mcpHttps = bool.booleanValue();
        this.state.saveSettings();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity(bool.booleanValue() ? "MCP 将以 HTTPS 启动（重启 MCP 生效）" : "MCP 已切回 HTTP（重启 MCP 生效）");
    }

    /* renamed from: lambda$renderSslCert$623$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m515lambda$renderSslCert$623$comyuezyucaptureMainActivity() {
        Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
        intent.setType("*/*");
        startActivityForResult(intent, 22);
    }

    /* renamed from: lambda$renderSslCert$625$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m517lambda$renderSslCert$625$comyuezyucaptureMainActivity() {
        confirm("移除服务端证书", "删除已导入的服务端证书？MCP HTTPS 将同时关闭。", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda311
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m516lambda$renderSslCert$624$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderSslCert$624$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m516lambda$renderSslCert$624$comyuezyucaptureMainActivity() {
        new File(getFilesDir(), "ssl-server.p12").delete();
        this.state.prefs().edit().remove("sslServerPass").apply();
        this.state.store.settings.mcpHttps = false;
        this.state.saveSettings();
        this.state.loadSslCerts();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已移除");
        renderSslCert();
    }

    /* renamed from: lambda$renderSslCert$626$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m518lambda$renderSslCert$626$comyuezyucaptureMainActivity() {
        Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
        intent.setType("*/*");
        startActivityForResult(intent, 17);
    }

    /* renamed from: lambda$renderSslCert$628$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m520lambda$renderSslCert$628$comyuezyucaptureMainActivity() {
        confirm("移除客户端证书", "删除已导入的客户端证书？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda525
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m519lambda$renderSslCert$627$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderSslCert$627$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m519lambda$renderSslCert$627$comyuezyucaptureMainActivity() {
        new File(getFilesDir(), "ssl-client.p12").delete();
        this.state.prefs().edit().remove("sslClientPass").apply();
        this.state.loadSslCerts();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已移除");
        renderSslCert();
    }

    /* renamed from: lambda$renderSslCert$629$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m521lambda$renderSslCert$629$comyuezyucaptureMainActivity() {
        Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT");
        intent.setType("*/*");
        startActivityForResult(intent, 18);
    }

    /* renamed from: lambda$renderSslCert$631$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m523lambda$renderSslCert$631$comyuezyucaptureMainActivity() {
        confirm("移除上游信任 CA", "删除已导入的信任 CA？", new Runnable() { // from class: com.yuez.yucapture.MainActivity$$ExternalSyntheticLambda193
            @Override // java.lang.Runnable
            public final void run() {
                MainActivity.this.m522lambda$renderSslCert$630$comyuezyucaptureMainActivity();
            }
        });
    }

    /* renamed from: lambda$renderSslCert$630$com-yuez-yucapture-MainActivity, reason: not valid java name */
    /* synthetic */ void m522lambda$renderSslCert$630$comyuezyucaptureMainActivity() {
        new File(getFilesDir(), "ssl-trust.crt").delete();
        this.state.loadSslCerts();
        m574lambda$writeToUri$85$comyuezyucaptureMainActivity("已移除");
        renderSslCert();
    }


    // Replay tasks (ProxyPin replay reference, independent impl):
    // persisted request sets, tap to rerun, long-press to delete.
    void saveReplayTask(java.util.List<Record> src,int ok){
        try{
            StringBuilder e=new StringBuilder();
            e.append(new java.text.SimpleDateFormat("MM-dd HH:mm").format(new java.util.Date()))
             .append('\u0001').append(src.size()).append('\u0001').append(ok);
            for(Record r:src){
                StringBuilder hd=new StringBuilder();
                for(String[] h:r.reqHeaders){if(hd.length()>0)hd.append('\n');hd.append(h[0]).append(": ").append(h[1]);}
                byte[] b=r.reqBody==null?new byte[0]:r.reqBody;
                String body=b.length<=262144?java.util.Base64.getEncoder().encodeToString(b):"";
                e.append('\u0003').append(r.method).append('\u0004').append(r.url).append('\u0004')
                 .append(java.util.Base64.getEncoder().encodeToString(hd.toString().getBytes("UTF-8")))
                 .append('\u0004').append(body);
            }
            String all=this.state.prefs().getString("replayTasks","");
            java.util.List<String> parts=new java.util.ArrayList<>();
            parts.add(e.toString());
            for(String q:all.split("\u0002")){if(!q.isEmpty()&&parts.size()<20)parts.add(q);}
            this.state.prefs().edit().putString("replayTasks",String.join("\u0002",parts)).apply();
        }catch(Exception ignored){}
    }
    void rerunReplayTask(String entry){
        String[] reqs=entry.split("\u0003");
        if(reqs.length<2){showNotice("任务为空");return;}
        confirm("重放任务","按原顺序重放 "+(reqs.length-1)+" 条请求？新记录会出现在列表中。",()->{
            showNotice("重放任务运行中 0/"+(reqs.length-1));
            new Thread(()->{
                int ok=0;
                for(int i=1;i<reqs.length;i++){
                    String[] f=reqs[i].split("\u0004",-1);
                    if(f.length<4)continue;
                    java.util.List<String[]> hd=new java.util.ArrayList<>();
                    try{String hs=new String(java.util.Base64.getDecoder().decode(f[2]),"UTF-8");
                        for(String line:hs.split("\n")){int c=line.indexOf(": ");
                            if(c>0)hd.add(new String[]{line.substring(0,c),line.substring(c+2)});}
                    }catch(Exception ignored){}
                    byte[] body=new byte[0];
                    try{if(!f[3].isEmpty())body=java.util.Base64.getDecoder().decode(f[3]);}catch(Exception ignored){}
                    Record send=Sender.send(this.state.store,f[0],f[1],hd,body,
                        (this.state.capturing&&"VPN".equals(this.state.mode))?this.state.vpnProtector:null,
                        this.state.proxy.senderFactory());
                    if(send.statusCode>0)ok++;
                    final int done=i,okF=ok;
                    postAlive(()->showNotice("重放任务运行中 "+done+"/"+(reqs.length-1)));
                    if(i==reqs.length-1)postAlive(()->showNotice("重放任务完成：成功 "+okF+"/"+(reqs.length-1)));
                }
            }).start();
        });
    }
    void renderToolbox() {
        this.page = "toolbox";
        LinearLayout col = pageScaffold("工具箱", "本地计算 · 不联网");
        LinearLayout body = this.ui.col(this);
        body.setPadding(this.ui.dp(this,16.0f),this.ui.dp(this,12.0f),this.ui.dp(this,16.0f),this.ui.dp(this,24.0f));
        col.addView(body);
        final EditText input = this.ui.input(this,"输入文本","");
        input.setMinLines(3);input.setGravity(48);
        body.addView(input);
        final EditText key = this.ui.input(this,"AES 密钥（16/24/32 字符，ECB/PKCS5）","");
        key.setSingleLine(true);
        body.addView(space(8));body.addView(key);
        final TextView out = monoText("");
        out.setPadding(this.ui.dp(this,12.0f),this.ui.dp(this,12.0f),this.ui.dp(this,12.0f),this.ui.dp(this,12.0f));
        out.setBackground(this.ui.round(this,this.ui.chip,0,8.0f));
        String[][] tools={
            {"Base64 编码","b64e"},{"Base64 解码","b64d"},{"URL 编码","urle"},{"URL 解码","urld"},
            {"Hex 编码","hexe"},{"Hex 解码","hexd"},{"MD5","md5"},{"SHA-256","sha256"},
            {"AES 加密","aese"},{"AES 解密","aesd"},
            {"时间戳→日期","ts"},{"JSON 格式化","json"},{"Unicode 转义","uni"},{"生成二维码","qr"},{"正则测试","regex"},{"文本对比","diff"},{"XML 格式化","xml"},{"证书 Hash","certhash"},{"文本行处理","lines"},{"JavaScript 运行","jsrun"}};
        LinearLayout grid = this.ui.col(this);
        for(int i=0;i<tools.length;i+=3){
            LinearLayout row=this.ui.row(this);
            for(int j=i;j<Math.min(i+3,tools.length);j++){
                final String[] t=tools[j];
                TextView chip=this.ui.chipView(this,t[0],false);
                chip.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1.0f));
                chip.setGravity(17);
                chip.setOnClickListener(v->{if(t[1].equals("qr"))showQr(input.getText().toString());else out.setText(toolRun(t[1],input.getText().toString(),key.getText().toString()));});
                row.addView(chip);
            }
            grid.addView(row);
        }
        body.addView(space(10));body.addView(grid);
        body.addView(space(10));body.addView(out);
        TextView copyBtn=this.ui.chipView(this,"复制结果",true);
        copyBtn.setOnClickListener(v->copy("toolbox",out.getText().toString()));
        body.addView(space(8));body.addView(copyBtn);
        body.addView(this.ui.sectionTitle(this,"重放任务（批量重放后自动保存，点按再跑，长按删除）"));
        String replayAll=this.state.prefs().getString("replayTasks","");
        if(replayAll.isEmpty())body.addView(this.ui.tv(this,"暂无任务：在请求列表溢出菜单用「批量重放当前列表」后会出现在这里",13,this.ui.sub,false));
        for(String entry:replayAll.split("\u0002")){
            if(entry.isEmpty())continue;
            String[] head=entry.split("\u0003")[0].split("\u0001",-1);
            String label=(head.length>=3?head[0]+" · "+head[1]+" 条 · 成功 "+head[2]:"重放任务");
            String firstUrl="";
            String[] rq=entry.split("\u0003");
            if(rq.length>1){String[] f=rq[1].split("\u0004",-1);if(f.length>1)firstUrl=f[0]+" "+f[1];}
            TextView trow=this.ui.chipView(this,label+(firstUrl.isEmpty()?"":"\n"+firstUrl),false);
            trow.setGravity(3);
            final String capEntry=entry;
            trow.setOnClickListener(v->rerunReplayTask(capEntry));
            trow.setOnLongClickListener(v->{
                StringBuilder sb3=new StringBuilder();
                for(String q:this.state.prefs().getString("replayTasks","").split("\u0002")){
                    if(q.isEmpty()||q.equals(capEntry))continue;
                    if(sb3.length()>0)sb3.append("\u0002");sb3.append(q);
                }
                this.state.prefs().edit().putString("replayTasks",sb3.toString()).apply();
                showNotice("已删除重放任务");renderToolbox();return true;
            });
            body.addView(space(6));body.addView(trow);
        }
        body.addView(this.ui.sectionTitle(this,"Hosts 映射（每行：IP 域名，# 注释）"));
        final EditText hosts=this.ui.input(this,"1.2.3.4 example.com",this.state.store.settings.hostsText==null?"":this.state.store.settings.hostsText);
        hosts.setMinLines(4);hosts.setGravity(48);
        body.addView(hosts);
        TextView saveHosts=this.ui.chipView(this,"保存 Hosts（直连时优先于 DNS，SNI 仍用原域名）",true);
        saveHosts.setOnClickListener(v->{
            this.state.store.settings.hostsText=hosts.getText().toString();
            this.state.saveSettings();showNotice("Hosts 已保存，下一次连接生效");
        });
        body.addView(space(8));body.addView(saveHosts);
        body.addView(this.ui.sectionTitle(this,"环境切换（API 环境变量多套切换）"));
        final EditText envName=this.ui.input(this,"环境名（如 测试/生产）","");
        envName.setSingleLine(true);body.addView(envName);
        TextView saveEnv=this.ui.chipView(this,"把当前环境变量存为一套",true);
        saveEnv.setOnClickListener(v->{
            String name=envName.getText().toString().trim();
            if(name.isEmpty()){showNotice("先填环境名");return;}
            String cur=this.state.prefs().getString("apiEnv","");
            String all=this.state.prefs().getString("apiEnvProfiles","");
            StringBuilder sb=new StringBuilder();
            for(String part:all.split("\u0002")){
                if(part.isEmpty()||part.startsWith(name+"\u0001"))continue;
                if(sb.length()>0)sb.append("\u0002");sb.append(part);
            }
            if(sb.length()>0)sb.append("\u0002");
            sb.append(name).append("\u0001").append(cur);
            this.state.prefs().edit().putString("apiEnvProfiles",sb.toString())
                .putString("apiEnvActive",name).apply();
            showNotice("已保存环境："+name);renderToolbox();
        });
        body.addView(space(8));body.addView(saveEnv);
        String active=this.state.prefs().getString("apiEnvActive","");
        for(String part:this.state.prefs().getString("apiEnvProfiles","").split("\u0002")){
            int sep=part.indexOf("\u0001");if(sep<0)continue;
            final String name=part.substring(0,sep),vars=part.substring(sep+1);
            TextView row=this.ui.chipView(this,(name.equals(active)?"● ":"○ ")+name+"（点按切换，长按删除）",name.equals(active));
            row.setOnClickListener(v->{
                this.state.prefs().edit().putString("apiEnv",vars).putString("apiEnvActive",name).apply();
                showNotice("已切换环境："+name);renderToolbox();
            });
            row.setOnLongClickListener(v->{
                String all2=this.state.prefs().getString("apiEnvProfiles","");
                StringBuilder sb2=new StringBuilder();
                for(String q:all2.split("\u0002")){
                    if(q.isEmpty()||q.startsWith(name+"\u0001"))continue;
                    if(sb2.length()>0)sb2.append("\u0002");sb2.append(q);
                }
                this.state.prefs().edit().putString("apiEnvProfiles",sb2.toString()).apply();
                showNotice("已删除环境："+name);renderToolbox();return true;
            });
            body.addView(space(6));body.addView(row);
        }
    }
    void showQr(String text){
        boolean[][] m=com.yuez.yucapture.core.Qr.encode(text==null?"":text.trim());
        if(m==null){showNotice("内容太长，二维码最多 106 字节");return;}
        int n=m.length,scale=12,quiet=4;
        android.graphics.Bitmap bmp=android.graphics.Bitmap.createBitmap((n+quiet*2)*scale,(n+quiet*2)*scale,android.graphics.Bitmap.Config.ARGB_8888);
        bmp.eraseColor(0xFFFFFFFF);
        for(int y=0;y<n;y++)for(int x=0;x<n;x++)if(m[y][x])
            for(int dy=0;dy<scale;dy++)for(int dx=0;dx<scale;dx++)
                bmp.setPixel((x+quiet)*scale+dx,(y+quiet)*scale+dy,0xFF000000);
        android.widget.ImageView iv=new android.widget.ImageView(this);
        iv.setImageBitmap(bmp);iv.setAdjustViewBounds(true);
        new android.app.AlertDialog.Builder(this).setTitle("二维码").setView(iv)
            .setPositiveButton("关闭",null).show();
    }
    String toolRun(String kind,String text,String keyText){
        try{
            java.nio.charset.Charset utf8=java.nio.charset.StandardCharsets.UTF_8;
            switch(kind){
                case "b64e":return java.util.Base64.getEncoder().encodeToString(text.getBytes(utf8));
                case "b64d":return new String(java.util.Base64.getDecoder().decode(text.trim()),utf8);
                case "urle":return java.net.URLEncoder.encode(text,"UTF-8");
                case "urld":return java.net.URLDecoder.decode(text,"UTF-8");
                case "hexe":{StringBuilder sb=new StringBuilder();for(byte b:text.getBytes(utf8))sb.append(String.format("%02x",b));return sb.toString();}
                case "hexd":{String h=text.replaceAll("\\s+","");byte[] b=new byte[h.length()/2];
                    for(int i=0;i<b.length;i++)b[i]=(byte)Integer.parseInt(h.substring(i*2,i*2+2),16);
                    return new String(b,utf8);}
                case "md5":case "sha256":{
                    byte[] d=java.security.MessageDigest.getInstance(kind.equals("md5")?"MD5":"SHA-256").digest(text.getBytes(utf8));
                    StringBuilder sb=new StringBuilder();for(byte b:d)sb.append(String.format("%02x",b));return sb.toString();}
                case "aese":case "aesd":{
                    byte[] k=keyText.getBytes(utf8);
                    if(k.length!=16&&k.length!=24&&k.length!=32)return "密钥需 16/24/32 字符，当前 "+k.length;
                    javax.crypto.Cipher c=javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");
                    c.init(kind.equals("aese")?javax.crypto.Cipher.ENCRYPT_MODE:javax.crypto.Cipher.DECRYPT_MODE,
                        new javax.crypto.spec.SecretKeySpec(k,"AES"));
                    return kind.equals("aese")
                        ?java.util.Base64.getEncoder().encodeToString(c.doFinal(text.getBytes(utf8)))
                        :new String(c.doFinal(java.util.Base64.getDecoder().decode(text.trim())),utf8);}
                case "ts":{
                    long v=Long.parseLong(text.trim());
                    if(v<100000000000L)v*=1000;
                    return new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss",java.util.Locale.ROOT).format(new java.util.Date(v));}
                case "lines":return com.yuez.yucapture.core.Query.textLines(text,keyText.isEmpty()?"dedup":keyText);
                case "jsrun":{
                    String err=com.yuez.yucapture.core.Script.validate(text);
                    if(err!=null)return err;
                    com.yuez.yucapture.core.Script.Result r=com.yuez.yucapture.core.Script.run(
                        text,true,new java.util.ArrayList<>(),
                        keyText.getBytes(utf8),
                        new com.yuez.yucapture.core.Script.Context("GET","https://example.com/",200));
                    StringBuilder sb=new StringBuilder();
                    for(String log:r.logs)sb.append(log).append('\n');
                    if(r.block)sb.append("[block]\n");
                    if(!r.redirect.isEmpty())sb.append("[redirect] ").append(r.redirect).append('\n');
                    if(r.status>0)sb.append("[status] ").append(r.status).append('\n');
                    for(String[] h:r.headers)sb.append(h[0]).append(": ").append(h[1]).append('\n');
                    String b=new String(r.body,utf8);
                    if(!b.isEmpty())sb.append("--- body ---\n").append(b);
                    return sb.length()==0?"（无输出：脚本里用 console.log(...) 打印，密钥框填测试 Body）":sb.toString().trim();
                }
                case "certhash":{
                    byte[] der=this.state.ca.certDer();
                    java.security.cert.X509Certificate cert=(java.security.cert.X509Certificate)
                        java.security.cert.CertificateFactory.getInstance("X.509")
                        .generateCertificate(new java.io.ByteArrayInputStream(der));
                    return "主题: "+cert.getSubjectX500Principal().getName()
                        +"\n序列号: "+cert.getSerialNumber().toString(16)
                        +"\n有效期: "+cert.getNotBefore()+" ~ "+cert.getNotAfter()
                        +"\nSHA-256: "+sha256(der);}
                case "json":{String r=Query.prettyJson(text);return r==null?"不是有效 JSON":r;}
                case "xml":{String r=Query.prettyXml(text);return r==null?"不是有效 XML":r;}
                case "regex":return Query.regexFind(keyText,text);
                case "diff":{
                    String[] parts=text.split("\n---\n",2);
                    if(parts.length<2)return "两段文本之间用单独一行 --- 分隔";
                    return Query.diffLines(parts[0],parts[1]);}
                case "uni":{StringBuilder sb=new StringBuilder();
                    for(char ch:text.toCharArray()){if(ch<128)sb.append(ch);else sb.append(String.format("\\u%04x",(int)ch));}
                    return sb.toString();}
                default:return "";
            }
        }catch(Exception e){return "出错："+errText(e);}
    }
    void renderAbout() {
        LinearLayout pageScaffold = pageScaffold("使用说明", "YuCapture 0.1.0");
        pageScaffold.addView(this.ui.sectionTitle(this, "作者与官方群"));
        pageScaffold.addView(this.ui.menuRow(this, "seal", "作者", "Yue", () -> copy("author", "Yue")));
        pageScaffold.addView(this.ui.menuRow(this, "chat", "FusionApp 官方群", "565310763", () -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW,
                    Uri.parse("mqqapi://card/show_pslcard?src_type=internal&version=1&uin=565310763&card_type=group&source=qrcode")));
            } catch (Exception e) {
                copy("group", "565310763");
                m574lambda$writeToUri$85$comyuezyucaptureMainActivity("没装 QQ，群号已复制：565310763");
            }
        }));
        pageScaffold.addView(this.ui.menuRow(this, "copy", "复制群号", "565310763", () -> {
            copy("group", "565310763");
            m574lambda$writeToUri$85$comyuezyucaptureMainActivity("群号已复制：565310763");
        }));
        TextView tv = this.ui.tv(this, "【怎么抓】\n1. 证书管理 → 安装根证书到本机\n2. 应用程序 → 选要抓的应用（或全部）\n3. 回调试页点右下角按钮，授权 VPN 后开始\n4. 打开浏览器/目标应用，请求实时出现在列表\n5. 点任意一条看请求/响应详情，长按可收藏/重发/生成代码\n\n【能看什么】\n• HTTP 明文：全部可见\n• HTTPS：浏览器与信任用户证书的 App 可看明文（需装证书）\n• 普通第三方 App：默认不信任用户证书，只能看到域名并自动直通，不会断网\n• 证书锁定的 App：解不开（无 Root/注入），如实标注直通\n• QUIC/HTTP3：转发不解密；双向证书配置客户端证书（SSL证书页）后可解密\n\n【调试功能】\n搜索/筛选/排序（23 字段）、按域名分组、自动高亮、暂停记录（流量直通转发）、永不记录名单（不生成记录，与永不解密的绕行名单不同）、SSL 绕行名单、改写规则（重定向/Map Remote/头/Body/状态码/Map Local/弱网模拟/屏蔽/脚本）、断点暂停改放行、重发与编辑重发、API 集合手动发请求、收藏、历史会话、导出/分享 HAR（整表或单条，" + (this.state.store.settings.maskData ? "敏感头与 URL 敏感参数打码" : "数据脱敏已关、未打码") + "）、复制 cURL/Python、二级代理、访问控制、报告服务器（默认关）。\n\n【隐私】\n纯本地，无账号无云同步。CA 私钥只存本机应用私有目录；仅当你在证书页主动导出 .p12 并设置密码时才会导出。抓包数据只存在本机，导出 HAR " + (this.state.store.settings.maskData ? "打码敏感头与 URL 敏感参数（数据脱敏开）" : "不打码（数据脱敏已关）") + "。仅用于自己设备和自己 App 的调试。", 13.5f, this.ui.text, false);
        tv.setPadding(this.ui.dp(this, 18.0f), this.ui.dp(this, 12.0f), this.ui.dp(this, 18.0f), this.ui.dp(this, 20.0f));
        tv.setTextIsSelectable(true);
        pageScaffold.addView(tv);
    }
}
