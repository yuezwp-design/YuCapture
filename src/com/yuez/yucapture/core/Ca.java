package com.yuez.yucapture.core;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;
import javax.net.ssl.*;

/**
 * Local root CA (EC P-256, generated on device) + per-host leaf issuing.
 * Private key stays in the app-private directory; exported only as password-protected PKCS12 on explicit user action.
 */
public final class Ca {
    private final File dir;
    // Immutable (keys, cert, generation) snapshot swapped as one volatile
    // reference: concurrent serverContext()/exportP12() readers can never
    // observe a torn pair (new cert with old key) while regenerate() /
    // importP12() replaces the CA on another thread.
    private static final class Material {
        final KeyPair keys; final X509Certificate cert; final long generation;
        Material(KeyPair keys, X509Certificate cert, long generation) {
            this.keys = keys; this.cert = cert; this.generation = generation;
        }
    }
    private volatile Material material;
    private long nextGeneration = 1; // guarded by this
    static final int LEAF_CACHE_MAX = 256;
    // Access-ordered LRU, all access synchronized on the map itself; leaf
    // generation happens outside the lock so handshakes don't serialize.
    private static final class LeafEntry {
        final SSLContext ctx; final long notAfter;
        LeafEntry(SSLContext ctx, long notAfter) { this.ctx = ctx; this.notAfter = notAfter; }
    }
    private final Map<String, LeafEntry> leafCache =
            new LinkedHashMap<String, LeafEntry>(64, 0.75f, true);

    public Ca(File dir) { this.dir = dir; }

    public static void ensureProvider() {
        // Android ships a stripped "BC" provider without EC; replace it with
        // the full BouncyCastle bundled in the APK.
        Provider existing = Security.getProvider("BC");
        if (existing instanceof BouncyCastleProvider) return;
        if (existing != null) Security.removeProvider("BC");
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
    }

    /** Load the persisted CA, creating one on first use. A corrupt,
     *  mismatched (key != cert), non-EC or expired on-disk pair falls back
     *  to a freshly generated CA instead of crashing every caller
     *  (ensureCa is on the UI path). Fast path: once loaded, repeat calls
     *  are a volatile read — no file IO / re-parse per render. */
    public volatile boolean regeneratedAfterCorruption = false;
    public void loadOrCreate() throws Exception {
        if (material != null) return;
        synchronized (this) {
            if (material != null) return;
            ensureProvider();
            if (!dir.exists()) dir.mkdirs();
            File keyF = new File(dir, "ca-key.pkcs8");
            File certF = new File(dir, "ca-cert.der");
            if (keyF.exists() ^ certF.exists()) {
                // Half a pair: preserve survivor, flag corruption, never
                // silently swap the trust anchor users already installed.
                try {
                    if (keyF.exists()) java.nio.file.Files.copy(keyF.toPath(),
                        new File(dir, "ca-key.pkcs8.bak").toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    if (certF.exists()) java.nio.file.Files.copy(certF.toPath(),
                        new File(dir, "ca-cert.der.bak").toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } catch (Exception ignored) {}
                regeneratedAfterCorruption = true;
            }
            if (keyF.exists() && certF.exists()) {
                try {
                    byte[] kb = readAll(keyF, 256 * 1024);
                    PrivateKey pk = KeyFactory.getInstance("EC", "BC")
                            .generatePrivate(new PKCS8EncodedKeySpec(kb));
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    X509Certificate cert;
                    try (InputStream in = new FileInputStream(certF)) {
                        cert = (X509Certificate) cf.generateCertificate(in);
                    }
                    validateCa(cert, pk);
                    install(new KeyPair(cert.getPublicKey(), pk), cert);
                    return;
                } catch (Exception bad) {
                    // Preserve broken pair as .bak before regenerating so
                    // the old trust anchor is recoverable / diagnosable.
                    try {
                        java.nio.file.Files.copy(keyF.toPath(),
                            new File(dir, "ca-key.pkcs8.bak").toPath(),
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                        java.nio.file.Files.copy(certF.toPath(),
                            new File(dir, "ca-cert.der.bak").toPath(),
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    } catch (Exception ignored) {}
                    regeneratedAfterCorruption = true;
                }
            }
            regenerateLocked();
        }
    }

    public synchronized void regenerate() throws Exception {
        regenerateLocked();
    }

    private void regenerateLocked() throws Exception {
        ensureProvider();
        if (!dir.exists()) dir.mkdirs();
        KeyPair keys = ecKeyPair();
        X500Name name = new X500Name("CN=YuCapture CA,O=YuCapture,C=CN");
        long now = System.currentTimeMillis();
        Date from = new Date(now - 86400000L);
        Date to = new Date(now + 10L * 365 * 86400000L);
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                name, serial(), from, to, name, keys.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false,
                new SubjectKeyIdentifier(sha1(keys.getPublic().getEncoded())));
        X509Certificate cert = sign(b, keys.getPrivate());
        // Persist before swapping the in-memory snapshot: a write failure
        // leaves the previous CA fully usable.
        writeAll(new File(dir, "ca-key.pkcs8"), keys.getPrivate().getEncoded());
        writeAll(new File(dir, "ca-cert.der"), cert.getEncoded());
        install(keys, cert);
    }

    /** Swap in a new CA snapshot and drop leaves signed by the old one.
     *  Caller must hold this object's monitor. */
    private void install(KeyPair keys, X509Certificate cert) {
        material = new Material(keys, cert, nextGeneration++);
        synchronized (leafCache) { leafCache.clear(); }
    }

    private Material snapshot() {
        Material m = material;
        if (m == null) throw new IllegalStateException("CA not loaded");
        return m;
    }

    /** Full CA validation shared by import and on-disk load: X.509 CA cert,
     *  currently valid, EC key pair, and private key provably matching the
     *  cert's public key (sign/verify probe — an RSA or mismatched pair
     *  would only fail later, per-host, inside leaf signing). */
    static void validateCa(X509Certificate cert, PrivateKey pk) throws Exception {
        if (cert == null) throw new IllegalArgumentException("没有 X509 证书");
        if (pk == null) throw new IllegalArgumentException("没有私钥");
        if (cert.getBasicConstraints() < 0)
            throw new IllegalArgumentException("该证书不是 CA 证书（basicConstraints 非 CA）");
        // keyUsage present without keyCertSign: strict verifiers reject
        // every leaf this CA signs, which looked like "decrypt always
        // fails". Absent keyUsage means all usages (RFC 5280), allowed.
        boolean[] ku = cert.getKeyUsage();
        if (ku != null && (ku.length <= 5 || !ku[5]))
            throw new IllegalArgumentException(
                    "CA 证书 keyUsage 缺少 keyCertSign，不能签发叶子证书");
        // SHA1/MD5-signed CA certs are rejected by modern verifiers even
        // as trust anchors in some stacks; fail at import with a reason
        // instead of per-host handshake failures later.
        String sigAlg = cert.getSigAlgName() == null ? ""
                : cert.getSigAlgName().toUpperCase(Locale.ROOT);
        // OID check too: BC-converted EC certs report getSigAlgName()
        // as plain "ECDSA" even when signed with SHA1.
        String sigOid = cert.getSigAlgOID() == null ? "" : cert.getSigAlgOID();
        boolean weakSig = sigAlg.contains("SHA1") || sigAlg.contains("SHA-1")
                || sigAlg.contains("MD5") || sigAlg.contains("MD2")
                || sigOid.equals("1.2.840.10045.4.1")   // SHA1withECDSA
                || sigOid.equals("1.2.840.10040.4.3")   // SHA1withDSA
                || sigOid.equals("1.2.840.113549.1.1.5") // SHA1withRSA
                || sigOid.equals("1.2.840.113549.1.1.4") // MD5withRSA
                || sigOid.equals("1.2.840.113549.1.1.2"); // MD2withRSA
        if (weakSig)
            throw new IllegalArgumentException(
                    "CA 证书签名算法太弱（" + cert.getSigAlgName()
                    + "/" + sigOid + "），请用 SHA256 重新签发");
        cert.checkValidity(); // expired / not-yet-valid -> CertificateException
        if (!"EC".equals(pk.getAlgorithm())
                || !"EC".equals(cert.getPublicKey().getAlgorithm()))
            throw new IllegalArgumentException("CA 密钥必须是 EC（当前私钥 "
                    + pk.getAlgorithm() + " / 公钥 "
                    + cert.getPublicKey().getAlgorithm() + "）");
        // A weak-curve CA (P-192/P-224 from an imported p12) would sign
        // every leaf with a breakable key; require >=256-bit field.
        if (cert.getPublicKey() instanceof java.security.interfaces.ECPublicKey) {
            int bits = ((java.security.interfaces.ECPublicKey) cert.getPublicKey())
                    .getParams().getCurve().getField().getFieldSize();
            if (bits < 256)
                throw new IllegalArgumentException("CA 曲线太弱（" + bits + " 位，需 >=256）");
        }
        byte[] probe = "YuCapture CA key check".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("SHA256withECDSA", "BC");
        signer.initSign(pk);
        signer.update(probe);
        byte[] sig = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withECDSA", "BC");
        verifier.initVerify(cert.getPublicKey());
        verifier.update(probe);
        if (!verifier.verify(sig))
            throw new IllegalArgumentException("私钥与证书公钥不匹配");
    }

    public X509Certificate cert() {
        Material m = material;
        return m == null ? null : m.cert;
    }

    public byte[] certDer() throws Exception { return snapshot().cert.getEncoded(); }

    public String certPem() throws Exception {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                .encodeToString(snapshot().cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    /** Android system CA store filename: <subject_hash_old>.0 */
    public String systemCaFileName() throws Exception {
        // OpenSSL subject_hash_old = MD5 of DER subject name, little-endian first 4 bytes.
        byte[] subj = snapshot().cert.getSubjectX500Principal().getEncoded();
        byte[] md = MessageDigest.getInstance("MD5").digest(subj);
        long v = (md[0] & 0xffL) | ((md[1] & 0xffL) << 8) | ((md[2] & 0xffL) << 16) | ((md[3] & 0xffL) << 24);
        return String.format(Locale.ROOT, "%08x.0", v);
    }

    /** Export CA (cert+key) as PKCS12 with a user-chosen password.
     *  Only ever called from an explicit user action with password entry. */
    public byte[] exportP12(char[] password) throws Exception {
        ensureProvider();
        Material m = snapshot();
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null, null);
        ks.setKeyEntry("yucapture-ca", m.keys.getPrivate(), password,
                new java.security.cert.Certificate[]{m.cert});
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        ks.store(o, password);
        return o.toByteArray();
    }

    /** Import a CA from a PKCS12 file (cert+key), replacing the current CA.
     *  Validates CA basicConstraints, current validity, EC keys and
     *  private/public key match before touching disk or memory, so a bad
     *  import leaves the previous CA fully intact; leaf cache is cleared. */
    public synchronized void importP12(byte[] data, char[] password) throws Exception {
        if (data == null || data.length == 0 || data.length > 1024 * 1024)
            throw new IllegalArgumentException("p12 文件为空或过大（>1MB）");
        ensureProvider();
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(new ByteArrayInputStream(data), password);
        PrivateKey pk = null;
        X509Certificate cert = null;
        Exception lastErr = null;
        Enumeration<String> en = ks.aliases();
        while (en.hasMoreElements()) {
            String a = en.nextElement();
            if (!ks.isKeyEntry(a)) continue;
            try {
                PrivateKey k = (PrivateKey) ks.getKey(a, password);
                java.security.cert.Certificate c = ks.getCertificate(a);
                if (!(c instanceof X509Certificate)) continue;
                validateCa((X509Certificate) c, k);
                pk = k; cert = (X509Certificate) c; break;
            } catch (Exception e) { lastErr = e; }
        }
        if (cert == null) throw new IllegalArgumentException(
                "p12 中没有可用的 CA 私钥条目" + (lastErr != null ? "：" + lastErr.getMessage() : ""));
        if (!dir.exists()) dir.mkdirs();
        writeAll(new File(dir, "ca-key.pkcs8"), pk.getEncoded());
        writeAll(new File(dir, "ca-cert.der"), cert.getEncoded());
        install(new KeyPair(cert.getPublicKey(), pk), cert);
    }

    /** SSLContext presenting a leaf cert for host, signed by our CA.
     *  Reads one immutable CA snapshot (no torn cert/key pair if the CA is
     *  regenerated/imported concurrently); the leaf is cached only if the
     *  CA generation is still current when generation finishes, and the
     *  cache is LRU-capped so host churn cannot grow it without bound. */
    public SSLContext serverContext(String host) throws Exception {
        return serverContext(host, null);
    }
    /** Leaf context with caller trust managers (mTLS test origins). */
    public SSLContext serverContext(String host, javax.net.ssl.TrustManager[] tms) throws Exception {
        // Host goes into cert CN/SAN: reject anything that is not a
        // plain hostname or IP literal (RDN injection / broken leaf).
        host = normalizeLeafHost(host);
        if (tms == null) synchronized (leafCache) {
            LeafEntry hit = leafCache.get(host);
            // Cached leaves expire (364d / CA expiry): serving an expired
            // leaf from cache breaks every handshake for that host until
            // restart. Evict a day early and regenerate.
            if (hit != null && hit.notAfter > System.currentTimeMillis() + 86400000L)
                return hit.ctx;
            if (hit != null) leafCache.remove(host);
        }
        Material m = snapshot();
        if (m.cert.getNotAfter().getTime() <= System.currentTimeMillis())
            throw new IllegalStateException("CA 证书已过期，请重新生成或导入 CA 后再解密");
        KeyPair kp = leafKeyPair();
        X500Name issuer = X500Name.getInstance(m.cert.getSubjectX500Principal().getEncoded());
        // CN is capped at 64 chars (ub-common-name): a long hostname
        // in CN makes strict verifiers reject the leaf; SAN carries
        // the real name, so fall back to a fixed CN past the cap.
        X500Name subject = new X500Name(
                "CN=" + (host.length() <= 64 ? host : "YuCapture"));
        long now = System.currentTimeMillis();
        long leafNotAfter = Math.min(now + 364L * 86400000L, m.cert.getNotAfter().getTime());
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                issuer, serial(), new Date(now - 86400000L),
                new Date(leafNotAfter), subject, kp.getPublic());
        GeneralNames san = isIp(host)
                ? new GeneralNames(new GeneralName(GeneralName.iPAddress, host))
                : new GeneralNames(new GeneralName(GeneralName.dNSName, host));
        b.addExtension(Extension.subjectAlternativeName, false, san);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature));
        b.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        b.addExtension(Extension.authorityKeyIdentifier, false,
                new AuthorityKeyIdentifier(sha1(m.keys.getPublic().getEncoded())));
        X509Certificate leaf = sign(b, m.keys.getPrivate());
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("leaf", kp.getPrivate(), new char[0],
                new java.security.cert.Certificate[]{leaf, m.cert});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, new char[0]);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), tms, new SecureRandom());
        Material current = material;
        if (tms == null && current != null && current.generation == m.generation) {
            synchronized (leafCache) {
                // Another thread may have won the race; keep the first.
                LeafEntry prev = leafCache.get(host);
                if (prev != null && prev.notAfter > System.currentTimeMillis() + 86400000L)
                    return prev.ctx;
                leafCache.put(host, new LeafEntry(ctx, leafNotAfter));
                while (leafCache.size() > LEAF_CACHE_MAX) {
                    Iterator<String> it = leafCache.keySet().iterator();
                    it.next(); it.remove(); // eldest (access-ordered)
                }
            }
        }
        return ctx;
    }

    /** Canonical leaf host: CONNECT/SNI may carry case, a trailing dot
     *  or [IPv6] brackets; SAN/cache must use one form or verification
     *  and cache lookups miss. Rejects label shapes a verifier would
     *  refuse anyway (empty/overlong labels, leading/trailing hyphen,
     *  dotted-quad lookalikes with bad octets). Underscore LAN names
     *  stay allowed (best-effort leaf). */
    static String normalizeLeafHost(String host) {
        if (host == null) throw new IllegalArgumentException("bad host for leaf cert");
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]") && h.length() > 2)
            h = h.substring(1, h.length() - 1);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.isEmpty() || h.length() > 253)
            throw new IllegalArgumentException("bad host for leaf cert");
        if (h.contains(":")) {
            // Real IPv6 validation (incl. ::ffff:1.2.3.4 mapped form,
            // which the old [0-9a-f:] regex rejected): malformed
            // literals like 1::2::3 or 12345::1 used to pass here and
            // only blow up inside leaf generation.
            if (!h.matches("[0-9a-f:.]{2,45}"))
                throw new IllegalArgumentException("bad host for leaf cert");
            try {
                // getByName collapses ::ffff:1.2.3.4 to Inet4Address;
                // a colon literal that parses at all is a valid v6 form.
                java.net.InetAddress.getByName(h);
            } catch (java.net.UnknownHostException e) {
                throw new IllegalArgumentException("bad host for leaf cert");
            }
            // Embedded dotted quad (::ffff:01.2.3.4) must be strict too.
            int lastColon = h.lastIndexOf(':');
            String tail = h.substring(lastColon + 1);
            if (tail.contains(".") && !isIp(tail))
                throw new IllegalArgumentException("bad host for leaf cert");
            return h;
        }
        if (!h.matches("[a-z0-9._-]+") || h.contains("..")
                || h.startsWith(".") || h.endsWith("."))
            throw new IllegalArgumentException("bad host for leaf cert");
        boolean allNumeric = true;
        for (String label : h.split("\\.")) {
            if (label.isEmpty() || label.length() > 63
                    || label.startsWith("-") || label.endsWith("-"))
                throw new IllegalArgumentException("bad host for leaf cert");
            // inet_aton forms (0x7f.1, 0x7f000001) are IP lookalikes,
            // not DNS names a verifier accepts in a SAN.
            if (!label.matches("[0-9]+")
                    && !label.matches("0x[0-9a-f]+")) allNumeric = false;
        }
        // All-numeric hosts must be a strict dotted quad: 999.1.1.1,
        // 01.2.3.4 (leading zero = octal to some parsers), 1.2.3 and
        // 1.2.3.4.5 are neither valid IP SANs nor sane DNS SANs, and
        // strict verifiers reject the leaf.
        if (allNumeric && !isIp(h))
            throw new IllegalArgumentException("bad host for leaf cert");
        return h;
    }

    /** Test/diagnostic hook: current leaf-cache occupancy. */
    public int leafCacheSize() { synchronized (leafCache) { return leafCache.size(); } }

    private X509Certificate sign(JcaX509v3CertificateBuilder b, PrivateKey key) throws Exception {
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA")
                .setProvider("BC").build(key);
        X509CertificateHolder h = b.build(signer);
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(h);
    }

    /** Leaf key must be usable by the platform TLS stack (Conscrypt on
     *  Android cannot use BouncyCastle EC private keys for server handshake),
     *  so generate it with the default provider, not BC. */
    private static KeyPair leafKeyPair() throws Exception {
        // BC is inserted at position 1 by ensureProvider(), so a plain
        // getInstance("EC") would still return a BC key Conscrypt cannot use.
        for (String prov : new String[]{"AndroidOpenSSL", "Conscrypt"}) {
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC", prov);
                g.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
                return g.generateKeyPair();
            } catch (Exception ignored) {}
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        if (!"BC".equals(g.getProvider().getName())) {
            g.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
            return g.generateKeyPair();
        }
        return ecKeyPair();
    }

    private static KeyPair ecKeyPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "BC");
        g.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        return g.generateKeyPair();
    }

    private static BigInteger serial() {
        return new BigInteger(64, new SecureRandom()).add(BigInteger.ONE);
    }

    private static byte[] sha1(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(in);
    }

    static boolean isIp(String h) {
        if (h.contains(":")) return h.matches("[0-9a-fA-F:.]+");
        String[] p = h.split("\\.", -1);
        if (p.length != 4) return false;
        for (String x : p) {
            if (x.isEmpty() || x.length() > 3) return false;
            // Strict decimal octet: digits only, no sign, no leading
            // zero (01 is octal to inet_aton-style parsers).
            if (!x.matches("0|[1-9][0-9]*")) return false;
            if (Integer.parseInt(x) > 255) return false;
        }
        return true;
    }

    /** Capped read: a corrupt/huge on-disk CA file must fall back to
     *  regeneration (loadOrCreate catches), not OOM the process. */
    private static byte[] readAll(File f, int cap) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            byte[] buf = new byte[8192]; int r;
            while ((r = in.read(buf)) != -1) {
                if (r > cap - o.size()) throw new IOException("file too large: " + f.getName());
                o.write(buf, 0, r);
            }
            return o.toByteArray();
        }
    }

    /** Atomic per-file write (temp + rename, owner-only perms): a kill
     *  mid-write cannot truncate the CA key/cert. A torn key/cert *pair*
     *  across the two files is still possible after a crash between them;
     *  loadOrCreate's validation detects that and regenerates. */
    private static void writeAll(File f, byte[] data) throws IOException {
        File tmp = new File(f.getParentFile(), f.getName() + ".tmp-"
                + Thread.currentThread().getId() + "-" + System.nanoTime());
        boolean ok = false;
        try {
            try (FileOutputStream o = new FileOutputStream(tmp)) {
                o.write(data);
                o.getFD().sync();
            }
            tmp.setReadable(false, false); tmp.setReadable(true, true);
            tmp.setWritable(false, false); tmp.setWritable(true, true);
            if (!tmp.renameTo(f)) {
                if (f.exists() && !f.delete())
                    throw new IOException("cannot replace " + f.getName());
                if (!tmp.renameTo(f))
                    throw new IOException("rename failed for " + f.getName());
            }
            ok = true;
        } finally {
            if (!ok) tmp.delete();
        }
    }
}
