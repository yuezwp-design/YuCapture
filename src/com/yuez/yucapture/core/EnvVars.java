package com.yuez.yucapture.core;

import java.util.LinkedHashMap;
import java.util.Map;

/** API environment variables: "name=value" lines, {{name}} substitution.
 *  Kept in core (not MainActivity) so the semantics are unit-testable.
 *  Rules: blank lines and # comments are ignored; a later definition
 *  wins over an earlier one; {{ name }} with inner spaces works;
 *  values may reference other variables regardless of definition
 *  order (resolved iteratively, deep chains included);
 *  unknown variables are left verbatim so the user sees the typo.
 *  A defined variable that cannot fully expand (reference cycle,
 *  chain past the pass bound, or expansion past the size cap)
 *  throws IllegalStateException instead of silently sending the
 *  literal "{{...}}" or a half-expanded text: callers on the send
 *  path must surface that error and not send. */
public final class EnvVars {
    private EnvVars() {}

    public static Map<String, String> parse(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        if (text == null) return out;
        for (String line : text.split("\n", -1)) {
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("#")) continue;
            int eq = t.indexOf('=');
            if (eq <= 0) continue;
            String name = t.substring(0, eq).trim();
            if (name.isEmpty()) continue;
            // Value: surrounding whitespace is editor noise (a token
            // with a trailing space fails auth invisibly), so trim.
            out.put(name, t.substring(eq + 1).trim());
        }
        return out;
    }

    public static String apply(String text, String envText) {
        if (text == null) return "";
        if (envText == null || envText.isEmpty()) return text;
        return apply(text, parse(envText));
    }

    /** Expansion may grow the text by at most this much; doubling
     *  references (a={{b}}{{b}}) otherwise expand exponentially.
     *  Growth-based, so a legitimately large body containing a
     *  small {{host}} still expands. */
    private static final int MAX_GROWTH = 1048576;
    private static final int MAX_PASSES = 64;

    public static String apply(String text, Map<String, String> vars) {
        if (text == null) return "";
        if (vars == null || vars.isEmpty()) return text;
        String out = text;
        int maxOut = text.length() + MAX_GROWTH;
        java.util.Set<String> seen = new java.util.HashSet<>();
        seen.add(out);
        // Iterate so a={{b}} resolves whether a or b is defined
        // first, and deep chains (v0->v1->...->v12) fully expand
        // instead of stopping at an arbitrary shallow bound with
        // "{{v8}}" still in the text being sent.
        for (int pass = 0; pass < MAX_PASSES; pass++) {
            String next = applyOnce(out, vars, maxOut);
            if (next.equals(out)) break;
            out = next;
            if (!seen.add(out)) break; // reference cycle
        }
        String unresolved = firstDefinedPlaceholder(out, vars);
        if (unresolved != null)
            throw new IllegalStateException(
                "环境变量无法完全展开：{{" + unresolved
                + "}} 存在循环引用或嵌套过深，请检查环境变量设置");
        return out;
    }

    /** First remaining {{name}} whose name is defined, or null.
     *  Unknown names are typos left verbatim by design. */
    private static String firstDefinedPlaceholder(String text,
            Map<String, String> vars) {
        int i = 0;
        while (true) {
            int open = text.indexOf("{{", i);
            if (open < 0) return null;
            int close = text.indexOf("}}", open + 2);
            if (close < 0) return null;
            String name = text.substring(open + 2, close).trim();
            if (!name.isEmpty() && vars.containsKey(name)) return name;
            i = close + 2;
        }
    }

    private static String applyOnce(String text, Map<String, String> vars,
            int maxOut) {
        StringBuilder sb = null;
        int i = 0, last = 0, n = text.length();
        while (i < n) {
            int open = text.indexOf("{{", i);
            if (open < 0) break;
            int close = text.indexOf("}}", open + 2);
            if (close < 0) break;
            String name = text.substring(open + 2, close).trim();
            String val = name.isEmpty() ? null : vars.get(name);
            if (val == null) { i = close + 2; continue; }
            if (sb == null) sb = new StringBuilder(n);
            // Doubling references (a={{b}}{{b}}) expand exponentially
            // across passes; past the growth cap this is an explicit
            // error, not a silently half-expanded text.
            if (sb.length() + (open - last) + val.length() > maxOut)
                throw new IllegalStateException(
                    "环境变量展开后过大（超过上限 " + maxOut
                    + " 字符），请检查环境变量是否互相倍增引用");
            sb.append(text, last, open).append(val);
            last = close + 2;
            i = last;
        }
        if (sb == null) return text;
        if (sb.length() + (n - last) > maxOut)
            throw new IllegalStateException(
                "环境变量展开后过大（超过上限 " + maxOut
                + " 字符），请检查环境变量是否互相倍增引用");
        return sb.append(text, last, n).toString();
    }

    /** Serialize back to "name=value" lines (import merge). */
    public static String format(Map<String, String> vars) {
        StringBuilder sb = new StringBuilder();
        if (vars != null) for (Map.Entry<String, String> e : vars.entrySet()) {
            String k = e.getKey(), v = e.getValue();
            // A newline in a value injected phantom variables on
            // re-parse; a null value became the literal text
            // "null". Skip unrepresentable rows.
            if (k == null || v == null || k.trim().isEmpty()
                    || k.indexOf('=') >= 0 || k.indexOf('\n') >= 0
                    || k.indexOf('\r') >= 0 || k.trim().startsWith("#")
                    || v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0)
                continue;
            if (sb.length() > 0) sb.append('\n');
            sb.append(k).append('=').append(v);
        }
        return sb.toString();
    }
}
