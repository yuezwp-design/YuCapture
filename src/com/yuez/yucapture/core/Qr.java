package com.yuez.yucapture.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Minimal QR encoder: byte mode, EC level M, versions 1-6 (<=106 bytes),
 *  mask 0. Independent implementation from the QR specification. */
public final class Qr {
    private Qr() {}

    // version -> {totalCodewords, ecPerBlock, numBlocks, remainderBits, alignmentCenter}
    private static final int[][] TABLE = {
        {26, 10, 1, 0, 0},
        {44, 16, 1, 7, 18},
        {70, 26, 1, 7, 22},
        {100, 18, 2, 7, 26},
        {134, 24, 2, 7, 30},
        {172, 16, 4, 7, 34},
    };

    private static final int[] EXP = new int[512];
    private static final int[] LOG = new int[256];
    static {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            EXP[i] = x;
            LOG[x] = i;
            x <<= 1;
            if ((x & 0x100) != 0) x ^= 0x11d;
        }
        for (int i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
    }

    private static int gfMul(int a, int b) {
        return (a == 0 || b == 0) ? 0 : EXP[LOG[a] + LOG[b]];
    }

    private static int[] rsGenerator(int degree) {
        int[] poly = {1};
        for (int i = 0; i < degree; i++) {
            int[] next = new int[poly.length + 1];
            for (int j = 0; j < poly.length; j++) {
                next[j] ^= gfMul(poly[j], EXP[i]);
                next[j + 1] ^= poly[j];
            }
            poly = next;
        }
        return poly; // coefficients highest-degree last? see rsEncode usage
    }

    public static int[] rsEncode(int[] data, int ecLen) {
        int[] gen = rsGenerator(ecLen);
        int[] res = new int[ecLen];
        for (int b : data) {
            int factor = b ^ res[0];
            System.arraycopy(res, 1, res, 0, ecLen - 1);
            res[ecLen - 1] = 0;
            if (factor != 0) {
                for (int i = 0; i < ecLen; i++) {
                    // gen[ecLen-1-i] is coefficient of x^(ecLen-1-i) excluding leading
                    res[i] ^= gfMul(gen[ecLen - 1 - i], factor);
                }
            }
        }
        return res;
    }

    /** Returns module matrix [y][x], true=dark, or null if too long. */
    public static boolean[][] encode(String text) {
        if (text == null) return null;
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        int version = -1;
        for (int v = 0; v < TABLE.length; v++) {
            int dataCw = TABLE[v][0] - TABLE[v][1] * TABLE[v][2];
            if (bytes.length + 2 <= dataCw) { version = v; break; }
        }
        if (version < 0) return null;
        int[] t = TABLE[version];
        int dataCw = t[0] - t[1] * t[2];

        // bit stream: mode 0100, length 8 bits, data, terminator, pad
        List<Boolean> bits = new ArrayList<>();
        appendBits(bits, 0b0100, 4);
        appendBits(bits, bytes.length, 8);
        for (byte b : bytes) appendBits(bits, b & 0xff, 8);
        int cap = dataCw * 8;
        for (int i = 0; i < 4 && bits.size() < cap; i++) bits.add(false);
        while (bits.size() % 8 != 0) bits.add(false);
        int[] data = new int[dataCw];
        for (int i = 0; i < bits.size() / 8; i++) {
            int v = 0;
            for (int j = 0; j < 8; j++) v = (v << 1) | (bits.get(i * 8 + j) ? 1 : 0);
            data[i] = v;
        }
        for (int i = bits.size() / 8, pad = 0; i < dataCw; i++, pad++) {
            data[i] = (pad % 2 == 0) ? 0xec : 0x11;
        }

        // split into blocks, EC, interleave
        int blocks = t[2], ecLen = t[1], perBlock = dataCw / blocks;
        int[][] blockData = new int[blocks][];
        int[][] blockEc = new int[blocks][];
        for (int i = 0; i < blocks; i++) {
            blockData[i] = new int[perBlock];
            System.arraycopy(data, i * perBlock, blockData[i], 0, perBlock);
            blockEc[i] = rsEncode(blockData[i], ecLen);
        }
        List<Boolean> all = new ArrayList<>();
        for (int i = 0; i < perBlock; i++)
            for (int b = 0; b < blocks; b++) appendBits(all, blockData[b][i], 8);
        for (int i = 0; i < ecLen; i++)
            for (int b = 0; b < blocks; b++) appendBits(all, blockEc[b][i], 8);
        for (int i = 0; i < t[3]; i++) all.add(false);

        int size = 21 + version * 4;
        boolean[][] m = new boolean[size][size];
        boolean[][] fn = new boolean[size][size];
        drawFunctionPatterns(m, fn, version);
        placeData(m, fn, all);
        drawFormat(m, fn);
        return m;
    }

    private static void appendBits(List<Boolean> bits, int value, int len) {
        for (int i = len - 1; i >= 0; i--) bits.add(((value >>> i) & 1) != 0);
    }

    private static void set(boolean[][] m, boolean[][] fn, int x, int y, boolean dark) {
        if (x < 0 || y < 0 || x >= m.length || y >= m.length) return;
        m[y][x] = dark;
        fn[y][x] = true;
    }

    private static void drawFunctionPatterns(boolean[][] m, boolean[][] fn, int version) {
        int size = m.length;
        // timing
        for (int i = 0; i < size; i++) {
            set(m, fn, i, 6, i % 2 == 0);
            set(m, fn, 6, i, i % 2 == 0);
        }
        finder(m, fn, 3, 3);
        finder(m, fn, size - 4, 3);
        finder(m, fn, 3, size - 4);
        int align = TABLE[version][4];
        if (align > 0) {
            for (int dy = -2; dy <= 2; dy++)
                for (int dx = -2; dx <= 2; dx++)
                    set(m, fn, align + dx, align + dy,
                            Math.max(Math.abs(dx), Math.abs(dy)) != 1);
        }
        // reserve format areas
        for (int i = 0; i < 9; i++) {
            if (i != 6) { set(m, fn, 8, i, false); set(m, fn, i, 8, false); }
        }
        for (int i = 0; i < 8; i++) {
            set(m, fn, size - 1 - i, 8, false);
            set(m, fn, 8, size - 1 - i, false);
        }
        set(m, fn, 8, size - 8, true); // dark module
    }

    private static void finder(boolean[][] m, boolean[][] fn, int cx, int cy) {
        for (int dy = -4; dy <= 4; dy++)
            for (int dx = -4; dx <= 4; dx++) {
                int d = Math.max(Math.abs(dx), Math.abs(dy));
                set(m, fn, cx + dx, cy + dy, d != 2 && d != 4);
            }
    }

    private static void placeData(boolean[][] m, boolean[][] fn, List<Boolean> bits) {
        int size = m.length;
        int idx = 0;
        for (int right = size - 1; right >= 1; right -= 2) {
            if (right == 6) right = 5;
            for (int vert = 0; vert < size; vert++) {
                for (int j = 0; j < 2; j++) {
                    int x = right - j;
                    boolean upward = ((right + 1) & 2) == 0;
                    int y = upward ? size - 1 - vert : vert;
                    if (!fn[y][x]) {
                        boolean bit = idx < bits.size() && bits.get(idx);
                        idx++;
                        if ((x + y) % 2 == 0) bit = !bit; // mask 0
                        m[y][x] = bit;
                    }
                }
            }
        }
    }

    private static void drawFormat(boolean[][] m, boolean[][] fn) {
        // EC level M (00), mask 0 -> data bits 00000; BCH(15,5) + mask 0x5412
        int data = 0;
        int rem = data;
        for (int i = 0; i < 10; i++) rem = (rem << 1) ^ (((rem >>> 9) & 1) * 0x537);
        int bits15 = ((data << 10) | rem) ^ 0x5412;
        int size = m.length;
        // first copy
        for (int i = 0; i <= 5; i++) set(m, fn, 8, i, bit(bits15, i));
        set(m, fn, 8, 7, bit(bits15, 6));
        set(m, fn, 8, 8, bit(bits15, 7));
        set(m, fn, 7, 8, bit(bits15, 8));
        for (int i = 9; i < 15; i++) set(m, fn, 14 - i, 8, bit(bits15, i));
        // second copy
        for (int i = 0; i < 8; i++) set(m, fn, size - 1 - i, 8, bit(bits15, i));
        for (int i = 8; i < 15; i++) set(m, fn, 8, size - 15 + i, bit(bits15, i));
        set(m, fn, 8, size - 8, true);
    }

    private static boolean bit(int v, int i) {
        return ((v >>> i) & 1) != 0;
    }
}
