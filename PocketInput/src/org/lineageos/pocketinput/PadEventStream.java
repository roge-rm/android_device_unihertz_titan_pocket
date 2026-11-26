// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput;

/**
 * Decodes cursor mode records from pocket_padd (pad/pad_gesture.h): three
 * little-endian int32, type, x and y. SIZE comes first with the pad's width
 * and height; DOWN, MOVE and UP carry pad units and come out as 0 to 1.
 */
public final class PadEventStream {
    public static final int RECORD_BYTES = 12;
    public static final int SIZE = 0, DOWN = 1, MOVE = 2, UP = 3;

    public interface Listener {
        void onPadDown(double x, double y);
        void onPadMove(double x, double y);
        void onPadUp();
    }

    private final Listener listener;
    private int width, height;
    private boolean down;

    public PadEventStream(Listener listener) { this.listener = listener; }

    /** Reads the record at offset. Returns false for a bad record, after which the caller should drop the connection. */
    public boolean feed(byte[] buffer, int offset) {
        int type = readInt(buffer, offset), x = readInt(buffer, offset + 4), y = readInt(buffer, offset + 8);
        if (type == SIZE) {
            if (x <= 0 || y <= 0) return false;
            width = x;
            height = y;
            return true;
        }
        if (width <= 0 || type < DOWN || type > UP) return false;
        if (type == UP) {
            if (down) listener.onPadUp();
            down = false;
        } else if (type == DOWN || down) {
            // A move with no down is ignored, a second down restarts the gesture.
            down = true;
            double nx = clamp((double) x / width), ny = clamp((double) y / height);
            if (type == DOWN) listener.onPadDown(nx, ny); else listener.onPadMove(nx, ny);
        }
        return true;
    }

    /** Connection lost: ends a live gesture. */
    public void reset() {
        if (down) listener.onPadUp();
        down = false;
        width = height = 0;
    }

    private static double clamp(double value) { return Math.max(0, Math.min(1, value)); }

    static int readInt(byte[] b, int offset) {
        return (b[offset] & 0xff) | (b[offset + 1] & 0xff) << 8 | (b[offset + 2] & 0xff) << 16
                | (b[offset + 3] & 0xff) << 24;
    }
}
