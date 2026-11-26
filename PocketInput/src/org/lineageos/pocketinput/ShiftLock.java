// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput;

import java.util.HashSet;
import java.util.Set;

/**
 * Caps lock on the Pocket keyboard. Holding Shift for the long press timeout with no other
 * key toggles it; a tap stays the app's one-shot sticky Shift and Shift with a letter types
 * one capital. On a toggle the IME keeps the Shift up from the app and clears SHIFT_META in
 * the editor. While locked, letter keys without Alt, Ctrl or Meta go to the app again with
 * caps lock in their meta state, so the keyboard's key map gives the capital.
 */
public final class ShiftLock {
    /** KeyEvent.META_SHIFT_MASK, copied so this builds without android.jar. */
    public static final int SHIFT_META = 0x01 | 0x40 | 0x80;
    /** KeyEvent.META_CAPS_LOCK_ON. */
    public static final int CAPS_LOCK_META = 0x100000;

    private final HotKeyHold hold = new HotKeyHold();
    private final Set<Integer> resent = new HashSet<>();
    private boolean locked;

    public boolean locked() {
        return locked;
    }

    /**
     * Every key down from the Pocket keyboard. letter is true when caps lock changes the
     * key's character. Returns true when the IME should send it on with CAPS_LOCK_META.
     */
    public boolean onKeyDown(int keyCode, boolean shift, boolean repeat, boolean letter,
            int modifiers) {
        hold.onKeyDown(shift, repeat);
        if (shift) return false;
        boolean other = (modifiers & (KeyboardSettings.ALT | KeyboardSettings.CTRL
                | KeyboardSettings.META)) != 0;
        if (locked && letter && !other) {
            resent.add(keyCode);
            return true;
        }
        if (!repeat) resent.remove(keyCode);
        return false;
    }

    /** Every key up from the Pocket keyboard. */
    public Up onKeyUp(int keyCode, boolean shift, boolean canceled, long downTime, long upTime,
            long longPressMillis) {
        if (hold.onKeyUp(shift, canceled, downTime, upTime, longPressMillis)) {
            locked = !locked;
            return Up.TOGGLED;
        }
        return resent.remove(keyCode) ? Up.RESEND : Up.PASS;
    }

    /** Turns the lock off, for example when the IME goes away. */
    public void reset() {
        locked = false;
        resent.clear();
    }

    public enum Up {
        /** Let it through. */
        PASS,
        /** Its down was resent with caps lock: send the up the same way. */
        RESEND,
        /** The lock toggled: keep the up from the app and clear Shift in the editor. */
        TOGGLED
    }
}
