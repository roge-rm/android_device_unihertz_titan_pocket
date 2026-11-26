// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput;

/**
 * When a held key fires (Shift for caps lock in ShiftLock): on its release,
 * after a hold of at least the long press timeout, with no other key pressed
 * since it went down. A short tap does nothing here, so the key stays a plain
 * sticky or held modifier for the app.
 */
public final class HotKeyHold {
    private boolean armed;

    /** Every key down. A repeat of the hot key keeps the state. */
    public void onKeyDown(boolean hotKey, boolean repeat) {
        if (hotKey && repeat) return;
        armed = hotKey;
    }

    /** Every key up. Times are the event's down and up times in ms. Returns true to fire. */
    public boolean onKeyUp(boolean hotKey, boolean canceled, long downTime, long upTime,
            long longPressMillis) {
        boolean fire = armed && hotKey && !canceled && upTime - downTime >= longPressMillis;
        armed = false;
        return fire;
    }
}
