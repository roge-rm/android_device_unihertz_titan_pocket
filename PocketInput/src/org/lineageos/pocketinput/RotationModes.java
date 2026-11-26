// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeSet;

/**
 * Per-app rotation modes, for PocketRotation in WindowManager.
 *
 * The per-user Settings.Secure string pocket_rotation_modes is "package:mode" entries joined
 * with ",", for example "com.example.game:force_landscape,org.example.reader:portrait".
 * Modes are the names below; an app that isn't listed follows the system. Bad entries are
 * skipped.
 */
public final class RotationModes {
    public static final String SETTING = "pocket_rotation_modes";

    public static final String FOLLOW = "follow";
    public static final String AUTO = "auto";
    public static final String PORTRAIT = "portrait";
    public static final String LANDSCAPE = "landscape";
    public static final String REVERSE_LANDSCAPE = "reverse_landscape";
    public static final String FORCE_PORTRAIT = "force_portrait";
    public static final String FORCE_LANDSCAPE = "force_landscape";
    public static final String FORCE_REVERSE_LANDSCAPE = "force_reverse_landscape";
    /** In the order the settings page lists them. */
    public static final String[] MODES = {FOLLOW, AUTO, PORTRAIT, LANDSCAPE, REVERSE_LANDSCAPE,
            FORCE_PORTRAIT, FORCE_LANDSCAPE, FORCE_REVERSE_LANDSCAPE};

    // ActivityInfo.SCREEN_ORIENTATION_* values, copied so this builds without android.jar.
    static final int UNSET = -2;
    static final int UNSPECIFIED = -1;
    static final int O_LANDSCAPE = 0;
    static final int O_PORTRAIT = 1;
    static final int USER = 2;
    static final int BEHIND = 3;
    static final int SENSOR = 4;
    static final int NOSENSOR = 5;
    static final int O_REVERSE_LANDSCAPE = 8;
    static final int FULL_USER = 13;

    private RotationModes() {}

    /** Parses the setting into package to mode, without "follow" entries. Never null. */
    public static Map<String, String> parse(String value) {
        if (value == null || value.isEmpty()) return Collections.emptyMap();
        Map<String, String> modes = new HashMap<>();
        for (String entry : value.split(",")) {
            int colon = entry.lastIndexOf(':');
            if (colon <= 0) continue;
            String pkg = entry.substring(0, colon).trim();
            String mode = entry.substring(colon + 1).trim();
            if (!pkg.isEmpty() && known(mode) && !FOLLOW.equals(mode)) modes.put(pkg, mode);
        }
        return Collections.unmodifiableMap(modes);
    }

    /** The setting for a map from parse, in a stable order. */
    public static String format(Map<String, String> modes) {
        StringBuilder out = new StringBuilder();
        for (String pkg : new TreeSet<>(modes.keySet())) {
            String mode = modes.get(pkg);
            if (!known(mode) || FOLLOW.equals(mode)) continue;
            if (out.length() > 0) out.append(',');
            out.append(pkg).append(':').append(mode);
        }
        return out.toString();
    }

    public static boolean known(String mode) {
        for (String m : MODES) {
            if (m.equals(mode)) return true;
        }
        return false;
    }

    /**
     * The orientation an activity gets for mode, from the one WindowManager would use.
     * Plain modes only replace requests that don't fix an orientation; Force modes replace
     * everything but BEHIND and UNSET, so translucent activities follow what's under them.
     */
    public static int apply(String mode, int orientation) {
        if (mode == null) return orientation;
        boolean free = orientation == UNSPECIFIED || orientation == USER
                || orientation == FULL_USER || orientation == NOSENSOR;
        boolean forceable = orientation != BEHIND && orientation != UNSET;
        switch (mode) {
            case AUTO: return free ? SENSOR : orientation;
            case PORTRAIT: return free ? O_PORTRAIT : orientation;
            case LANDSCAPE: return free ? O_LANDSCAPE : orientation;
            case REVERSE_LANDSCAPE: return free ? O_REVERSE_LANDSCAPE : orientation;
            case FORCE_PORTRAIT: return forceable ? O_PORTRAIT : orientation;
            case FORCE_LANDSCAPE: return forceable ? O_LANDSCAPE : orientation;
            case FORCE_REVERSE_LANDSCAPE: return forceable ? O_REVERSE_LANDSCAPE : orientation;
            default: return orientation;
        }
    }
}
