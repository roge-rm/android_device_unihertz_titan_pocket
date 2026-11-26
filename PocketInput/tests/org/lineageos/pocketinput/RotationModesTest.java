// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput;

import java.util.HashMap;
import java.util.Map;

/** Rotation mode setting format and the mode to orientation table. */
public final class RotationModesTest {
    private static int checks;
    private static void check(boolean value) {
        checks++;
        if (!value) throw new AssertionError("check " + checks);
    }

    public static void main(String[] args) {
        int u = RotationModes.UNSET, un = RotationModes.UNSPECIFIED, l = RotationModes.O_LANDSCAPE;
        int p = RotationModes.O_PORTRAIT, user = RotationModes.USER, b = RotationModes.BEHIND;
        int s = RotationModes.SENSOR, ns = RotationModes.NOSENSOR;
        int rl = RotationModes.O_REVERSE_LANDSCAPE, fu = RotationModes.FULL_USER;
        int sensorPortrait = 7, reversePortrait = 9, locked = 14;

        // No mode or follow: unchanged.
        for (int o : new int[] {u, un, l, p, user, b, s, ns, rl, fu, sensorPortrait, locked}) {
            check(RotationModes.apply(null, o) == o);
            check(RotationModes.apply(RotationModes.FOLLOW, o) == o);
            check(RotationModes.apply("bogus", o) == o);
        }
        // Plain modes replace only free requests.
        for (int o : new int[] {un, user, fu, ns}) {
            check(RotationModes.apply(RotationModes.AUTO, o) == s);
            check(RotationModes.apply(RotationModes.PORTRAIT, o) == p);
            check(RotationModes.apply(RotationModes.LANDSCAPE, o) == l);
            check(RotationModes.apply(RotationModes.REVERSE_LANDSCAPE, o) == rl);
        }
        for (int o : new int[] {u, l, p, b, s, rl, sensorPortrait, reversePortrait, locked}) {
            for (String m : new String[] {RotationModes.AUTO, RotationModes.PORTRAIT,
                    RotationModes.LANDSCAPE, RotationModes.REVERSE_LANDSCAPE}) {
                check(RotationModes.apply(m, o) == o);
            }
        }
        // Force modes replace everything but BEHIND and UNSET.
        for (int o : new int[] {un, l, p, user, s, ns, rl, fu, sensorPortrait, reversePortrait,
                locked}) {
            check(RotationModes.apply(RotationModes.FORCE_PORTRAIT, o) == p);
            check(RotationModes.apply(RotationModes.FORCE_LANDSCAPE, o) == l);
            check(RotationModes.apply(RotationModes.FORCE_REVERSE_LANDSCAPE, o) == rl);
        }
        for (String m : new String[] {RotationModes.FORCE_PORTRAIT, RotationModes.FORCE_LANDSCAPE,
                RotationModes.FORCE_REVERSE_LANDSCAPE}) {
            check(RotationModes.apply(m, b) == b);
            check(RotationModes.apply(m, u) == u);
        }

        // Parsing skips bad and follow entries.
        check(RotationModes.parse(null).isEmpty());
        check(RotationModes.parse("").isEmpty());
        Map<String, String> m = RotationModes.parse(
                "com.a:force_landscape, org.b : portrait,c:follow,:auto,d:sideways,e,f:auto");
        check(m.size() == 3);
        check(RotationModes.FORCE_LANDSCAPE.equals(m.get("com.a")));
        check(RotationModes.PORTRAIT.equals(m.get("org.b")));
        check(RotationModes.AUTO.equals(m.get("f")));
        boolean readOnly = false;
        try {
            m.put("x", RotationModes.AUTO);
        } catch (UnsupportedOperationException e) {
            readOnly = true;
        }
        check(readOnly);

        // Format is sorted and round-trips.
        Map<String, String> w = new HashMap<>();
        w.put("z.app", RotationModes.REVERSE_LANDSCAPE);
        w.put("a.app", RotationModes.AUTO);
        w.put("m.app", RotationModes.FOLLOW);
        String text = RotationModes.format(w);
        check("a.app:auto,z.app:reverse_landscape".equals(text));
        check(RotationModes.parse(text).equals(RotationModes.parse(text + ",m.app:follow")));
        check(RotationModes.format(new HashMap<>()).isEmpty());
        check(RotationModes.MODES.length == 8);

        System.out.println(checks + " rotation mode assertions passed");
    }
}
