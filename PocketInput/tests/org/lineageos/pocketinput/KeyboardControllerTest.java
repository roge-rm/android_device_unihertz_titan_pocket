// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Executable behavior scenarios, independent of Android and actual key capture. */
public final class KeyboardControllerTest {
    private static final class Rig implements KeyboardController.Clock, KeyboardController.Sink {
        long time = 1000;
        final List<String> events = new ArrayList<>();
        final KeyboardController controller;
        Rig(KeyboardSettings settings) {
            controller = new KeyboardController(settings, this, this);
            controller.setInteractive(true);
            controller.setContext(true, false, true);
        }
        public long uptimeMillis() { return time; }
        public void setBacklight(boolean on) { events.add("light:" + on); }
        public void moveCursor(int steps) { events.add("cursor:" + steps); }
        public void scroll(double delta) { events.add("scroll"); }
        public void runShortcut(String action) { events.add("shortcut:" + action); }
        void swipe() {
            controller.onPadDown(true, 7, 1, 0.2, 0.4);
            controller.onPadMove(7, 1, 0.4, 0.5);
            controller.onPadUp();
        }
    }
    private static int checks;
    private static void check(boolean value) {
        checks++;
        if (!value) throw new AssertionError("check " + checks);
    }
    private static KeyboardSettings mode(KeyboardSettings.SwipeMode mode) {
        return new KeyboardSettings(mode, true, 3500, 250, 0.08, new HashMap<>());
    }
    public static void main(String[] args) throws Exception {
        Rig r = new Rig(KeyboardSettings.defaults());
        r.swipe(); check(r.events.isEmpty()); // User's default is swiping off.
        check(!r.controller.onKeyDown(false, 29, 0, false));
        check(r.events.isEmpty());
        check(!r.controller.onKeyDown(true, 29, 0, false));
        check(r.events.equals(List.of("light:true"))); // Same event, no delayed-on timer.
        check(r.controller.nextLightDeadlineMillis() == 4500);
        r.time = 4499; r.controller.onTimer(); check(r.events.size() == 1);
        r.controller.onKeyDown(true, 29, 0, true); // Typing extends, never toggles light.
        check(r.controller.nextLightDeadlineMillis() == 7999);
        r.time = 7999; r.controller.onTimer(); check(r.events.equals(List.of("light:true", "light:false")));
        check(r.controller.nextLightDeadlineMillis() == -1);
        r.controller.onKeyDown(true, 29, 0, false);
        r.controller.setInteractive(false); check(r.events.get(r.events.size()-1).equals("light:false"));
        int old = r.events.size(); r.controller.onKeyDown(true, 29, 0, false);check(r.events.size()==old);
        r.controller.setInteractive(true);
        r.controller.setSettings(new KeyboardSettings(KeyboardSettings.SwipeMode.OFF, false, 500, 0, 0.1, Map.of()));
        r.controller.onKeyDown(true, 29, 0, false);check(r.events.size()==old);

        r = new Rig(mode(KeyboardSettings.SwipeMode.CURSOR));
        r.swipe(); check(r.events.equals(List.of("cursor:2")));
        r.events.clear();
        r.controller.onPadDown(true, 7, 1, 0.5, 0.5);
        r.controller.onPadMove(7, 1, 0.3, 0.5); check(r.events.equals(List.of("cursor:-2")));
        r.events.clear();r.controller.onPadMove(7, 2, 0.2, 0.5);r.controller.onPadMove(7, 1, 0.1, 0.5);check(r.events.isEmpty());
        r.controller.setContext(true, true, true);r.swipe();check(r.events.isEmpty());
        r.controller.setContext(true, false, false);r.swipe();check(r.events.isEmpty());
        r.controller.setContext(false, false, true);r.swipe();check(r.events.isEmpty());
        r.controller.setContext(true, false, true);
        r.controller.onPadDown(true,7,1,0.2,0.4);
        r.controller.setContext(true,false,true); // New editor, same flags: no leaked motion.
        r.controller.onPadMove(7,1,0.4,0.5);check(r.events.isEmpty());
        r.controller.onKeyDown(true,29,0,false);r.events.clear();r.swipe();check(r.events.isEmpty());
        r.time+=249;r.swipe();check(r.events.isEmpty());
        r.time++;r.swipe();check(r.events.equals(List.of("cursor:2")));
        r.events.clear();r.controller.onPadDown(true,7,1,0.1,0.5);r.controller.onPadMove(7,1,0.9,0.5);check(r.events.isEmpty());
        r.controller.onPadDown(false,7,1,0.1,0.5);r.controller.onPadMove(7,1,0.3,0.5);check(r.events.isEmpty());
        r.controller.onPadDown(true,7,1,Double.NaN,0.5);r.controller.onPadMove(7,1,0.3,0.5);check(r.events.isEmpty());
        r.controller.onPadDown(true,7,1,0.1,0.5);r.controller.onPadMove(8,1,0.3,0.5);check(r.events.isEmpty());
        r.controller.setSettings(mode(KeyboardSettings.SwipeMode.SCROLL));r.swipe();check(r.events.equals(List.of("scroll")));

        r = new Rig(KeyboardSettings.defaults());
        r.controller.setLightingPermitted(false);
        r.controller.onKeyDown(true,29,0,false);check(r.events.isEmpty());
        r.controller.setLightingPermitted(true);check(r.events.isEmpty());
        r.controller.onKeyDown(true,29,0,false);check(r.events.equals(List.of("light:true")));
        r.controller.setLightingPermitted(false);check(r.events.equals(List.of("light:true","light:false")));
        check(r.controller.nextLightDeadlineMillis()==-1);

        Map<KeyboardSettings.Chord,String> bindings = new HashMap<>();
        bindings.put(new KeyboardSettings.Chord(29,KeyboardSettings.ALT),"open-notes");
        KeyboardSettings s = new KeyboardSettings(KeyboardSettings.SwipeMode.OFF,true,3500,250,0.08,bindings);
        bindings.clear();check(s.shortcuts.size()==1); // Caller cannot mutate active bindings.
        r = new Rig(s);
        check(r.controller.onKeyDown(true,29,KeyboardSettings.ALT,false));
        check(r.controller.onKeyDown(true,29,KeyboardSettings.ALT,true));
        check(r.events.equals(List.of("light:true","shortcut:open-notes")));
        check(r.controller.onKeyUp(true,29));check(!r.controller.onKeyUp(true,29));
        r.controller.setContext(true,true,true);check(!r.controller.onKeyDown(true,29,KeyboardSettings.ALT,false));
        r.controller.setContext(true,false,false);check(!r.controller.onKeyDown(true,29,KeyboardSettings.ALT,false));
        r.controller.setContext(true,false,true);check(!r.controller.onKeyDown(true,29,KeyboardSettings.ALT,true));
        check(!r.controller.onKeyDown(true,29,16,false));
        for (long timeout : new long[]{-1,0,499,30001,Long.MAX_VALUE}) {
            boolean rejected=false;
            try { new KeyboardSettings(KeyboardSettings.SwipeMode.OFF,true,timeout,250,0.08,Map.of()); }
            catch(IllegalArgumentException expected) { rejected=true; }
            check(rejected);
        }
        String encoded = KeyboardSettingsCodec.encode(s);
        KeyboardSettings decoded = KeyboardSettingsCodec.decode(encoded);
        check(encoded.equals(KeyboardSettingsCodec.encode(decoded)));
        check(decoded.shortcuts.equals(s.shortcuts));
        check(KeyboardSettingsCodec.decode(KeyboardSettingsCodec.encode(KeyboardSettings.defaults())).swipeMode == KeyboardSettings.SwipeMode.OFF);
        String[] invalid = {encoded+"schema=1\n", encoded.replace("schema=1", "schema=2"),
                encoded.replace("lighting=true", "lighting=maybe"), encoded.replace("cursor_step=0.08", "cursor_step=NaN"),
                encoded+"unknown=value\n", encoded+"shortcut.29.2=other\n", "schema=1\n", "x".repeat(65537)};
        for (String value : invalid) {
            boolean rejected=false;
            try { KeyboardSettingsCodec.decode(value); } catch (IllegalArgumentException expected) { rejected=true; }
            check(rejected);
        }
        java.nio.file.Path light = java.nio.file.Files.createTempDirectory("pocket-light-");
        try {
            java.nio.file.Files.writeString(light.resolve("max_brightness"), "255\n");
            java.nio.file.Files.writeString(light.resolve("brightness"), "0");
            KeyboardLightWriter writer = new KeyboardLightWriter(light);
            writer.set(true);check(java.nio.file.Files.readString(light.resolve("brightness")).equals("255"));
            writer.set(false);check(java.nio.file.Files.readString(light.resolve("brightness")).equals("0"));
            java.nio.file.Files.writeString(light.resolve("max_brightness"), "0");
            boolean rejected=false;try { writer.set(true); } catch(java.io.IOException expected) { rejected=true; }
            check(rejected);
            java.nio.file.Files.writeString(light.resolve("max_brightness"), "255");
            java.nio.file.Files.delete(light.resolve("brightness"));
            rejected=false;try { writer.set(true); } catch(java.io.IOException expected) { rejected=true; }
            check(rejected && !java.nio.file.Files.exists(light.resolve("brightness")));
        } finally {
            java.nio.file.Files.deleteIfExists(light.resolve("brightness"));
            java.nio.file.Files.deleteIfExists(light.resolve("max_brightness"));
            java.nio.file.Files.delete(light);
        }
        padStream();
        hotKeyHold();
        shiftLock();
        symKey();
        System.out.println(checks+" keyboard behavior assertions passed");
    }

    private static byte[] record(int type, int x, int y) {
        return java.nio.ByteBuffer.allocate(PadEventStream.RECORD_BYTES)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(type).putInt(x).putInt(y).array();
    }
    /** pocket_padd cursor records into the controller, as PocketInputRuntime wires them. */
    private static void padStream() {
        // The same bytes pad_gesture_test.cpp checks encodeRecord against.
        byte[] size = {0, 0, 0, 0, (byte) 0xd0, 2, 0, 0, 0x68, 1, 0, 0};
        byte[] move = {2, 0, 0, 0, 0x2c, 1, 0, 0, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff};
        check(KeyboardSettings.padProperty(KeyboardSettings.SwipeMode.OFF).equals("0")
                && KeyboardSettings.padProperty(KeyboardSettings.SwipeMode.SCROLL).equals("1")
                && KeyboardSettings.padProperty(KeyboardSettings.SwipeMode.CURSOR).equals("2"));
        check(PadEventStream.readInt(size, 4) == 720 && PadEventStream.readInt(size, 8) == 360);
        check(PadEventStream.readInt(move, 0) == PadEventStream.MOVE && PadEventStream.readInt(move, 8) == -1);
        Rig r = new Rig(mode(KeyboardSettings.SwipeMode.CURSOR));
        List<String> seen = new ArrayList<>();
        PadEventStream stream = new PadEventStream(new PadEventStream.Listener() {
            public void onPadDown(double x, double y) { seen.add("down " + x + " " + y); r.controller.onPadDown(true, 0, 1, x, y); }
            public void onPadMove(double x, double y) { seen.add("move " + x + " " + y); r.controller.onPadMove(0, 1, x, y); }
            public void onPadUp() { seen.add("up"); r.controller.onPadUp(); }
        });
        // Nothing before SIZE, and SIZE must be positive.
        check(!stream.feed(record(PadEventStream.DOWN, 10, 10), 0));
        check(!stream.feed(record(PadEventStream.SIZE, 0, 360), 0));
        check(stream.feed(size, 0));
        // A move with no down is ignored.
        check(stream.feed(record(PadEventStream.MOVE, 100, 100), 0) && seen.isEmpty());
        // 144 pad units across is 0.2, 2.5 steps of 0.08: the cursor moves 2 right, then back 0.3 for 3 left (0.04 carried).
        check(stream.feed(record(PadEventStream.DOWN, 144, 180), 0));
        check(stream.feed(record(PadEventStream.MOVE, 288, 180), 0));
        check(stream.feed(record(PadEventStream.MOVE, 72, 180), 0));
        check(stream.feed(record(PadEventStream.UP, 72, 180), 0));
        check(seen.equals(List.of("down 0.2 0.5", "move 0.4 0.5", "move 0.1 0.5", "up")));
        check(r.events.equals(List.of("cursor:2", "cursor:-3")));
        // Out of range is clamped, a bad type is refused.
        seen.clear();
        check(stream.feed(record(PadEventStream.DOWN, 9999, -5), 0) && seen.equals(List.of("down 1.0 0.0")));
        check(!stream.feed(record(9, 0, 0), 0));
        // Losing the connection ends the gesture once and needs a new SIZE.
        stream.reset();
        stream.reset();
        check(seen.equals(List.of("down 1.0 0.0", "up")));
        check(!stream.feed(record(PadEventStream.DOWN, 1, 1), 0));
        // With no editor the controller doesn't move the cursor.
        r.events.clear();
        r.controller.setContext(false, false, true);
        check(stream.feed(size, 0) && stream.feed(record(PadEventStream.DOWN, 144, 180), 0)
                && stream.feed(record(PadEventStream.MOVE, 288, 180), 0));
        check(r.events.isEmpty());
    }
    /** A held key fires only after a long hold with no other key. */
    private static void hotKeyHold() {
        HotKeyHold h = new HotKeyHold();
        // Short tap: sticky Alt only.
        h.onKeyDown(true, false);
        check(!h.onKeyUp(true, false, 1000, 1399, 400));
        // Held to the timeout: fires.
        h.onKeyDown(true, false);
        check(h.onKeyUp(true, false, 2000, 2400, 400));
        // Repeats while held don't change it.
        h.onKeyDown(true, false);
        h.onKeyDown(true, true);
        check(h.onKeyUp(true, false, 3000, 3900, 400));
        // Alt held as a modifier for another key: no window, even after a long hold.
        h.onKeyDown(true, false);
        h.onKeyDown(false, false);
        check(!h.onKeyUp(false, false, 4100, 4200, 400));
        check(!h.onKeyUp(true, false, 4000, 5000, 400));
        // Other key's up while Alt is held disarms too.
        h.onKeyDown(true, false);
        check(!h.onKeyUp(false, false, 5900, 6000, 400));
        check(!h.onKeyUp(true, false, 6000, 7000, 400));
        // A repeat of Alt after another key doesn't re-arm.
        h.onKeyDown(true, false);
        h.onKeyDown(false, false);
        h.onKeyDown(true, true);
        check(!h.onKeyUp(true, false, 8000, 9000, 400));
        // Canceled up and an up with no down: nothing.
        h.onKeyDown(true, false);
        check(!h.onKeyUp(true, true, 10000, 11000, 400));
        check(!h.onKeyUp(true, false, 12000, 13000, 400));
    }
    /** Caps lock from a held Shift on the Pocket keyboard. */
    private static void shiftLock() {
        final int shift = 59, q = 45, one = 8, alt = 58;
        ShiftLock s = new ShiftLock();
        // Tap: sticky Shift for the app, no lock, letters pass.
        check(!s.onKeyDown(shift, true, false, false, KeyboardSettings.SHIFT));
        check(s.onKeyUp(shift, true, false, 0, 100, 400) == ShiftLock.Up.PASS);
        check(!s.locked());
        check(!s.onKeyDown(q, false, false, true, 0));
        check(s.onKeyUp(q, false, false, 200, 250, 400) == ShiftLock.Up.PASS);
        // Shift held with a letter: one capital from the app, no lock even after a long hold.
        s.onKeyDown(shift, true, false, false, KeyboardSettings.SHIFT);
        check(!s.onKeyDown(q, false, false, true, KeyboardSettings.SHIFT));
        check(s.onKeyUp(q, false, false, 1100, 1200, 400) == ShiftLock.Up.PASS);
        check(s.onKeyUp(shift, true, false, 1000, 2000, 400) == ShiftLock.Up.PASS);
        check(!s.locked());
        // Held to the timeout alone: locks, and the up is kept from the app.
        s.onKeyDown(shift, true, false, false, KeyboardSettings.SHIFT);
        s.onKeyDown(shift, true, true, false, KeyboardSettings.SHIFT);
        check(s.onKeyUp(shift, true, false, 3000, 3400, 400) == ShiftLock.Up.TOGGLED);
        check(s.locked());
        s.reset();
        check(!s.locked());
        s.onKeyDown(shift, true, false, false, KeyboardSettings.SHIFT);
        s.onKeyDown(shift, true, true, false, KeyboardSettings.SHIFT);
        check(s.onKeyUp(shift, true, false, 3000, 3400, 400) == ShiftLock.Up.TOGGLED);
        // Locked: letters are resent with caps lock, down and up, repeats too.
        check(s.onKeyDown(q, false, false, true, 0));
        check(s.onKeyDown(q, false, true, true, 0));
        check(s.onKeyUp(q, false, false, 4000, 4500, 400) == ShiftLock.Up.RESEND);
        // Shift with a letter while locked is still resent: caps lock and Shift give a capital.
        s.onKeyDown(shift, true, false, false, KeyboardSettings.SHIFT);
        check(s.onKeyDown(q, false, false, true, KeyboardSettings.SHIFT));
        check(s.onKeyUp(q, false, false, 4600, 4700, 400) == ShiftLock.Up.RESEND);
        check(s.onKeyUp(shift, true, false, 4550, 5000, 400) == ShiftLock.Up.PASS);
        check(s.locked());
        // Non-letters, Alt and Ctrl chords pass.
        check(!s.onKeyDown(one, false, false, false, 0));
        check(s.onKeyUp(one, false, false, 5100, 5200, 400) == ShiftLock.Up.PASS);
        check(!s.onKeyDown(alt, false, false, false, KeyboardSettings.ALT));
        check(!s.onKeyDown(q, false, false, true, KeyboardSettings.ALT));
        check(s.onKeyUp(q, false, false, 5300, 5400, 400) == ShiftLock.Up.PASS);
        check(!s.onKeyDown(q, false, false, true, KeyboardSettings.CTRL));
        check(s.onKeyUp(q, false, false, 5500, 5600, 400) == ShiftLock.Up.PASS);
        // A letter down while locked, unlocked before its up: the up still matches the down.
        check(s.onKeyDown(q, false, false, true, 0));
        s.onKeyDown(shift, true, false, false, KeyboardSettings.SHIFT);
        check(s.onKeyUp(shift, true, false, 6000, 6100, 400) == ShiftLock.Up.PASS);
        check(s.onKeyUp(q, false, false, 5900, 6200, 400) == ShiftLock.Up.RESEND);
        // Held again: unlocks. A canceled hold does nothing.
        s.onKeyDown(shift, true, false, false, KeyboardSettings.SHIFT);
        check(s.onKeyUp(shift, true, false, 7000, 7500, 400) == ShiftLock.Up.TOGGLED);
        check(!s.locked());
        s.onKeyDown(shift, true, false, false, KeyboardSettings.SHIFT);
        check(s.onKeyUp(shift, true, true, 8000, 9000, 400) == ShiftLock.Up.PASS);
        check(!s.locked());
        check(!s.onKeyDown(q, false, false, true, 0));
        check(ShiftLock.SHIFT_META == 0xc1 && ShiftLock.CAPS_LOCK_META == 0x100000);
    }
    /** Sym toggles the symbols page with an editor and is kept from the app. */
    private static void symKey() {
        check(SymKey.onKeyDown(SymKey.KEYCODE, false, true) == SymKey.Action.TOGGLE_SYMBOLS);
        check(SymKey.onKeyDown(SymKey.KEYCODE, true, true) == SymKey.Action.CONSUME);
        check(SymKey.onKeyDown(SymKey.KEYCODE, false, false) == SymKey.Action.CONSUME);
        check(SymKey.onKeyUp(SymKey.KEYCODE) == SymKey.Action.CONSUME);
        check(SymKey.onKeyDown(45, false, true) == SymKey.Action.PASS);
        check(SymKey.onKeyDown(58, false, true) == SymKey.Action.PASS);
        check(SymKey.onKeyUp(45) == SymKey.Action.PASS);
    }
}
