// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.database.ContentObserver;
import android.database.Cursor;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.provider.MediaStore;
import android.provider.Settings;
import android.util.Log;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.ViewConfiguration;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import java.io.DataInputStream;
import java.io.IOException;

/** IME-owned runtime. Cursor swipes come from pocket_padd through PadReader. */
public final class PocketInputRuntime implements AutoCloseable {
    private static final String TAG = "PocketInput";
    private static final Uri SETTINGS = Uri.parse("content://org.lineageos.pocketinput.settings/configuration");
    private final Context context;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final EditorCursorAdapter editor;
    private final KeyboardController controller;
    private final ContentObserver observer;
    private final Runnable timer;
    private final KeyboardLightWriter light = new KeyboardLightWriter();
    private boolean closed;
    private final ShiftLock shiftLock = new ShiftLock();
    private boolean capsLockChanged;
    private Runnable symbolsPage;
    private InputConnection currentConnection;
    private EditorInfo currentInfo;
    private boolean currentSensitive;
    private PadReader padReader;

    public PocketInputRuntime(Context context) {
        this.context = context;
        editor = new EditorCursorAdapter(new EditorCursorAdapter.DeviceEffects() {
            @Override public void setBacklight(boolean on) {
                try { light.set(on); } catch (IOException e) { Log.w(TAG, "Keyboard light backend unavailable"); }
            }
            @Override public void scroll(double delta) { /* Requires framework scroll routing. */ }
            @Override public void runShortcut(String action) { launch(action); }
        });
        KeyboardSettings settings = load();
        controller = new KeyboardController(settings, SystemClock::uptimeMillis, editor);
        // The framework hook (PocketKeyHooks) owns the light, so the IME never writes it.
        controller.setLightingPermitted(false);
        timer = () -> { if (!closed) { controller.onTimer(); schedule(); } };
        observer = new ContentObserver(handler) {
            @Override public void onChange(boolean selfChange) {
                if (closed) return;
                KeyboardSettings next = load();
                controller.setSettings(next);
                updatePadReader(next);
                schedule();
            }
        };
        context.getContentResolver().registerContentObserver(SETTINGS, false, observer);
        updatePadReader(settings);
    }
    /** Cursor swipes come from pocket_padd only while the setting is Cursor. */
    private void updatePadReader(KeyboardSettings settings) {
        boolean want = !closed && settings.swipeMode == KeyboardSettings.SwipeMode.CURSOR;
        if (want && padReader == null) {
            padReader = new PadReader();
            padReader.start();
        } else if (!want && padReader != null) {
            padReader.finish();
            padReader = null;
            onPadUp();
        }
    }
    private KeyboardSettings load() {
        try (Cursor cursor = context.getContentResolver().query(SETTINGS, null, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) return KeyboardSettingsCodec.decode(cursor.getString(0));
        } catch (IllegalArgumentException | SecurityException e) { Log.w(TAG, "Keyboard settings unavailable; using defaults"); }
        return KeyboardSettings.defaults();
    }
    public void bindEditor(InputConnection connection, EditorInfo info, boolean sensitiveOverride) {
        shiftLock.reset();
        currentConnection = connection;currentInfo = info;currentSensitive = sensitiveOverride;
        PowerManager power = context.getSystemService(PowerManager.class);
        KeyguardManager keyguard = context.getSystemService(KeyguardManager.class);
        controller.setInteractive(power != null && power.isInteractive());
        editor.bind(controller, connection, info, keyguard != null && !keyguard.isKeyguardLocked(), sensitiveOverride);
    }
    public void finishEditor() { currentConnection = null;currentInfo = null;editor.unbind(controller); }
    public void setLightingPermitted(boolean permitted) { controller.setLightingPermitted(permitted); schedule(); }
    public boolean onKeyDown(KeyEvent event) {
        if (closed) return false;
        // The pad key guard and the keyboard light are in the framework hook (PocketKeyHooks).
        bindEditor(currentConnection, currentInfo, currentSensitive);
        boolean consumed = controller.onKeyDown(isPocketKeyboard(event), event.getKeyCode(), modifiers(event), event.getRepeatCount() != 0);
        if (isPocketKeyboard(event)) {
            boolean letter = !consumed && currentConnection != null
                    && event.getUnicodeChar(ShiftLock.CAPS_LOCK_META) != event.getUnicodeChar(0);
            if (shiftLock.onKeyDown(event.getKeyCode(), isShiftKey(event),
                    event.getRepeatCount() != 0, letter, modifiers(event))) {
                consumed = resendWithCapsLock(event);
            }
            boolean editor = currentConnection != null && currentInfo != null
                    && currentInfo.inputType != EditorInfo.TYPE_NULL;
            switch (SymKey.onKeyDown(event.getKeyCode(), event.getRepeatCount() != 0, editor)) {
                case TOGGLE_SYMBOLS:
                    if (symbolsPage != null) symbolsPage.run();
                    consumed = true;
                    break;
                case CONSUME:
                    consumed = true;
                    break;
                default:
                    break;
            }
        }
        schedule();return consumed;
    }
    public boolean onKeyUp(KeyEvent event) {
        if (closed) return false;
        if (isPocketKeyboard(event) && SymKey.onKeyUp(event.getKeyCode()) == SymKey.Action.CONSUME) return true;
        if (isPocketKeyboard(event)) {
            switch (shiftLock.onKeyUp(event.getKeyCode(), isShiftKey(event), event.isCanceled(),
                    event.getDownTime(), event.getEventTime(), ViewConfiguration.getLongPressTimeout())) {
                case TOGGLED:
                    capsLockChanged = true;
                    if (currentConnection != null) currentConnection.clearMetaKeyStates(ShiftLock.SHIFT_META);
                    return true;
                case RESEND:
                    return resendWithCapsLock(event);
                default:
                    break;
            }
        }
        return controller.onKeyUp(isPocketKeyboard(event), event.getKeyCode());
    }
    /** What the Sym key runs to open or close the IME's symbols page. */
    public void setSymbolsPage(Runnable action) { symbolsPage = action; }
    /** Caps lock state, for the IME to show on its keyboard. */
    public boolean capsLocked() { return shiftLock.locked(); }
    /** True once after Shift held toggled caps lock. */
    public boolean takeCapsLockChange() { boolean changed = capsLockChanged; capsLockChanged = false; return changed; }
    private static boolean isShiftKey(KeyEvent event) {
        return event.getKeyCode() == KeyEvent.KEYCODE_SHIFT_LEFT || event.getKeyCode() == KeyEvent.KEYCODE_SHIFT_RIGHT;
    }
    /** Sends the key to the editor with caps lock added. False when there is no editor. */
    private boolean resendWithCapsLock(KeyEvent event) {
        InputConnection connection = currentConnection;
        if (connection == null) return false;
        return connection.sendKeyEvent(new KeyEvent(event.getDownTime(), event.getEventTime(),
                event.getAction(), event.getKeyCode(), event.getRepeatCount(),
                event.getMetaState() | ShiftLock.CAPS_LOCK_META, event.getDeviceId(),
                event.getScanCode(), event.getFlags(), event.getSource()));
    }
    public void onPadDown(int pointer, int contacts, double x, double y) { if (!closed) { bindEditor(currentConnection, currentInfo, currentSensitive);controller.onPadDown(true, pointer, contacts, x, y); } }
    public void onPadMove(int pointer, int contacts, double x, double y) { if (!closed && unlockedAndInteractive()) controller.onPadMove(pointer, contacts, x, y); else controller.onPadUp(); }
    public void onPadUp() { controller.onPadUp(); }
    public void startEditor(InputConnection connection, EditorInfo info, boolean sensitiveOverride) { bindEditor(connection, info, sensitiveOverride); }
    public void screenOff() { controller.setInteractive(false);schedule(); }
    private static boolean isPocketKeyboard(KeyEvent event) {
        InputDevice device = event.getDevice();
        return device != null && !device.isVirtual() && "aw9523-key".equals(device.getName());
    }
    private static int modifiers(KeyEvent event) {
        return (event.isShiftPressed() ? KeyboardSettings.SHIFT : 0)
                | (event.isAltPressed() ? KeyboardSettings.ALT : 0)
                | (event.isCtrlPressed() ? KeyboardSettings.CTRL : 0)
                | (event.isMetaPressed() ? KeyboardSettings.META : 0);
    }
    private void schedule() {
        handler.removeCallbacks(timer);
        long deadline = controller.nextLightDeadlineMillis();
        if (!closed && deadline >= 0) handler.postAtTime(timer, deadline);
    }
    private boolean unlockedAndInteractive() {
        PowerManager power = context.getSystemService(PowerManager.class);
        KeyguardManager keyguard = context.getSystemService(KeyguardManager.class);
        return power != null && power.isInteractive() && keyguard != null && !keyguard.isKeyguardLocked();
    }
    private void launch(String action) {
        if (!unlockedAndInteractive()) return;
        Intent intent;
        if ("browser".equals(action)) intent = Intent.makeMainSelectorActivity(Intent.ACTION_MAIN, Intent.CATEGORY_APP_BROWSER);
        else if ("camera".equals(action)) intent = new Intent(MediaStore.INTENT_ACTION_STILL_IMAGE_CAMERA);
        else if ("settings".equals(action)) intent = new Intent(Settings.ACTION_SETTINGS);
        else return;
        try { context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); }
        catch (android.content.ActivityNotFoundException | SecurityException e) { Log.w(TAG, "Shortcut target unavailable"); }
    }
    @Override public void close() {
        if (closed) return;
        closed = true;shiftLock.reset();context.getContentResolver().unregisterContentObserver(observer);
        handler.removeCallbacks(timer);controller.setInteractive(false);editor.unbind(controller);
        if (padReader != null) { padReader.finish(); padReader = null; }
    }

    /**
     * Reads pocket_padd's cursor mode socket (TOUCHPAD_PORT.md) and hands the
     * drags to the main thread. Reconnects every 2 s while the daemon is down.
     */
    private final class PadReader extends Thread {
        private static final String SOCKET = "/dev/socket/pocket_pad";
        private volatile boolean stopped;
        private final Object lock = new Object();
        private LocalSocket socket;

        PadReader() { super("PocketPadReader"); setDaemon(true); }

        void finish() {
            stopped = true;
            interrupt();
            LocalSocket s;
            synchronized (lock) { s = socket; }
            if (s != null) { try { s.shutdownInput(); s.close(); } catch (IOException ignored) { } }
        }

        @Override public void run() {
            PadEventStream stream = new PadEventStream(new PadEventStream.Listener() {
                @Override public void onPadDown(double x, double y) { post(() -> PocketInputRuntime.this.onPadDown(0, 1, x, y)); }
                @Override public void onPadMove(double x, double y) { post(() -> PocketInputRuntime.this.onPadMove(0, 1, x, y)); }
                @Override public void onPadUp() { post(PocketInputRuntime.this::onPadUp); }
            });
            byte[] record = new byte[PadEventStream.RECORD_BYTES];
            boolean logged = false;
            while (!stopped) {
                try (LocalSocket s = new LocalSocket()) {
                    synchronized (lock) { socket = s; }
                    if (stopped) return;
                    s.connect(new LocalSocketAddress(SOCKET, LocalSocketAddress.Namespace.FILESYSTEM));
                    logged = false;
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    while (!stopped) {
                        in.readFully(record);
                        if (!stream.feed(record, 0)) { Log.w(TAG, "Bad pad record"); break; }
                    }
                } catch (IOException e) {
                    if (!logged && !stopped) Log.i(TAG, "Pad cursor socket unavailable: " + e.getMessage());
                    logged = true;
                } finally {
                    synchronized (lock) { socket = null; }
                    stream.reset();
                }
                try { Thread.sleep(2000); } catch (InterruptedException e) { return; }
            }
        }

        private void post(Runnable r) { if (!stopped) handler.post(() -> { if (!stopped && !closed) r.run(); }); }
    }
}
