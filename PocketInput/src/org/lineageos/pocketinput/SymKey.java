// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput;

/**
 * The Pocket keyboard's Sym key in the IME: a press opens or closes the symbols page when
 * an editor is focused and does nothing otherwise. Its down and up never reach the app.
 */
public final class SymKey {
    /** KeyEvent.KEYCODE_SYM. */
    public static final int KEYCODE = 63;

    public enum Action { PASS, CONSUME, TOGGLE_SYMBOLS }

    private SymKey() {}

    public static Action onKeyDown(int keyCode, boolean repeat, boolean editor) {
        if (keyCode != KEYCODE) return Action.PASS;
        return editor && !repeat ? Action.TOGGLE_SYMBOLS : Action.CONSUME;
    }

    public static Action onKeyUp(int keyCode) {
        return keyCode == KEYCODE ? Action.CONSUME : Action.PASS;
    }
}
