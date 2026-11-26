/*
 * SPDX-License-Identifier: Apache-2.0
 */
package com.android.server.wm;

import android.content.BroadcastReceiver;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.Handler;
import android.os.SystemProperties;
import android.os.UserHandle;
import android.provider.Settings;
import android.util.Slog;

import com.android.server.FgThread;
import com.android.server.LocalServices;
import com.android.server.pm.UserManagerInternal;

import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import org.lineageos.pocketinput.RotationModes;

/**
 * Titan Pocket per-app rotation. ActivityRecord.getOverrideOrientation
 * passes each activity's orientation through apply, which maps it by the package's mode in
 * the per-user Settings.Secure pocket_rotation_modes (format in RotationModes).
 *
 * apply runs under the WM lock, so it only reads sModes, an immutable user to package to mode
 * map. The observer reads Settings on FgThread, swaps the map in, then updates the display
 * orientation under the lock. Only started when ro.pocket.input_policy is true.
 */
public final class PocketRotation {
    private static final String TAG = "PocketRotation";

    private static volatile Map<Integer, Map<String, String>> sModes = Collections.emptyMap();

    private final WindowManagerService mWm;
    private final ContentResolver mResolver;

    private PocketRotation(WindowManagerService wm, Context context) {
        mWm = wm;
        mResolver = context.getContentResolver();
    }

    /** The orientation an activity of packageName for userId uses. Under the WM lock. */
    static int apply(String packageName, int userId, int orientation) {
        Map<String, String> modes = sModes.get(userId);
        return modes == null ? orientation
                : RotationModes.apply(modes.get(packageName), orientation);
    }

    /** From WindowManagerService.systemReady. */
    static void start(Context context, WindowManagerService wm) {
        if (!SystemProperties.getBoolean("ro.pocket.input_policy", false)) return;
        Handler handler = FgThread.getHandler();
        PocketRotation rotation = new PocketRotation(wm, context);
        rotation.mResolver.registerContentObserverAsUser(
                Settings.Secure.getUriFor(RotationModes.SETTING), false,
                new ContentObserver(handler) {
                    @Override
                    public void onChange(boolean selfChange, Collection<Uri> uris, int flags,
                            UserHandle user) {
                        rotation.reload(user.getIdentifier());
                    }
                }, UserHandle.ALL);
        // A new user can take a removed user's ID.
        IntentFilter users = new IntentFilter(Intent.ACTION_USER_ADDED);
        users.addAction(Intent.ACTION_USER_REMOVED);
        context.registerReceiverAsUser(new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent intent) {
                int user = intent.getIntExtra(Intent.EXTRA_USER_HANDLE, UserHandle.USER_NULL);
                if (user != UserHandle.USER_NULL) rotation.reload(user);
            }
        }, UserHandle.ALL, users, null, handler);
        handler.post(() -> {
            for (int user : LocalServices.getService(UserManagerInternal.class).getUserIds()) {
                rotation.reload(user);
            }
        });
    }

    private void reload(int user) {
        Map<String, String> modes;
        try {
            modes = RotationModes.parse(Settings.Secure.getStringForUser(mResolver,
                    RotationModes.SETTING, user));
        } catch (RuntimeException e) {
            Slog.w(TAG, "Couldn't read " + RotationModes.SETTING + " for user " + user, e);
            modes = Collections.emptyMap();
        }
        Map<Integer, Map<String, String>> all = new HashMap<>(sModes);
        if (modes.isEmpty()) {
            if (all.remove(user) == null) return;
        } else {
            all.put(user, modes);
        }
        sModes = Collections.unmodifiableMap(all);
        Slog.i(TAG, "User " + user + ": " + modes.size() + " apps with a rotation mode");
        synchronized (mWm.mGlobalLock) {
            mWm.mRoot.forAllDisplays(dc -> {
                if (dc.updateOrientation()) dc.sendNewConfiguration();
            });
        }
    }
}
