// SPDX-License-Identifier: Apache-2.0
package org.lineageos.pocketinput.settings;

import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.Toast;
import androidx.appcompat.app.AlertDialog;
import androidx.preference.Preference;
import androidx.preference.PreferenceScreen;
import com.android.settingslib.widget.SettingsBasePreferenceFragment;
import java.text.Collator;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.lineageos.pocketinput.RotationModes;

/**
 * List of launchable apps with their rotation mode. Writes the per-user Settings.Secure
 * pocket_rotation_modes (RotationModes); PocketRotation in system_server applies it.
 * The system uid holds WRITE_SECURE_SETTINGS.
 */
public final class RotationFragment extends SettingsBasePreferenceFragment {
    private static final class App {
        final String pkg;
        final String label;
        final Drawable icon;

        App(String pkg, String label, Drawable icon) {
            this.pkg = pkg;
            this.label = label;
            this.icon = icon;
        }
    }

    private Thread mLoader;

    @Override public void onCreatePreferences(Bundle state, String rootKey) {
        setPreferenceScreen(getPreferenceManager().createPreferenceScreen(requireContext()));
    }

    @Override public void onResume() {
        super.onResume();
        load();
    }

    @Override public void onPause() {
        super.onPause();
        if (mLoader != null) mLoader.interrupt();
        mLoader = null;
    }

    /** Reads labels and icons off the main thread, then fills the list. */
    private void load() {
        Context context = requireContext().getApplicationContext();
        Thread[] self = new Thread[1];
        Thread loader = new Thread(() -> {
            List<App> apps = launchableApps(context);
            android.app.Activity activity = getActivity();
            if (Thread.currentThread().isInterrupted() || activity == null) return;
            activity.runOnUiThread(() -> {
                if (mLoader == self[0]) show(apps);
            });
        }, "PocketRotationApps");
        self[0] = loader;
        mLoader = loader;
        loader.start();
    }

    private static List<App> launchableApps(Context context) {
        PackageManager pm = context.getPackageManager();
        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        Set<String> seen = new HashSet<>();
        List<App> apps = new ArrayList<>();
        for (ResolveInfo info : pm.queryIntentActivities(launcher, 0)) {
            String pkg = info.activityInfo.packageName;
            if (!seen.add(pkg)) continue;
            apps.add(new App(pkg, info.activityInfo.applicationInfo.loadLabel(pm).toString(),
                    info.activityInfo.applicationInfo.loadIcon(pm)));
        }
        Collator collator = Collator.getInstance();
        apps.sort((a, b) -> {
            int byName = collator.compare(a.label, b.label);
            return byName != 0 ? byName : a.pkg.compareTo(b.pkg);
        });
        return apps;
    }

    private void show(List<App> apps) {
        if (!isAdded()) return;
        Context context = requireContext();
        Map<String, String> modes = pruned(context, modes());
        PreferenceScreen screen = getPreferenceScreen();
        screen.removeAll();
        for (App app : apps) {
            Preference row = new Preference(context);
            row.setKey(app.pkg);
            row.setTitle(app.label);
            row.setIcon(app.icon);
            row.setPersistent(false);
            row.setSummary(label(modes.get(app.pkg)));
            row.setOnPreferenceClickListener(p -> {
                showModeDialog(app, row);
                return true;
            });
            screen.addPreference(row);
        }
    }

    /** Drops packages that are no longer installed. */
    private Map<String, String> pruned(Context context, Map<String, String> modes) {
        PackageManager pm = context.getPackageManager();
        Map<String, String> kept = new HashMap<>();
        for (Map.Entry<String, String> entry : modes.entrySet()) {
            try {
                pm.getApplicationInfo(entry.getKey(), 0);
                kept.put(entry.getKey(), entry.getValue());
            } catch (PackageManager.NameNotFoundException e) {
                // Uninstalled, leave it out.
            }
        }
        if (kept.size() != modes.size()) save(kept);
        return kept;
    }

    private void showModeDialog(App app, Preference row) {
        String current = modes().get(app.pkg);
        int checked = 0;
        for (int i = 0; i < RotationModes.MODES.length; i++) {
            if (RotationModes.MODES[i].equals(current)) checked = i;
        }
        new AlertDialog.Builder(requireContext())
                .setTitle(app.label)
                .setSingleChoiceItems(R.array.rotation_mode_entries, checked, (dialog, which) -> {
                    Map<String, String> next = new HashMap<>(modes());
                    String mode = RotationModes.MODES[which];
                    if (RotationModes.FOLLOW.equals(mode)) {
                        next.remove(app.pkg);
                    } else {
                        next.put(app.pkg, mode);
                    }
                    if (save(next)) row.setSummary(label(next.get(app.pkg)));
                    dialog.dismiss();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private String label(String mode) {
        String[] entries = getResources().getStringArray(R.array.rotation_mode_entries);
        for (int i = 0; i < RotationModes.MODES.length; i++) {
            if (RotationModes.MODES[i].equals(mode)) return entries[i];
        }
        return entries[0];
    }

    private ContentResolver resolver() {
        return requireContext().getContentResolver();
    }

    private Map<String, String> modes() {
        return RotationModes.parse(Settings.Secure.getString(resolver(), RotationModes.SETTING));
    }

    private boolean save(Map<String, String> modes) {
        boolean saved = Settings.Secure.putString(resolver(), RotationModes.SETTING,
                RotationModes.format(modes));
        if (!saved) Toast.makeText(requireContext(), R.string.save_failed, Toast.LENGTH_SHORT).show();
        return saved;
    }
}
