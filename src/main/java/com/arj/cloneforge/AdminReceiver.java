package com.arj.cloneforge;

import android.app.admin.DeviceAdminReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.widget.Toast;

/**
 * Profile-owner receiver for the CloneForge Sandbox managed profile.
 * Runs inside the managed profile after provisioning completes.
 */
public class AdminReceiver extends DeviceAdminReceiver {

    static ComponentName component(Context context) {
        return new ComponentName(context, AdminReceiver.class);
    }

    @Override
    public void onEnabled(Context context, Intent intent) {
        Toast.makeText(context, "CloneForge Sandbox admin enabled.", Toast.LENGTH_SHORT).show();
    }

    @Override
    public void onDisabled(Context context, Intent intent) {
        Toast.makeText(context, "CloneForge Sandbox admin disabled.", Toast.LENGTH_SHORT).show();
    }

    @Override
    public void onProfileProvisioningComplete(Context context, Intent intent) {
        DevicePolicyManager dpm = (DevicePolicyManager)
                context.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null) return;
        ComponentName admin = component(context);
        try {
            dpm.setProfileName(admin, "CloneForge Sandbox");
        } catch (Exception ignored) {
            // Profile naming is cosmetic; enabling the profile is what matters.
        }
        try {
            dpm.setProfileEnabled(admin);
        } catch (Exception ignored) {
            // The Sandbox screen offers an explicit enable action as a fallback.
        }
        Intent launch = new Intent(context, MainActivity.class);
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            context.startActivity(launch);
        } catch (Exception ignored) {
            // The user can open CloneForge inside the sandbox manually.
        }
    }
}
