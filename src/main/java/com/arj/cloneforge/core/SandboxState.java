package com.arj.cloneforge.core;

/**
 * Sandbox state classification. Pure logic, no Android types, so the
 * state matrix is unit-tested off-device.
 *
 * The rule that matters: another user profile existing on the device
 * does NOT mean a CloneForge sandbox exists. Android allows one managed
 * profile, and it may belong to a different owner with CloneForge not
 * installed inside it at all. Claiming "sandbox exists" from a profile
 * count alone sent users to an "open sandbox copy" action that could
 * only fail (real-phone report, 2026-12-17). Every state below fails
 * closed: CloneForge only claims what it has actually verified.
 */
public final class SandboxState {

    /** This copy of CloneForge is the profile owner here: full controls. */
    public static final int OWNER_HERE = 1;
    /** Inside a managed profile, but CloneForge is not its owner. */
    public static final int MANAGED_NOT_OWNER = 2;
    /** Another profile exists and CloneForge is installed inside it. */
    public static final int OTHER_PROFILE_WITH_CLONEFORGE = 3;
    /** Another profile exists; CloneForge is not installed inside it. */
    public static final int OTHER_PROFILE_WITHOUT_CLONEFORGE = 4;
    /** Another profile exists; presence inside it is not verified yet. */
    public static final int OTHER_PROFILE_UNKNOWN = 5;
    /** No other profile; Android allows creating a managed profile. */
    public static final int NO_PROFILE_PROVISION_ALLOWED = 6;
    /** No other profile; Android does not allow provisioning right now. */
    public static final int NO_PROFILE_PROVISION_BLOCKED = 7;

    private SandboxState() { }

    /**
     * @param ownerHere CloneForge is profile owner in the current profile
     * @param managedHere current profile is a managed profile
     * @param profileCount user profiles visible on the device (&gt;= 1)
     * @param cloneForgeInOtherProfile Boolean.TRUE/FALSE when verified,
     *        null when not checked yet or the check failed
     * @param provisioningAllowed Android allows managed-profile setup
     */
    public static int classify(boolean ownerHere, boolean managedHere,
                               int profileCount,
                               Boolean cloneForgeInOtherProfile,
                               boolean provisioningAllowed) {
        if (ownerHere) return OWNER_HERE;
        if (managedHere) return MANAGED_NOT_OWNER;
        if (profileCount > 1) {
            if (cloneForgeInOtherProfile == null) {
                return OTHER_PROFILE_UNKNOWN;
            }
            return cloneForgeInOtherProfile.booleanValue()
                    ? OTHER_PROFILE_WITH_CLONEFORGE
                    : OTHER_PROFILE_WITHOUT_CLONEFORGE;
        }
        return provisioningAllowed
                ? NO_PROFILE_PROVISION_ALLOWED
                : NO_PROFILE_PROVISION_BLOCKED;
    }

    /** True only for states where offering to open a badged copy is honest. */
    public static boolean canOpenOtherProfileCopy(int state) {
        return state == OTHER_PROFILE_WITH_CLONEFORGE;
    }

    /** True only for states where offering profile creation is honest. */
    public static boolean canOfferProvisioning(int state,
                                               boolean provisioningAllowed) {
        if (!provisioningAllowed) return false;
        return state == NO_PROFILE_PROVISION_ALLOWED
                || state == OTHER_PROFILE_WITHOUT_CLONEFORGE;
    }
}
