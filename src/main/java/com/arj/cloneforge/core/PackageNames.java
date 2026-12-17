// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.util.HashSet;
import java.util.Set;

/**
 * Android package-name validation and same-length clone suggestions.
 *
 * <p>Same length matters: the transformer rewrites the package name inside
 * binary files without shifting any offsets, so a clone name must occupy
 * exactly as many characters as the original.</p>
 */
public final class PackageNames {

    private static final Set<String> KEYWORDS = new HashSet<String>();
    static {
        String[] words = {
            "abstract", "assert", "boolean", "break", "byte", "case", "catch",
            "char", "class", "const", "continue", "default", "do", "double",
            "else", "enum", "extends", "final", "finally", "float", "for",
            "goto", "if", "implements", "import", "instanceof", "int",
            "interface", "long", "native", "new", "package", "private",
            "protected", "public", "return", "short", "static", "strictfp",
            "super", "switch", "synchronized", "this", "throw", "throws",
            "transient", "try", "void", "volatile", "while", "true", "false",
            "null", "var", "yield", "record", "sealed", "permits"
        };
        for (int i = 0; i < words.length; i++) {
            KEYWORDS.add(words[i]);
        }
    }

    private PackageNames() {
    }

    /** True when the name is a well-formed Android package name. */
    public static boolean isValid(String name) {
        if (name == null) {
            return false;
        }
        int len = name.length();
        if (len < 3 || len > 255) {
            return false;
        }
        if (name.charAt(0) == '.' || name.charAt(len - 1) == '.') {
            return false;
        }
        int segments = 0;
        int segmentStart = 0;
        for (int i = 0; i <= len; i++) {
            if (i == len || name.charAt(i) == '.') {
                int segLen = i - segmentStart;
                if (segLen == 0) {
                    return false;
                }
                char first = name.charAt(segmentStart);
                if (!isLetter(first)) {
                    return false;
                }
                for (int j = segmentStart + 1; j < i; j++) {
                    char c = name.charAt(j);
                    if (!isLetter(c) && !isDigit(c) && c != '_') {
                        return false;
                    }
                }
                if (KEYWORDS.contains(name.substring(segmentStart, i))) {
                    return false;
                }
                segments++;
                segmentStart = i + 1;
            }
        }
        return segments >= 2;
    }

    /**
     * Suggests a clone name with the same length as the original.
     * Different {@code attempt} values produce different names, so a caller
     * can retry when a suggested name is already installed.
     *
     * <p>Method: treat the mutable characters (letters, plus digits and
     * letters away from segment starts) as an odometer and advance it by
     * {@code attempt + 1} steps. Segment-start characters stay letters, so
     * every result is a valid package name of identical length.</p>
     */
    public static String suggestClone(String original, int attempt) {
        if (!isValid(original)) {
            throw new IllegalArgumentException(
                    "Original package name is not valid: " + original);
        }
        if (attempt < 0) {
            throw new IllegalArgumentException("Attempt must not be negative.");
        }
        char[] chars = original.toCharArray();
        // Collect mutable positions, rightmost first for odometer carries.
        int[] positions = new int[chars.length];
        int count = 0;
        for (int i = chars.length - 1; i >= 0; i--) {
            char c = chars[i];
            if (c == '.' || c == '_') {
                continue;
            }
            positions[count++] = i;
        }
        long steps = (long) attempt + 1L;
        // Advance, skipping results that are invalid (keyword segments) or
        // accidentally equal to the original.
        for (int guard = 0; guard < 100000; guard++) {
            advance(chars, positions, count, steps);
            steps = 1;
            String candidate = new String(chars);
            if (!candidate.equals(original) && isValid(candidate)) {
                return candidate;
            }
        }
        throw new IllegalStateException(
                "Could not suggest a clone name for " + original);
    }

    /** Advances the odometer formed by the mutable positions. */
    private static void advance(char[] chars, int[] positions, int count,
                                long steps) {
        long remaining = steps;
        for (int p = 0; p < count && remaining > 0; p++) {
            int pos = positions[p];
            boolean segmentStart = (pos == 0 || chars[pos - 1] == '.');
            String alphabet = alphabetFor(chars[pos], segmentStart);
            int index = alphabet.indexOf(chars[pos]);
            if (index < 0) {
                index = 0;
            }
            long total = index + remaining;
            chars[pos] = alphabet.charAt((int) (total % alphabet.length()));
            remaining = total / alphabet.length();
        }
        if (remaining > 0) {
            // Odometer wrapped completely; the caller checks validity and
            // distinctness, and further attempts keep cycling.
        }
    }

    private static String alphabetFor(char c, boolean segmentStart) {
        if (segmentStart) {
            // A segment must start with a letter; keep the original case.
            return Character.isUpperCase(c)
                    ? "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    : "abcdefghijklmnopqrstuvwxyz";
        }
        if (Character.isUpperCase(c)) {
            return "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        }
        // Lowercase letters and digits share one alphabet so carries move
        // through both; a digit position may become a letter and back.
        return "abcdefghijklmnopqrstuvwxyz0123456789";
    }

    /**
     * Returns null when {@code clone} may replace {@code original},
     * otherwise a human-readable English error message.
     */
    public static String validateClone(String original, String clone) {
        if (original == null || original.length() == 0) {
            return "The original package name is missing.";
        }
        if (!isValid(original)) {
            return "The original package name is not valid: " + original;
        }
        if (clone == null || clone.length() == 0) {
            return "Enter a package name for the clone.";
        }
        if (clone.equals(original)) {
            return "The clone package name must differ from the original.";
        }
        if (clone.length() != original.length()) {
            return "The clone package name must have the same length as the "
                    + "original (" + original.length() + " characters), "
                    + "because it is rewritten inside binary files.";
        }
        if (!isValid(clone)) {
            return "The clone package name is not valid. Use at least two "
                    + "dot-separated segments, each starting with a letter "
                    + "and containing only letters, digits, and underscores.";
        }
        return null;
    }

    private static boolean isLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }
}
