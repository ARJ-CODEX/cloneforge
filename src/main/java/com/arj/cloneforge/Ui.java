package com.arj.cloneforge;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.text.TextUtils;
import android.util.TypedValue;
import android.text.Layout;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

import java.text.NumberFormat;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** FORGE visual identity: glossy black dominant, shiny gold secondary, glossy red accent. */
final class Ui {
    static final int BLACK = 0xFF0B0B0D;
    static final int SURFACE = 0xFF17171B;
    static final int SURFACE2 = 0xFF202027;
    static final int STROKE = 0xFF3A3423;
    static final int GOLD = 0xFFD9A62E;
    static final int GOLD_BRIGHT = 0xFFF2C14E;
    static final int GOLD_DARK = 0xFF8A6414;
    static final int RED = 0xFFC8102E;
    static final int RED_BRIGHT = 0xFFE8324A;
    static final int TEXT = 0xFFF5F1E6;
    static final int MUTED = 0xFFB8B2A4;
    static final int FAINT = 0xFF8E887B;
    static final int GREEN = 0xFF4CAF7D;

    private Ui() { }

    static int dp(Context c, float v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                c.getResources().getDisplayMetrics());
    }

    static GradientDrawable rounded(int fill, int stroke, float radiusDp, Context c) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.RECTANGLE);
        g.setColor(fill);
        g.setCornerRadius(dp(c, radiusDp));
        if (stroke != 0) g.setStroke(dp(c, 1), stroke);
        return g;
    }

    /** Glossy vertical gradient panel. */
    static GradientDrawable gloss(Context c, int top, int bottom, int stroke, float radiusDp) {
        GradientDrawable g = new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{top, bottom});
        g.setShape(GradientDrawable.RECTANGLE);
        g.setCornerRadius(dp(c, radiusDp));
        if (stroke != 0) g.setStroke(dp(c, 1), stroke);
        return g;
    }

    static StateListDrawable pressable(Context c, int normal, int pressed, int stroke, float radiusDp) {
        StateListDrawable s = new StateListDrawable();
        s.addState(new int[]{android.R.attr.state_pressed},
                gloss(c, pressed, normal, GOLD, radiusDp));
        s.addState(new int[]{android.R.attr.state_focused},
                gloss(c, pressed, normal, GOLD_BRIGHT, radiusDp));
        s.addState(new int[]{}, gloss(c, normal, darken(normal), stroke, radiusDp));
        return s;
    }

    private static int darken(int color) {
        float f = 0.72f;
        return Color.argb(Color.alpha(color),
                (int) (Color.red(color) * f),
                (int) (Color.green(color) * f),
                (int) (Color.blue(color) * f));
    }

    static TextView text(Context c, String s, float sp, int color, boolean bold) {
        TextView t = new TextView(c);
        t.setText(s == null ? "" : s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        t.setLineSpacing(0f, 1.18f);
        // English-only text stays LTR and start-aligned even when the
        // system locale is RTL; otherwise rows mirror and labels collide
        // with values on real devices.
        t.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        t.setTextDirection(View.TEXT_DIRECTION_LTR);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    static TextView title(Context c, String s) {
        TextView t = text(c, s, 22f, TEXT, true);
        markHeading(t);
        t.setPadding(0, dp(c, 4), 0, dp(c, 2));
        return t;
    }

    static TextView sectionTitle(Context c, String s) {
        TextView t = text(c, s.toUpperCase(Locale.US), 13f, GOLD_BRIGHT, true);
        markHeading(t);
        t.setLetterSpacing(0.12f);
        t.setPadding(dp(c, 2), dp(c, 16), dp(c, 2), dp(c, 6));
        return t;
    }

    /**
     * Screen/section titles are real accessibility headings, so
     * TalkBack heading navigation can move through long screens such
     * as the Guide instead of reading every paragraph in order.
     * setAccessibilityHeading exists from API 28; minSdk is 26.
     */
    private static void markHeading(TextView t) {
        if (Build.VERSION.SDK_INT >= 28) t.setAccessibilityHeading(true);
    }

    static TextView body(Context c, String s) {
        return text(c, s, 15f, MUTED, false);
    }

    static LinearLayout card(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setBackground(gloss(c, SURFACE2, SURFACE, STROKE, 16f));
        l.setPadding(dp(c, 16), dp(c, 14), dp(c, 16), dp(c, 14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 6), 0, dp(c, 6));
        l.setLayoutParams(lp);
        return l;
    }

    static Button button(Context c, String label, boolean primary) {
        Button b = new Button(c);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setMinHeight(dp(c, 48));
        b.setPadding(dp(c, 16), dp(c, 10), dp(c, 16), dp(c, 10));
        if (primary) {
            b.setTextColor(0xFF1A1206);
            b.setBackground(pressable(c, GOLD, GOLD_BRIGHT, GOLD_DARK, 12f));
        } else {
            b.setTextColor(TEXT);
            b.setBackground(pressable(c, SURFACE2, 0xFF2C2C35, STROKE, 12f));
        }
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 5), 0, dp(c, 5));
        b.setLayoutParams(lp);
        return b;
    }

    static Button dangerButton(Context c, String label) {
        Button b = button(c, label, false);
        b.setTextColor(0xFFFFE9EC);
        b.setBackground(pressable(c, RED, RED_BRIGHT, 0xFF7A0A1D, 12f));
        return b;
    }

    static Button chip(Context c, String label, boolean selected) {
        Button b = new Button(c);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        b.setMinHeight(dp(c, 44));
        b.setPadding(dp(c, 14), dp(c, 6), dp(c, 14), dp(c, 6));
        if (selected) {
            b.setTextColor(0xFF1A1206);
            b.setTypeface(Typeface.DEFAULT_BOLD);
            b.setBackground(pressable(c, GOLD, GOLD_BRIGHT, GOLD_DARK, 22f));
        } else {
            b.setTextColor(MUTED);
            b.setBackground(pressable(c, SURFACE, SURFACE2, STROKE, 22f));
        }
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 4), dp(c, 8), dp(c, 4));
        b.setLayoutParams(lp);
        return b;
    }

    static TextView badge(Context c, String label, int color) {
        TextView t = text(c, label, 11f, color, true);
        t.setBackground(rounded(0xFF100E08, color, 8f, c));
        t.setPadding(dp(c, 7), dp(c, 2), dp(c, 7), dp(c, 2));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 2), dp(c, 6), dp(c, 2));
        t.setLayoutParams(lp);
        return t;
    }

    static EditText input(Context c, String hint, String value) {
        EditText e = new EditText(c);
        e.setHint(hint);
        e.setHintTextColor(FAINT);
        e.setText(value == null ? "" : value);
        e.setTextColor(TEXT);
        e.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        e.setSingleLine(true);
        e.setEllipsize(TextUtils.TruncateAt.END);
        e.setBackground(rounded(SURFACE, STROKE, 12f, c));
        e.setPadding(dp(c, 14), dp(c, 12), dp(c, 14), dp(c, 12));
        e.setMinHeight(dp(c, 52));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 5), 0, dp(c, 5));
        e.setLayoutParams(lp);
        return e;
    }

    static CheckBox check(Context c, String label, boolean checked, boolean danger) {
        CheckBox cb = new CheckBox(c);
        cb.setText(label);
        cb.setChecked(checked);
        cb.setTextColor(danger ? RED_BRIGHT : TEXT);
        cb.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        cb.setMinHeight(dp(c, 48));
        cb.setPadding(dp(c, 4), dp(c, 8), dp(c, 4), dp(c, 8));
        cb.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return cb;
    }

    static LinearLayout switchRow(Context c, String label, String sub, boolean on,
                                  final Switch.OnCheckedChangeListener listener) {
        LinearLayout row = new LinearLayout(c);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(c, 6), 0, dp(c, 6));
        LinearLayout texts = new LinearLayout(c);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.addView(text(c, label, 15f, TEXT, true));
        if (sub != null && sub.length() > 0) texts.addView(text(c, sub, 13f, MUTED, false));
        LinearLayout.LayoutParams textLp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        textLp.setMarginEnd(dp(c, 12));
        row.addView(texts, textLp);
        Switch sw = new Switch(c);
        sw.setChecked(on);
        sw.setOnCheckedChangeListener(listener);
        row.addView(sw);
        row.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return row;
    }

    static View divider(Context c) {
        View v = new View(c);
        v.setBackgroundColor(STROKE);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(c, 1));
        lp.setMargins(0, dp(c, 10), 0, dp(c, 10));
        v.setLayoutParams(lp);
        return v;
    }

    /**
     * Label/value status row. Clean LTR alignment on every locale:
     * label column and value column share the width by weight (never a
     * fixed narrow label that long labels overflow), with a clear gap
     * between them. Both sides wrap instead of truncating, so large
     * system fonts grow the row rather than colliding or clipping.
     */
    static LinearLayout kv(Context c, String key, String value) {
        LinearLayout row = new LinearLayout(c);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        row.setGravity(Gravity.TOP);
        row.setPadding(0, dp(c, 5), 0, dp(c, 5));
        row.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView k = text(c, key, 14f, FAINT, true);
        k.setGravity(Gravity.START | Gravity.TOP);
        k.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        k.setBreakStrategy(Layout.BREAK_STRATEGY_SIMPLE);
        k.setHyphenationFrequency(Layout.HYPHENATION_FREQUENCY_NONE);
        LinearLayout.LayoutParams keyLp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        keyLp.setMarginEnd(dp(c, 14));
        row.addView(k, keyLp);
        TextView v = text(c, value == null || value.length() == 0 ? "—" : value,
                14f, TEXT, false);
        v.setGravity(Gravity.START | Gravity.TOP);
        v.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        v.setBreakStrategy(Layout.BREAK_STRATEGY_SIMPLE);
        v.setHyphenationFrequency(Layout.HYPHENATION_FREQUENCY_NONE);
        v.setTextIsSelectable(true);
        row.addView(v, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1.25f));
        return row;
    }

    static String num(long v) {
        return NumberFormat.getIntegerInstance(Locale.US).format(v);
    }

    static String bytes(long v) {
        if (v < 1024L) return num(v) + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double d = v;
        int i = -1;
        while (d >= 1024.0 && i < units.length - 1) { d /= 1024.0; i++; }
        return String.format(Locale.US, "%.1f %s", d, units[i]);
    }

    static String date(long millis) {
        if (millis <= 0) return "—";
        return new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date(millis));
    }

    static String trim(String s, int max) {
        if (s == null) return "";
        s = s.trim();
        if (s.length() <= max) return s;
        int end = max;
        if (end > 0 && Character.isHighSurrogate(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(0, end);
    }
}
