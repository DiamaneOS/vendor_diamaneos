// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The DiamaneOS Project

import com.android.systemui.monet.DynamicColors;
import com.android.systemui.monet.SchemeTally;
import com.google.ux.material.libmonet.dynamiccolor.DynamicColor;
import com.google.ux.material.libmonet.dynamiccolor.DynamicScheme;
import com.google.ux.material.libmonet.dynamiccolor.DynamicScheme.Platform;
import com.google.ux.material.libmonet.hct.Hct;

import android.content.theming.ThemeStyle;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Prints the system_* colours of the default dynamic palette: the colours system_server's
 * ThemeOverlayHelper.createDynamicOverlay puts into android:dynamic_USER for the default theme
 * (seed and style from theming_defaults, contrast 0, phone). Run by generate.sh.
 */
public final class GenerateSystemPalette {
    public static void main(String[] args) {
        int seed = (int) Long.parseLong(args[0].replace("#", ""), 16) | 0xFF000000;
        int style = ThemeStyle.valueOf(args[1]);
        if (!SchemeTally.appliesTo(style)) {
            throw new IllegalArgumentException("ColorScheme does not build SchemeTally for " + args[1]);
        }
        // ColorScheme's seed rule: a seed under chroma 5 falls back to Sodium.
        Hct proposed = Hct.fromInt(seed);
        Hct seedHct = proposed.getChroma() < 5 ? Hct.fromInt(0xFFFBA700) : proposed;
        DynamicScheme light = new SchemeTally(List.of(seedHct), style, false, 0.0, Platform.PHONE);
        DynamicScheme dark = new SchemeTally(List.of(seedHct), style, true, 0.0, Platform.PHONE);

        // The same four sets ThemeOverlayHelper.createDynamicOverlay writes, in its naming.
        Map<String, Integer> out = new TreeMap<>();
        for (Map<String, DynamicColor> colors : List.of(DynamicColors.getAllNeutralPalette(),
                DynamicColors.getAllAccentPalette(), DynamicColors.getAllDynamicColorsMapped(),
                DynamicColors.getCustomColorsMapped())) {
            colors.forEach((name, color) -> {
                out.put("system_" + name + "_light", color.getArgb(light));
                out.put("system_" + name + "_dark", color.getArgb(dark));
            });
        }
        out.forEach((name, argb) -> System.out.printf("%s #%08x%n", name, argb));
    }
}
