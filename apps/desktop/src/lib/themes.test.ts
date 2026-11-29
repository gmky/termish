import { describe, expect, it } from "vitest";
import { TERMINAL_THEMES, clampFontSize, getThemePreset } from "./themes";

describe("terminal theme presets", () => {
  it("resolves known presets and falls back to default", () => {
    expect(getThemePreset("dracula").name).toBe("Dracula");
    expect(getThemePreset("nonexistent").id).toBe(TERMINAL_THEMES[0].id);
  });

  it("clamps terminal font size within readable bounds", () => {
    expect(clampFontSize(6)).toBe(10);
    expect(clampFontSize(14)).toBe(14);
    expect(clampFontSize(40)).toBe(24);
  });
});
