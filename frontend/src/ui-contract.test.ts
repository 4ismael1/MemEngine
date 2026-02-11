import { describe, expect, it } from "vitest";
import { uiContract } from "./ui-contract";

function hexToRgb(hex: string) {
  const normalized = hex.replace("#", "");
  const value = Number.parseInt(normalized, 16);
  return {
    r: (value >> 16) & 255,
    g: (value >> 8) & 255,
    b: value & 255
  };
}

function relativeLuminance({ r, g, b }: { r: number; g: number; b: number }) {
  const srgb = [r, g, b].map((channel) => channel / 255);
  const linear = srgb.map((channel) =>
    channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4
  );
  return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2];
}

function contrastRatio(hex1: string, hex2: string) {
  const l1 = relativeLuminance(hexToRgb(hex1));
  const l2 = relativeLuminance(hexToRgb(hex2));
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

describe("UI contract", () => {
  it("keeps explicit non-generic typography", () => {
    const fonts = Object.values(uiContract.typography).join(" ").toLowerCase();
    const forbidden = ["inter", "roboto", "arial", "system-ui"];
    for (const font of forbidden) {
      expect(fonts.includes(font)).toBe(false);
    }
  });

  it("meets WCAG AA contrast for primary text", () => {
    const ratio = contrastRatio(uiContract.colors.textPrimary, uiContract.colors.surface);
    expect(ratio).toBeGreaterThanOrEqual(4.5);
  });

  it("keeps breakpoint contract", () => {
    expect(uiContract.breakpoints).toEqual({
      sm: 640,
      md: 768,
      lg: 1024,
      xl: 1280
    });
  });

  it("uses a strictly increasing spacing scale", () => {
    const scale = uiContract.spacingScale;
    expect(scale.length).toBeGreaterThanOrEqual(6);
    for (let i = 1; i < scale.length; i += 1) {
      expect(scale[i]).toBeGreaterThan(scale[i - 1]);
    }
  });
});
