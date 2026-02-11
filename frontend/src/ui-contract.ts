export const uiContract = {
  typography: {
    heading: "Space Grotesk",
    body: "Manrope",
    mono: "JetBrains Mono"
  },
  colors: {
    background: "#0F172A",
    surface: "#111827",
    primary: "#22C55E",
    accent: "#38BDF8",
    danger: "#EF4444",
    textPrimary: "#E5E7EB"
  },
  spacingScale: [4, 8, 12, 16, 24, 32],
  breakpoints: {
    sm: 640,
    md: 768,
    lg: 1024,
    xl: 1280
  },
  motion: {
    shortMs: 120,
    mediumMs: 180
  }
} as const;
