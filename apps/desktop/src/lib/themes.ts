import type { ITheme } from "@xterm/xterm";

export interface TerminalThemePreset {
  id: string;
  name: string;
  xterm: ITheme;
}

export const TERMINAL_THEMES: TerminalThemePreset[] = [
  {
    id: "termish-dark",
    name: "Termish Dark",
    xterm: {
      background: "#0d1117",
      foreground: "#e6edf3",
      cursor: "#38bdf8",
      selectionBackground: "rgba(56, 189, 248, 0.28)",
    },
  },
  {
    id: "tokyo-night",
    name: "Tokyo Night",
    xterm: {
      background: "#1a1b26",
      foreground: "#c0caf5",
      cursor: "#7aa2f7",
      selectionBackground: "rgba(122, 162, 247, 0.3)",
    },
  },
  {
    id: "dracula",
    name: "Dracula",
    xterm: {
      background: "#282a36",
      foreground: "#f8f8f2",
      cursor: "#ff79c6",
      selectionBackground: "rgba(68, 71, 90, 0.75)",
    },
  },
  {
    id: "nord",
    name: "Nord",
    xterm: {
      background: "#2e3440",
      foreground: "#d8dee9",
      cursor: "#88c0d0",
      selectionBackground: "rgba(136, 192, 208, 0.28)",
    },
  },
];

export function getThemePreset(id: string): TerminalThemePreset {
  return TERMINAL_THEMES.find((t) => t.id === id) ?? TERMINAL_THEMES[0];
}

export function clampFontSize(size: number): number {
  return Math.max(10, Math.min(24, Math.round(size)));
}
