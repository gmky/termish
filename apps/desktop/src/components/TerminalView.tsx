import { useEffect, useRef } from "react";
import { Terminal, type ITheme } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { WebglAddon } from "@xterm/addon-webgl";
import "@xterm/xterm/css/xterm.css";

export interface TerminalController {
  write: (data: Uint8Array | string) => void;
  focus: () => void;
  getSize: () => { cols: number; rows: number };
}

interface TerminalViewProps {
  visible: boolean;
  theme?: ITheme;
  fontSize?: number;
  onData: (bytes: Uint8Array) => void;
  onResize: (cols: number, rows: number) => void;
  onReady: (controller: TerminalController) => void;
}

const encoder = new TextEncoder();

export function TerminalView({
  visible,
  theme,
  fontSize = 13,
  onData,
  onResize,
  onReady,
}: TerminalViewProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const onDataRef = useRef(onData);
  const onResizeRef = useRef(onResize);
  const onReadyRef = useRef(onReady);

  onDataRef.current = onData;
  onResizeRef.current = onResize;
  onReadyRef.current = onReady;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) {
      return;
    }

    const term = new Terminal({
      cursorBlink: true,
      fontSize,
      fontFamily:
        '"JetBrains Mono", "SF Mono", Menlo, Monaco, Consolas, monospace',
      theme: theme ?? {
        background: "#0d1117",
        foreground: "#e6edf3",
        cursor: "#38bdf8",
        selectionBackground: "rgba(56, 189, 248, 0.28)",
      },
      scrollback: 10000,
    });

    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(container);

    try {
      const webgl = new WebglAddon();
      webgl.onContextLoss(() => webgl.dispose());
      term.loadAddon(webgl);
    } catch {
      // Fall back silently to canvas/DOM renderer when WebGL is unavailable.
    }

    fitAddon.fit();
    termRef.current = term;
    fitAddonRef.current = fitAddon;

    const disposable = term.onData((text) => {
      onDataRef.current(encoder.encode(text));
    });

    const observer = new ResizeObserver(() => {
      if (!container.offsetWidth || !container.offsetHeight) {
        return;
      }
      fitAddon.fit();
      onResizeRef.current(term.cols, term.rows);
    });
    observer.observe(container);

    onReadyRef.current({
      write: (data) => term.write(data),
      focus: () => term.focus(),
      getSize: () => ({ cols: term.cols, rows: term.rows }),
    });

    return () => {
      observer.disconnect();
      disposable.dispose();
      term.dispose();
      termRef.current = null;
      fitAddonRef.current = null;
    };
    // Intentionally mount Terminal once per pane; theme/fontSize update reactively below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (termRef.current && theme) {
      termRef.current.options.theme = theme;
    }
  }, [theme]);

  useEffect(() => {
    if (termRef.current && fitAddonRef.current) {
      termRef.current.options.fontSize = fontSize;
      if (visible) {
        fitAddonRef.current.fit();
        onResizeRef.current(termRef.current.cols, termRef.current.rows);
      }
    }
  }, [fontSize, visible]);

  useEffect(() => {
    if (visible && fitAddonRef.current && termRef.current) {
      fitAddonRef.current.fit();
      termRef.current.focus();
      onResizeRef.current(termRef.current.cols, termRef.current.rows);
    }
  }, [visible]);

  return (
    <div
      ref={containerRef}
      className="terminal-host"
      style={{
        display: visible ? "block" : "none",
        background: theme?.background ?? "#0d1117",
      }}
    />
  );
}
