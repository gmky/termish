import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { filterHosts } from "./lib/filter";
import { buildHostSummaries } from "./lib/inventory";
import {
  closeSession,
  commitSshConfigImport,
  connectSavedHostSession,
  connectSshSession,
  deleteGroup,
  deleteHost,
  deleteSnippet,
  isDesktopRuntime,
  listCredentials,
  listGroups,
  listHosts,
  listProviders,
  listSnippets,
  previewSshConfigImport,
  resizeSession,
  respondHostKey,
  spawnLocalSession,
  upsertCredential,
  upsertGroup,
  upsertHost,
  upsertSnippet,
  vaultInit,
  vaultLock,
  vaultStatus,
  vaultUnlock,
  vaultUnlockKeychain,
  writeSession,
  type ConnectSshInput,
  type CredentialSummary,
  type CredentialUpsertInput,
  type HostGroup,
  type HostKeyDecision,
  type HostKeyPrompt,
  type LocalVaultStatus,
  type ProviderSummary,
  type SavedHost,
  type SessionStatusEvent,
  type Snippet,
} from "./lib/ipc";
import { TERMINAL_THEMES, clampFontSize, getThemePreset } from "./lib/themes";
import {
  closePane,
  createLeaf,
  listPaneIds,
  splitPane,
  type PaneNode,
  type SplitDirection,
} from "./lib/layout";
import {
  INITIAL_TAB_STATE,
  closeTab,
  openTab,
  selectTab,
  updateTab,
  type TabWorkspaceState,
} from "./lib/tabs";
import { CommandPaletteModal, type PaletteItem } from "./components/CommandPaletteModal";
import { GroupEditorModal } from "./components/GroupEditorModal";
import { HostEditorModal } from "./components/HostEditorModal";
import { HostKeyModal } from "./components/HostKeyModal";
import {
  QuickConnectModal,
  type QuickConnectPrefill,
} from "./components/QuickConnectModal";
import { SftpBrowserModal } from "./components/SftpBrowserModal";
import { SnippetsModal } from "./components/SnippetsModal";
import { SplitPaneContainer } from "./components/SplitPaneContainer";
import { SyncModal } from "./components/SyncModal";
import {
  TerminalView,
  type TerminalController,
} from "./components/TerminalView";
import { TunnelManagerModal } from "./components/TunnelManagerModal";
import { VaultLockScreen } from "./components/VaultLockScreen";
import { VaultProvidersModal } from "./components/VaultProvidersModal";

interface PendingPrompt {
  promptId: string;
  prompt: HostKeyPrompt;
}

const NOW = new Date().toISOString();
const BROWSER_DEMO_HOSTS: SavedHost[] = [
  {
    id: "demo-bastion",
    name: "dmz-bastion",
    hostname: "bastion.example.com",
    port: 22,
    username: "ops",
    tags: ["bastion", "prod"],
    credential: { type: "ssh_agent" },
    jump_chain: { mode: "direct" },
    forward_agent: false,
    keepalive_interval_secs: 30,
    created_at: NOW,
    updated_at: NOW,
  },
  {
    id: "demo-db",
    name: "prod-db-01",
    hostname: "10.0.12.40",
    port: 22,
    username: "postgres",
    group_id: "demo-group-prod",
    tags: ["prod", "db"],
    credential: { type: "ssh_agent" },
    jump_chain: { mode: "inherit_from_group" },
    forward_agent: false,
    keepalive_interval_secs: 30,
    created_at: NOW,
    updated_at: NOW,
  },
];

const BROWSER_DEMO_GROUPS: HostGroup[] = [
  {
    id: "demo-group-prod",
    name: "Prod VPC",
    default_jump_chain: {
      hops: [{ type: "host_ref", host_id: "demo-bastion" }],
    },
    created_at: NOW,
    updated_at: NOW,
  },
];

export function App() {
  const desktop = isDesktopRuntime();

  const [vaultState, setVaultState] = useState<LocalVaultStatus>(
    desktop
      ? { state: "locked", has_keychain_unlock: false }
      : { state: "unlocked", vault_id: "browser-preview" }
  );
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [vaultBusy, setVaultBusy] = useState(false);

  const [query, setQuery] = useState("");
  const [hosts, setHosts] = useState<SavedHost[]>(
    desktop ? [] : BROWSER_DEMO_HOSTS
  );
  const [groups, setGroups] = useState<HostGroup[]>(
    desktop ? [] : BROWSER_DEMO_GROUPS
  );
  const [credentials, setCredentials] = useState<CredentialSummary[]>([]);
  const [providers, setProviders] = useState<ProviderSummary[]>([]);
  const [snippets, setSnippets] = useState<Snippet[]>([]);
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);
  const [showProvidersModal, setShowProvidersModal] = useState(false);
  const [showSnippetsModal, setShowSnippetsModal] = useState(false);
  const [showSyncModal, setShowSyncModal] = useState(false);
  const [showPalette, setShowPalette] = useState(false);
  const [broadcastInput, setBroadcastInput] = useState(false);
  const [themeId, setThemeId] = useState(
    localStorage.getItem("termish.themeId") ?? "termish-dark"
  );
  const [fontSize, setFontSize] = useState(13);
  const [sftpModalOpen, setSftpModalOpen] = useState(false);
  const [tunnelModalOpen, setTunnelModalOpen] = useState(false);

  const [tabState, setTabState] = useState<TabWorkspaceState>(INITIAL_TAB_STATE);
  const [tabLayouts, setTabLayouts] = useState<Record<string, PaneNode>>({});
  const [focusedPaneByTab, setFocusedPaneByTab] = useState<Record<string, string>>({});

  const [quickConnectPrefill, setQuickConnectPrefill] =
    useState<QuickConnectPrefill | null>(null);
  const [editingHost, setEditingHost] = useState<SavedHost | null | undefined>(
    undefined
  );
  const [editingGroup, setEditingGroup] = useState<HostGroup | null | undefined>(
    undefined
  );
  const [pendingPrompt, setPendingPrompt] = useState<PendingPrompt | null>(null);
  const [bannerMessage, setBannerMessage] = useState<string | null>(null);

  const controllersRef = useRef<Map<string, TerminalController>>(new Map());
  const pendingOutputRef = useRef<Map<string, Uint8Array[]>>(new Map());
  const sessionIdsByPaneRef = useRef<Map<string, string>>(new Map());

  const loadVaultInventory = useCallback(async () => {
    if (!desktop) {
      return;
    }
    const [loadedHosts, loadedGroups, loadedCreds, loadedProviders, loadedSnippets] =
      await Promise.all([
        listHosts(),
        listGroups(),
        listCredentials(),
        listProviders(),
        listSnippets(),
      ]);
    setHosts(loadedHosts);
    setGroups(loadedGroups);
    setCredentials(loadedCreds);
    setProviders(loadedProviders);
    setSnippets(loadedSnippets);
  }, [desktop]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowPalette((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (!desktop) {
      return;
    }
    void vaultStatus()
      .then((st) => {
        setVaultState(st);
        if (st.state === "unlocked") {
          void loadVaultInventory();
        }
      })
      .catch((err) => setVaultError(String(err)));
  }, [desktop, loadVaultInventory]);

  const handleVaultInit = useCallback(
    async (password: string, saveToKeychain: boolean) => {
      setVaultBusy(true);
      setVaultError(null);
      try {
        const vaultId = await vaultInit(password, saveToKeychain);
        setVaultState({ state: "unlocked", vault_id: vaultId });
        await loadVaultInventory();
      } catch (err) {
        setVaultError(String(err));
      } finally {
        setVaultBusy(false);
      }
    },
    [loadVaultInventory]
  );

  const handleVaultUnlock = useCallback(
    async (password: string, saveToKeychain: boolean) => {
      setVaultBusy(true);
      setVaultError(null);
      try {
        const vaultId = await vaultUnlock(password, saveToKeychain);
        setVaultState({ state: "unlocked", vault_id: vaultId });
        await loadVaultInventory();
      } catch (err) {
        setVaultError(String(err));
      } finally {
        setVaultBusy(false);
      }
    },
    [loadVaultInventory]
  );

  const handleVaultUnlockKeychain = useCallback(async () => {
    setVaultBusy(true);
    setVaultError(null);
    try {
      const vaultId = await vaultUnlockKeychain();
      setVaultState({ state: "unlocked", vault_id: vaultId });
      await loadVaultInventory();
    } catch (err) {
      setVaultError(String(err));
    } finally {
      setVaultBusy(false);
    }
  }, [loadVaultInventory]);

  const handleVaultLock = useCallback(async () => {
    if (!desktop) {
      return;
    }
    await vaultLock();
    setHosts([]);
    setGroups([]);
    setCredentials([]);
    const st = await vaultStatus();
    setVaultState(st);
  }, [desktop]);

  const summaries = useMemo(
    () => buildHostSummaries(hosts, groups, credentials),
    [hosts, groups, credentials]
  );

  const visibleHosts = useMemo(() => {
    const byGroup = selectedGroupId
      ? hosts.filter((h) => h.group_id === selectedGroupId)
      : hosts;
    const allowedIds = new Set(byGroup.map((h) => h.id));
    return filterHosts(
      summaries.filter((s) => allowedIds.has(s.id)),
      query
    );
  }, [hosts, summaries, selectedGroupId, query]);

  const hostsById = useMemo(
    () => new Map(hosts.map((h) => [h.id, h])),
    [hosts]
  );

  const flushOutput = useCallback((paneId: string, chunk: Uint8Array) => {
    const controller = controllersRef.current.get(paneId);
    if (controller) {
      controller.write(chunk);
    } else {
      const queue = pendingOutputRef.current.get(paneId) ?? [];
      queue.push(chunk);
      pendingOutputRef.current.set(paneId, queue);
    }
  }, []);

  const handleStatusEvent = useCallback(
    (tabId: string, paneId: string, event: SessionStatusEvent) => {
      switch (event.type) {
        case "state_changed": {
          const st = event.state;
          if (st.state === "connected") {
            setTabState((prev) =>
              updateTab(prev, tabId, { status: "connected", statusDetail: undefined })
            );
          } else if (st.state === "connecting_jump_chain") {
            setTabState((prev) =>
              updateTab(prev, tabId, {
                status: "connecting",
                statusDetail: `Bastion hop ${st.hop_index}/${st.total_hops}`,
              })
            );
          } else if (st.state === "failed") {
            setTabState((prev) =>
              updateTab(prev, tabId, { status: "error", statusDetail: st.message })
            );
          }
          break;
        }
        case "host_key_prompt":
          setPendingPrompt({ promptId: event.prompt_id, prompt: event.prompt });
          break;
        case "closed":
          setTabState((prev) =>
            updateTab(prev, tabId, { status: "closed", statusDetail: "Disconnected" })
          );
          break;
        case "error":
          controllersRef.current
            .get(paneId)
            ?.write(`\r\n\x1b[31m[Termish Error] ${event.message}\x1b[0m\r\n`);
          setTabState((prev) =>
            updateTab(prev, tabId, { status: "error", statusDetail: event.message })
          );
          break;
      }
    },
    []
  );

  const registerTabWithSinglePane = useCallback(
    (title: string, subtitle: string, kind: "local" | "ssh") => {
      const tabId = crypto.randomUUID();
      const paneId = crypto.randomUUID();
      setTabState((prev) =>
        openTab(prev, {
          tabId,
          sessionId: null,
          title,
          subtitle,
          kind,
          status: "connecting",
        })
      );
      setTabLayouts((prev) => ({ ...prev, [tabId]: createLeaf(paneId) }));
      setFocusedPaneByTab((prev) => ({ ...prev, [tabId]: paneId }));
      return { tabId, paneId };
    },
    []
  );

  const attachLocalPtyToPane = useCallback(
    async (tabId: string, paneId: string) => {
      if (!desktop) {
        setBannerMessage("Run via `npm run tauri dev` to attach a live local PTY.");
        return;
      }
      try {
        const sessionId = await spawnLocalSession(
          120,
          36,
          (chunk) => flushOutput(paneId, chunk),
          (ev) => handleStatusEvent(tabId, paneId, ev)
        );
        sessionIdsByPaneRef.current.set(paneId, sessionId);
        setTabState((prev) => updateTab(prev, tabId, { sessionId }));
      } catch (err) {
        setTabState((prev) =>
          updateTab(prev, tabId, { status: "error", statusDetail: String(err) })
        );
      }
    },
    [desktop, flushOutput, handleStatusEvent]
  );

  const handleNewLocalTerminal = useCallback(async () => {
    const { tabId, paneId } = registerTabWithSinglePane(
      "Local Shell",
      "local pty",
      "local"
    );
    await attachLocalPtyToPane(tabId, paneId);
  }, [registerTabWithSinglePane, attachLocalPtyToPane]);

  const handleSplitActivePane = useCallback(
    async (direction: SplitDirection) => {
      const activeTabId = tabState.activeTabId;
      if (!activeTabId) {
        return;
      }
      const layout = tabLayouts[activeTabId];
      if (!layout) {
        return;
      }
      const targetPaneId =
        focusedPaneByTab[activeTabId] ?? listPaneIds(layout)[0];
      const newPaneId = crypto.randomUUID();
      setTabLayouts((prev) => ({
        ...prev,
        [activeTabId]: splitPane(prev[activeTabId], targetPaneId, newPaneId, direction),
      }));
      setFocusedPaneByTab((prev) => ({ ...prev, [activeTabId]: newPaneId }));
      await attachLocalPtyToPane(activeTabId, newPaneId);
    },
    [tabState.activeTabId, tabLayouts, focusedPaneByTab, attachLocalPtyToPane]
  );

  const handleClosePane = useCallback(
    async (tabId: string, paneId: string) => {
      const sid = sessionIdsByPaneRef.current.get(paneId);
      sessionIdsByPaneRef.current.delete(paneId);
      controllersRef.current.delete(paneId);
      pendingOutputRef.current.delete(paneId);
      if (sid && desktop) {
        await closeSession(sid).catch(() => undefined);
      }

      const currentLayout = tabLayouts[tabId];
      if (!currentLayout) {
        return;
      }
      const nextLayout = closePane(currentLayout, paneId);
      if (!nextLayout) {
        setTabState((prev) => closeTab(prev, tabId));
        setTabLayouts((prev) => {
          const copy = { ...prev };
          delete copy[tabId];
          return copy;
        });
      } else {
        setTabLayouts((prev) => ({ ...prev, [tabId]: nextLayout }));
        setFocusedPaneByTab((prev) => ({
          ...prev,
          [tabId]: listPaneIds(nextLayout)[0],
        }));
      }
    },
    [desktop, tabLayouts]
  );

  const handleCloseTab = useCallback(
    async (tabId: string) => {
      const layout = tabLayouts[tabId];
      const paneIds = layout ? listPaneIds(layout) : [];
      for (const paneId of paneIds) {
        const sid = sessionIdsByPaneRef.current.get(paneId);
        sessionIdsByPaneRef.current.delete(paneId);
        controllersRef.current.delete(paneId);
        pendingOutputRef.current.delete(paneId);
        if (sid && desktop) {
          await closeSession(sid).catch(() => undefined);
        }
      }
      setTabState((prev) => closeTab(prev, tabId));
      setTabLayouts((prev) => {
        const copy = { ...prev };
        delete copy[tabId];
        return copy;
      });
    },
    [desktop, tabLayouts]
  );

  const handleSshConnect = useCallback(
    async (label: string, partial: Omit<ConnectSshInput, "cols" | "rows">) => {
      setQuickConnectPrefill(null);
      const subtitle =
        partial.jump_hops.length > 0
          ? `${partial.target.hostname} via ${partial.jump_hops[0].hostname}`
          : `${partial.target.hostname}:${partial.target.port}`;
      const { tabId, paneId } = registerTabWithSinglePane(label, subtitle, "ssh");

      if (!desktop) {
        setBannerMessage("Run via `npm run tauri dev` to open live SSH sessions.");
        return;
      }

      try {
        const sessionId = await connectSshSession(
          { ...partial, cols: 120, rows: 36 },
          (chunk) => flushOutput(paneId, chunk),
          (ev) => handleStatusEvent(tabId, paneId, ev)
        );
        sessionIdsByPaneRef.current.set(paneId, sessionId);
        setTabState((prev) => updateTab(prev, tabId, { sessionId }));
      } catch (err) {
        setTabState((prev) =>
          updateTab(prev, tabId, { status: "error", statusDetail: String(err) })
        );
      }
    },
    [desktop, registerTabWithSinglePane, flushOutput, handleStatusEvent]
  );

  const handleConnectSavedHost = useCallback(
    async (host: SavedHost) => {
      if (host.credential.type === "prompt") {
        setQuickConnectPrefill({
          label: host.name,
          hostname: host.hostname,
          port: host.port,
          username: host.username ?? undefined,
        });
        return;
      }

      const { tabId, paneId } = registerTabWithSinglePane(
        host.name,
        `${host.hostname}:${host.port}`,
        "ssh"
      );

      if (!desktop) {
        setBannerMessage("Run via `npm run tauri dev` to open live SSH sessions.");
        return;
      }

      try {
        const sessionId = await connectSavedHostSession(
          host.id,
          120,
          36,
          (chunk) => flushOutput(paneId, chunk),
          (ev) => handleStatusEvent(tabId, paneId, ev)
        );
        sessionIdsByPaneRef.current.set(paneId, sessionId);
        setTabState((prev) => updateTab(prev, tabId, { sessionId }));
      } catch (err) {
        controllersRef.current
          .get(paneId)
          ?.write(`\r\n\x1b[31m[Connect Error] ${String(err)}\x1b[0m\r\n`);
        setTabState((prev) =>
          updateTab(prev, tabId, { status: "error", statusDetail: String(err) })
        );
      }
    },
    [desktop, registerTabWithSinglePane, flushOutput, handleStatusEvent]
  );

  const handleSaveHost = useCallback(
    async (host: SavedHost) => {
      setEditingHost(undefined);
      if (desktop) {
        const saved = await upsertHost(host);
        setHosts((prev) => {
          const idx = prev.findIndex((h) => h.id === saved.id);
          return idx === -1
            ? [saved, ...prev]
            : prev.map((h) => (h.id === saved.id ? saved : h));
        });
      } else {
        setHosts((prev) => {
          const idx = prev.findIndex((h) => h.id === host.id);
          return idx === -1
            ? [host, ...prev]
            : prev.map((h) => (h.id === host.id ? host : h));
        });
      }
    },
    [desktop]
  );

  const handleDeleteHost = useCallback(
    async (id: string) => {
      if (desktop) {
        await deleteHost(id);
      }
      setHosts((prev) => prev.filter((h) => h.id !== id));
    },
    [desktop]
  );

  const handleSaveGroup = useCallback(
    async (group: HostGroup) => {
      setEditingGroup(undefined);
      if (desktop) {
        const saved = await upsertGroup(group);
        setGroups((prev) => {
          const idx = prev.findIndex((g) => g.id === saved.id);
          return idx === -1
            ? [saved, ...prev]
            : prev.map((g) => (g.id === saved.id ? saved : g));
        });
      } else {
        setGroups((prev) => {
          const idx = prev.findIndex((g) => g.id === group.id);
          return idx === -1
            ? [group, ...prev]
            : prev.map((g) => (g.id === group.id ? group : g));
        });
      }
    },
    [desktop]
  );

  const handleDeleteGroup = useCallback(
    async (id: string) => {
      if (desktop) {
        await deleteGroup(id);
      }
      setGroups((prev) => prev.filter((g) => g.id !== id));
      if (selectedGroupId === id) {
        setSelectedGroupId(null);
      }
    },
    [desktop, selectedGroupId]
  );

  const handleCreateCredential = useCallback(
    async (input: CredentialUpsertInput): Promise<CredentialSummary> => {
      if (desktop) {
        const saved = await upsertCredential(input);
        setCredentials((prev) => [saved, ...prev]);
        return saved;
      }
      const demo: CredentialSummary = {
        id: crypto.randomUUID(),
        name: input.name,
        username: input.username,
        kind: input.kind.kind,
        updated_at: new Date().toISOString(),
      };
      setCredentials((prev) => [demo, ...prev]);
      return demo;
    },
    [desktop]
  );

  const handleImportSshConfig = useCallback(async () => {
    if (!desktop) {
      setBannerMessage("Run via `npm run tauri dev` to import ~/.ssh/config.");
      return;
    }
    try {
      const imported = await previewSshConfigImport();
      if (imported.hosts.length === 0) {
        setBannerMessage("No concrete hosts found in ~/.ssh/config");
        return;
      }
      const count = await commitSshConfigImport(imported.hosts);
      await loadVaultInventory();
      setBannerMessage(
        `Encrypted & imported ${count} hosts from ~/.ssh/config into Local Vault`
      );
    } catch (err) {
      setBannerMessage(`SSH config import failed: ${String(err)}`);
    }
  }, [desktop, loadVaultInventory]);

  const handleHostKeyDecision = useCallback(
    async (decision: HostKeyDecision) => {
      if (!pendingPrompt) {
        return;
      }
      const { promptId } = pendingPrompt;
      setPendingPrompt(null);
      await respondHostKey(promptId, decision).catch(() => undefined);
    },
    [pendingPrompt]
  );

  const handleSaveSnippet = useCallback(
    async (snippet: Snippet) => {
      if (desktop) {
        const saved = await upsertSnippet(snippet);
        setSnippets((prev) => [saved, ...prev.filter((s) => s.id !== saved.id)]);
      } else {
        setSnippets((prev) => [snippet, ...prev.filter((s) => s.id !== snippet.id)]);
      }
    },
    [desktop]
  );

  const handleDeleteSnippet = useCallback(
    async (id: string) => {
      if (desktop) {
        await deleteSnippet(id);
      }
      setSnippets((prev) => prev.filter((s) => s.id !== id));
    },
    [desktop]
  );

  const handleSendToPanes = useCallback(
    (command: string, broadcastAllPanes: boolean) => {
      const activeTabId = tabState.activeTabId;
      if (!activeTabId) {
        return;
      }
      const layout = tabLayouts[activeTabId];
      if (!layout) {
        return;
      }
      const targetPanes = broadcastAllPanes
        ? listPaneIds(layout)
        : [focusedPaneByTab[activeTabId] ?? listPaneIds(layout)[0]];
      const bytes = new TextEncoder().encode(command);
      for (const paneId of targetPanes) {
        const sid = sessionIdsByPaneRef.current.get(paneId);
        if (sid && desktop) {
          void writeSession(sid, bytes);
        }
      }
    },
    [desktop, tabState.activeTabId, tabLayouts, focusedPaneByTab]
  );

  const activeTheme = useMemo(() => getThemePreset(themeId), [themeId]);

  const paletteActions = useMemo<PaletteItem[]>(
    () => [
      {
        id: "act-local",
        category: "Action",
        title: "Open Local Shell",
        subtitle: "Spawn a new local PTY terminal tab",
        onSelect: () => void handleNewLocalTerminal(),
      },
      {
        id: "act-quick-ssh",
        category: "Action",
        title: "Quick Connect SSH / Bastion",
        subtitle: "Connect directly or via ProxyJump bastion",
        onSelect: () => setQuickConnectPrefill({}),
      },
      {
        id: "act-snippets",
        category: "Action",
        title: "Manage Parameterized Snippets",
        subtitle: "Create or broadcast reusable commands",
        onSelect: () => setShowSnippetsModal(true),
      },
      {
        id: "act-vaults",
        category: "Action",
        title: "Configure External Vaults",
        subtitle: "HashiCorp Vault KV & Bitwarden / Vaultwarden",
        onSelect: () => setShowProvidersModal(true),
      },
      {
        id: "act-sync",
        category: "Action",
        title: "Zero-Knowledge Folder Sync",
        subtitle: "Sync encrypted envelopes via iCloud / Dropbox / Syncthing",
        onSelect: () => setShowSyncModal(true),
      },
      {
        id: "act-broadcast",
        category: "Action",
        title: broadcastInput ? "Disable Broadcast Input" : "Enable Broadcast Input",
        subtitle: "Send keystrokes to every pane in the active tab",
        onSelect: () => setBroadcastInput((v) => !v),
      },
    ],
    [broadcastInput, handleNewLocalTerminal]
  );

  if (vaultState.state !== "unlocked") {
    return (
      <VaultLockScreen
        status={vaultState}
        error={vaultError}
        busy={vaultBusy}
        onInitialize={(pw, kc) => void handleVaultInit(pw, kc)}
        onUnlock={(pw, kc) => void handleVaultUnlock(pw, kc)}
        onUnlockKeychain={() => void handleVaultUnlockKeychain()}
      />
    );
  }

  /* Determine icon for host */
  const hostIcon = (summary: { jumpSummary?: string | null }) => {
    if (summary.jumpSummary) return { emoji: "⛓", cls: "bastion" };
    return { emoji: "🖥", cls: "" };
  };

  return (
    <div className="app-shell">
      {/* ── Icon nav rail ── */}
      <nav className="nav-rail" aria-label="Navigation">
        <div className="rail-logo" title="Termish">T</div>
        <div className="rail-nav">
          <button
            type="button"
            className="rail-btn active"
            title="Hosts"
          >
            🖥
            <span className="rail-tooltip">Hosts</span>
          </button>
          <button
            type="button"
            className="rail-btn"
            title="Snippets"
            onClick={() => setShowSnippetsModal(true)}
          >
            📋
            <span className="rail-tooltip">Snippets</span>
          </button>
          <button
            type="button"
            className="rail-btn"
            title="Vaults"
            onClick={() => setShowProvidersModal(true)}
          >
            🔐
            <span className="rail-tooltip">Vaults</span>
          </button>
          <button
            type="button"
            className="rail-btn"
            title="Sync"
            onClick={() => setShowSyncModal(true)}
          >
            🔄
            <span className="rail-tooltip">Sync</span>
          </button>
          <button
            type="button"
            className="rail-btn"
            title="Command Palette (⌘K)"
            onClick={() => setShowPalette(true)}
          >
            ⌘
            <span className="rail-tooltip">Command Palette ⌘K</span>
          </button>
        </div>
        <div className="rail-spacer" />
        <div className="rail-bottom">
          {desktop && (
            <button
              type="button"
              className="rail-btn"
              title="Lock vault"
              onClick={() => void handleVaultLock()}
            >
              🔒
              <span className="rail-tooltip">Lock Vault</span>
            </button>
          )}
        </div>
      </nav>

      {/* ── Host panel ── */}
      <aside className="sidebar">
        <div className="panel-header">
          <div className="panel-title-row">
            <span className="panel-title">Hosts</span>
            <div className="panel-actions">
              <button
                type="button"
                className="btn-new-host btn-sm"
                onClick={() => setQuickConnectPrefill({})}
                title="Quick SSH Connect"
              >
                ⚡ Quick SSH
              </button>
            </div>
          </div>
          <div className="search-wrap">
            <span className="search-icon">🔍</span>
            <input
              className="search-input"
              type="search"
              placeholder="Search hosts, groups, tags…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </div>

        {/* Group chips */}
        <div className="group-chips">
          <button
            type="button"
            className={`chip ${selectedGroupId === null ? "active" : ""}`}
            onClick={() => setSelectedGroupId(null)}
          >
            All {hosts.length > 0 && <span style={{ opacity: 0.7 }}>({hosts.length})</span>}
          </button>
          {groups.map((g) => (
            <span key={g.id} className="chip-wrap">
              <button
                type="button"
                className={`chip ${selectedGroupId === g.id ? "active" : ""}`}
                onClick={() => setSelectedGroupId(g.id)}
              >
                {g.default_jump_chain?.hops.length ? "⛓ " : "📁 "}
                {g.name}
              </button>
              <button
                type="button"
                className="chip-action"
                title="Edit group"
                onClick={() => setEditingGroup(g)}
              >
                ✎
              </button>
              <button
                type="button"
                className="chip-action"
                title="Delete group"
                onClick={() => void handleDeleteGroup(g.id)}
              >
                ×
              </button>
            </span>
          ))}
          <button
            type="button"
            className="chip"
            onClick={() => setEditingGroup(null)}
            title="Add group"
          >
            + Group
          </button>
        </div>

        {/* Host list */}
        <div className="sidebar-list-wrap">
          <div className="section-header">
            <span className="section-label">
              {selectedGroupId
                ? (groups.find((g) => g.id === selectedGroupId)?.name ?? "Group")
                : "All Hosts"}
              {" "}({visibleHosts.length})
            </span>
            <div className="header-links">
              <button
                type="button"
                className="link-btn"
                onClick={() => setEditingHost(null)}
              >
                + Host
              </button>
              <button
                type="button"
                className="link-btn"
                onClick={() => void handleImportSshConfig()}
              >
                Import
              </button>
            </div>
          </div>

          <ul className="host-list">
            {/* Local shell quick-access */}
            <li className="host-card">
              <button
                type="button"
                className="host-item"
                onClick={() => void handleNewLocalTerminal()}
              >
                <span className="host-icon local">💻</span>
                <span className="host-info">
                  <span className="host-title">Local Shell</span>
                  <span className="host-meta">Open a local PTY terminal</span>
                </span>
              </button>
            </li>

            {visibleHosts.map((summary) => {
              const rawHost = hostsById.get(summary.id);
              const { emoji, cls } = hostIcon(summary);
              return (
                <li key={summary.id} className="host-card">
                  <button
                    type="button"
                    className="host-item"
                    onClick={() => {
                      if (rawHost) void handleConnectSavedHost(rawHost);
                    }}
                  >
                    <span className={`host-icon ${cls}`}>{emoji}</span>
                    <span className="host-info">
                      <span className="host-title">{summary.name}</span>
                      <span className="host-meta">
                        {summary.username ? `${summary.username}@` : ""}
                        {summary.hostname}
                        {summary.jumpSummary ? ` · via ${summary.jumpSummary}` : ""}
                      </span>
                      {summary.vaultLabel && (
                        <span className="host-meta" style={{ opacity: 0.7 }}>
                          {summary.vaultLabel}
                        </span>
                      )}
                    </span>
                  </button>
                  {rawHost && (
                    <div className="host-card-actions">
                      <button
                        type="button"
                        className="icon-btn"
                        title="Edit host"
                        onClick={() => setEditingHost(rawHost)}
                      >
                        ✎
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        title="Delete host"
                        onClick={() => void handleDeleteHost(rawHost.id)}
                      >
                        ×
                      </button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      </aside>

      <main className="workspace">
        {bannerMessage && (
          <div className="status-banner">
            <span>{bannerMessage}</span>
            <button
              type="button"
              className="link-btn"
              onClick={() => setBannerMessage(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {tabState.tabs.length > 0 && (
          <div className="tab-bar" role="tablist">
            <div className="tab-strip">
              {tabState.tabs.map((tab) => (
                <div
                  key={tab.tabId}
                  role="tab"
                  aria-selected={tabState.activeTabId === tab.tabId}
                  className={`tab-pill ${
                    tabState.activeTabId === tab.tabId ? "active" : ""
                  }`}
                  onClick={() =>
                    setTabState((prev) => selectTab(prev, tab.tabId))
                  }
                >
                  <span className={`status-dot status-${tab.status}`} />
                  <span className="tab-title">{tab.title}</span>
                  <button
                    type="button"
                    className="tab-close"
                    aria-label={`Close ${tab.title}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleCloseTab(tab.tabId);
                    }}
                  >
                    ×
                  </button>
                </div>
              ))}
            </div>

            <div className="split-toolbar">
              {tabState.tabs.find((t) => t.tabId === tabState.activeTabId)
                ?.kind === "ssh" &&
                tabState.tabs.find((t) => t.tabId === tabState.activeTabId)
                  ?.sessionId && (
                  <>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      onClick={() => setSftpModalOpen(true)}
                      title="SFTP browser"
                    >
                      📂 SFTP
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      onClick={() => setTunnelModalOpen(true)}
                      title="Port tunnels"
                    >
                      🔗 Tunnels
                    </button>
                    <span className="toolbar-divider" />
                  </>
                )}
              <button
                type="button"
                className={`btn-xs ${broadcastInput ? "btn-primary" : "btn-ghost"}`}
                onClick={() => setBroadcastInput((v) => !v)}
                title="Broadcast keystrokes to all panes in this tab"
              >
                📡 {broadcastInput ? "Broadcast ON" : "Broadcast"}
              </button>
              <span className="toolbar-divider" />
              <select
                className="theme-select"
                aria-label="Terminal theme"
                value={themeId}
                onChange={(e) => {
                  setThemeId(e.target.value);
                  localStorage.setItem("termish.themeId", e.target.value);
                }}
              >
                {TERMINAL_THEMES.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setFontSize((s) => clampFontSize(s - 1))}
                title="Decrease font size"
              >
                A−
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setFontSize((s) => clampFontSize(s + 1))}
                title="Increase font size"
              >
                A+
              </button>
              <span className="toolbar-divider" />
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => void handleSplitActivePane("vertical")}
                title="Split right"
              >
                ⬜ Split →
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => void handleSplitActivePane("horizontal")}
                title="Split down"
              >
                ⬜ Split ↓
              </button>
            </div>
          </div>
        )}

        <div className="terminal-stage">
          {tabState.tabs.length === 0 ? (
            <section className="empty-state">
              <div className="empty-icon">🔐</div>
              <h1>Vault Ready</h1>
              <p>
                Select a saved host to open a session, or use Quick SSH for a
                one-off connection — including bastion jump chains and encrypted
                credentials.
              </p>
              <div className="empty-actions">
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => setEditingHost(null)}
                >
                  + Add Host
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => void handleNewLocalTerminal()}
                >
                  💻 Local Shell
                </button>
                <button
                  type="button"
                  className="btn-primary"
                  onClick={() => setQuickConnectPrefill({})}
                >
                  ⚡ Quick SSH
                </button>
              </div>
            </section>
          ) : (
            tabState.tabs.map((tab) => {
              const layout = tabLayouts[tab.tabId];
              if (!layout) {
                return null;
              }
              const isTabVisible = tabState.activeTabId === tab.tabId;
              const multiPane = listPaneIds(layout).length > 1;
              return (
                <div
                  key={tab.tabId}
                  className="tab-canvas"
                  style={{ display: isTabVisible ? "flex" : "none" }}
                >
                  <SplitPaneContainer
                    node={layout}
                    renderLeaf={(paneId) => (
                      <div
                        className={`pane-frame ${
                          focusedPaneByTab[tab.tabId] === paneId
                            ? "pane-focused"
                            : ""
                        }`}
                        onClick={() =>
                          setFocusedPaneByTab((prev) => ({
                            ...prev,
                            [tab.tabId]: paneId,
                          }))
                        }
                      >
                        {multiPane && (
                          <button
                            type="button"
                            className="pane-close-btn"
                            title="Close pane"
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleClosePane(tab.tabId, paneId);
                            }}
                          >
                            ×
                          </button>
                        )}
                        <TerminalView
                          visible={isTabVisible}
                          theme={activeTheme.xterm}
                          fontSize={fontSize}
                          onReady={(controller) => {
                            controllersRef.current.set(paneId, controller);
                            const queued = pendingOutputRef.current.get(paneId);
                            if (queued) {
                              for (const chunk of queued) {
                                controller.write(chunk);
                              }
                              pendingOutputRef.current.delete(paneId);
                            }
                          }}
                          onData={(bytes) => {
                            if (!desktop) {
                              return;
                            }
                            if (broadcastInput) {
                              for (const pid of listPaneIds(layout)) {
                                const targetSid =
                                  sessionIdsByPaneRef.current.get(pid);
                                if (targetSid) {
                                  void writeSession(targetSid, bytes);
                                }
                              }
                            } else {
                              const sid = sessionIdsByPaneRef.current.get(paneId);
                              if (sid) {
                                void writeSession(sid, bytes);
                              }
                            }
                          }}
                          onResize={(cols, rows) => {
                            const sid = sessionIdsByPaneRef.current.get(paneId);
                            if (sid && desktop) {
                              void resizeSession(sid, cols, rows);
                            }
                          }}
                        />
                      </div>
                    )}
                  />
                </div>
              );
            })
          )}
        </div>
      </main>

      {quickConnectPrefill !== null && (
        <QuickConnectModal
          prefill={quickConnectPrefill}
          onCancel={() => setQuickConnectPrefill(null)}
          onConnect={(label, req) => void handleSshConnect(label, req)}
        />
      )}

      {editingHost !== undefined && (
        <HostEditorModal
          initial={editingHost}
          hosts={hosts}
          groups={groups}
          credentials={credentials}
          externalProviders={providers.filter((p) => p.kind !== "local_vault")}
          onCreateCredential={handleCreateCredential}
          onSave={(h) => void handleSaveHost(h)}
          onCancel={() => setEditingHost(undefined)}
        />
      )}

      {showProvidersModal && (
        <VaultProvidersModal
          providers={providers}
          onRefresh={loadVaultInventory}
          onClose={() => setShowProvidersModal(false)}
        />
      )}

      {sftpModalOpen &&
        (() => {
          const activeTab = tabState.tabs.find(
            (t) => t.tabId === tabState.activeTabId
          );
          if (!activeTab?.sessionId) {
            return null;
          }
          return (
            <SftpBrowserModal
              sessionId={activeTab.sessionId}
              sessionTitle={activeTab.title}
              onClose={() => setSftpModalOpen(false)}
            />
          );
        })()}

      {tunnelModalOpen &&
        (() => {
          const activeTab = tabState.tabs.find(
            (t) => t.tabId === tabState.activeTabId
          );
          if (!activeTab?.sessionId) {
            return null;
          }
          return (
            <TunnelManagerModal
              sessionId={activeTab.sessionId}
              sessionTitle={activeTab.title}
              onClose={() => setTunnelModalOpen(false)}
            />
          );
        })()}

      {editingGroup !== undefined && (
        <GroupEditorModal
          initial={editingGroup}
          groups={groups}
          hosts={hosts}
          onSave={(g) => void handleSaveGroup(g)}
          onCancel={() => setEditingGroup(undefined)}
        />
      )}

      {pendingPrompt !== null && (
        <HostKeyModal
          prompt={pendingPrompt.prompt}
          onDecision={(d) => void handleHostKeyDecision(d)}
        />
      )}

      {showPalette && (
        <CommandPaletteModal
          hosts={hosts}
          snippets={snippets}
          actions={paletteActions}
          onConnectHost={(h) => void handleConnectSavedHost(h)}
          onRunSnippet={(s) => handleSendToPanes(`${s.command}\n`, broadcastInput)}
          onClose={() => setShowPalette(false)}
        />
      )}

      {showSnippetsModal && (
        <SnippetsModal
          snippets={snippets}
          hasActiveTab={tabState.activeTabId !== null}
          onSaveSnippet={handleSaveSnippet}
          onDeleteSnippet={handleDeleteSnippet}
          onExecuteCommand={handleSendToPanes}
          onClose={() => setShowSnippetsModal(false)}
        />
      )}

      {showSyncModal && (
        <SyncModal
          onSynced={loadVaultInventory}
          onClose={() => setShowSyncModal(false)}
        />
      )}
    </div>
  );
}
