export type TabKind = "local" | "ssh";
export type TabStatus = "connecting" | "connected" | "closed" | "error";

export interface TerminalTab {
  tabId: string;
  sessionId: string | null;
  title: string;
  subtitle: string;
  kind: TabKind;
  status: TabStatus;
  statusDetail?: string;
}

export interface TabWorkspaceState {
  tabs: TerminalTab[];
  activeTabId: string | null;
}

export const INITIAL_TAB_STATE: TabWorkspaceState = {
  tabs: [],
  activeTabId: null,
};

export function openTab(
  state: TabWorkspaceState,
  tab: TerminalTab
): TabWorkspaceState {
  return {
    tabs: [...state.tabs, tab],
    activeTabId: tab.tabId,
  };
}

export function selectTab(
  state: TabWorkspaceState,
  tabId: string
): TabWorkspaceState {
  if (!state.tabs.some((t) => t.tabId === tabId)) {
    return state;
  }
  return { ...state, activeTabId: tabId };
}

export function updateTab(
  state: TabWorkspaceState,
  tabId: string,
  patch: Partial<Omit<TerminalTab, "tabId">>
): TabWorkspaceState {
  return {
    ...state,
    tabs: state.tabs.map((tab) =>
      tab.tabId === tabId ? { ...tab, ...patch } : tab
    ),
  };
}

/** Removes `tabId` and selects the nearest remaining neighbor if it was active. */
export function closeTab(
  state: TabWorkspaceState,
  tabId: string
): TabWorkspaceState {
  const index = state.tabs.findIndex((t) => t.tabId === tabId);
  if (index === -1) {
    return state;
  }

  const nextTabs = state.tabs.filter((t) => t.tabId !== tabId);
  let nextActive = state.activeTabId;
  if (state.activeTabId === tabId) {
    if (nextTabs.length === 0) {
      nextActive = null;
    } else {
      const fallbackIdx = Math.min(index, nextTabs.length - 1);
      nextActive = nextTabs[fallbackIdx].tabId;
    }
  }

  return {
    tabs: nextTabs,
    activeTabId: nextActive,
  };
}
