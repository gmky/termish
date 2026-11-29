import { describe, expect, it } from "vitest";
import {
  INITIAL_TAB_STATE,
  closeTab,
  openTab,
  selectTab,
  updateTab,
  type TerminalTab,
} from "./tabs";

function makeTab(id: string): TerminalTab {
  return {
    tabId: id,
    sessionId: null,
    title: `tab-${id}`,
    subtitle: "local",
    kind: "local",
    status: "connecting",
  };
}

describe("terminal tab workspace state", () => {
  it("opens tabs and activates the newest tab", () => {
    let state = openTab(INITIAL_TAB_STATE, makeTab("1"));
    state = openTab(state, makeTab("2"));

    expect(state.tabs.map((t) => t.tabId)).toEqual(["1", "2"]);
    expect(state.activeTabId).toBe("2");
  });

  it("updates status and sessionId for a specific tab", () => {
    let state = openTab(INITIAL_TAB_STATE, makeTab("1"));
    state = updateTab(state, "1", {
      sessionId: "sess-abc",
      status: "connected",
    });

    expect(state.tabs[0].sessionId).toBe("sess-abc");
    expect(state.tabs[0].status).toBe("connected");
  });

  it("selects neighbor tab cleanly when active tab closes", () => {
    let state = openTab(INITIAL_TAB_STATE, makeTab("1"));
    state = openTab(state, makeTab("2"));
    state = openTab(state, makeTab("3"));
    state = selectTab(state, "2");

    state = closeTab(state, "2");
    expect(state.tabs.map((t) => t.tabId)).toEqual(["1", "3"]);
    expect(state.activeTabId).toBe("3");

    state = closeTab(state, "3");
    expect(state.activeTabId).toBe("1");

    state = closeTab(state, "1");
    expect(state.activeTabId).toBeNull();
    expect(state.tabs).toHaveLength(0);
  });
});
