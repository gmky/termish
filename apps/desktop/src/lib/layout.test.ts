import { describe, expect, it } from "vitest";
import { closePane, createLeaf, listPaneIds, splitPane } from "./layout";

describe("split-pane layout tree", () => {
  it("splits a leaf pane and tracks all pane IDs", () => {
    const root = createLeaf("pane-1", "session-a");
    const split = splitPane(root, "pane-1", "pane-2", "vertical");

    expect(split.type).toBe("split");
    expect(listPaneIds(split)).toEqual(["pane-1", "pane-2"]);
  });

  it("collapses parent split when a child pane closes", () => {
    let tree = createLeaf("pane-1");
    tree = splitPane(tree, "pane-1", "pane-2", "horizontal");
    tree = splitPane(tree, "pane-2", "pane-3", "vertical");

    expect(listPaneIds(tree)).toEqual(["pane-1", "pane-2", "pane-3"]);

    const afterClose = closePane(tree, "pane-2");
    expect(afterClose).not.toBeNull();
    expect(listPaneIds(afterClose!)).toEqual(["pane-1", "pane-3"]);
  });

  it("returns null when closing the sole remaining pane", () => {
    const root = createLeaf("only");
    expect(closePane(root, "only")).toBeNull();
  });
});
