export type SplitDirection = "horizontal" | "vertical";

export type PaneNode =
  | {
      type: "leaf";
      paneId: string;
      sessionId: string | null;
    }
  | {
      type: "split";
      direction: SplitDirection;
      ratio: number;
      first: PaneNode;
      second: PaneNode;
    };

export function createLeaf(paneId: string, sessionId: string | null = null): PaneNode {
  return { type: "leaf", paneId, sessionId };
}

/** Splits the leaf matching `targetPaneId` into two sibling panes. */
export function splitPane(
  root: PaneNode,
  targetPaneId: string,
  newPaneId: string,
  direction: SplitDirection
): PaneNode {
  if (root.type === "leaf") {
    if (root.paneId !== targetPaneId) {
      return root;
    }
    return {
      type: "split",
      direction,
      ratio: 0.5,
      first: root,
      second: createLeaf(newPaneId),
    };
  }

  return {
    ...root,
    first: splitPane(root.first, targetPaneId, newPaneId, direction),
    second: splitPane(root.second, targetPaneId, newPaneId, direction),
  };
}

/** Closes `targetPaneId`, collapsing its parent split cleanly. Returns `null` if last pane closed. */
export function closePane(root: PaneNode, targetPaneId: string): PaneNode | null {
  if (root.type === "leaf") {
    return root.paneId === targetPaneId ? null : root;
  }

  const nextFirst = closePane(root.first, targetPaneId);
  const nextSecond = closePane(root.second, targetPaneId);

  if (nextFirst === null) {
    return nextSecond;
  }
  if (nextSecond === null) {
    return nextFirst;
  }
  return {
    ...root,
    first: nextFirst,
    second: nextSecond,
  };
}

export function listPaneIds(root: PaneNode): string[] {
  if (root.type === "leaf") {
    return [root.paneId];
  }
  return [...listPaneIds(root.first), ...listPaneIds(root.second)];
}
