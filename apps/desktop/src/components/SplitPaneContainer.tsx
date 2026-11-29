import type { ReactNode } from "react";
import type { PaneNode } from "../lib/layout";

interface SplitPaneContainerProps {
  node: PaneNode;
  renderLeaf: (paneId: string) => ReactNode;
}

export function SplitPaneContainer({
  node,
  renderLeaf,
}: SplitPaneContainerProps) {
  if (node.type === "leaf") {
    return <div className="split-leaf">{renderLeaf(node.paneId)}</div>;
  }

  return (
    <div
      className={`split-container split-${node.direction}`}
      style={{
        gridTemplateColumns:
          node.direction === "vertical"
            ? `${node.ratio}fr ${1 - node.ratio}fr`
            : "1fr",
        gridTemplateRows:
          node.direction === "horizontal"
            ? `${node.ratio}fr ${1 - node.ratio}fr`
            : "1fr",
      }}
    >
      <SplitPaneContainer node={node.first} renderLeaf={renderLeaf} />
      <SplitPaneContainer node={node.second} renderLeaf={renderLeaf} />
    </div>
  );
}
