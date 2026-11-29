import { describe, expect, it } from "vitest";
import { extractSnippetVariables, renderSnippetTemplate } from "./snippets";

describe("snippet template helpers", () => {
  it("extracts unique variables in order", () => {
    expect(
      extractSnippetVariables("docker logs --tail {{lines}} -f {{ svc }} && echo {{svc}}")
    ).toEqual(["lines", "svc"]);
  });

  it("renders templates and reports missing variables", () => {
    const missing = renderSnippetTemplate("tail -n {{n}} {{file}}", { n: "100" });
    expect(missing).toEqual({ ok: false, missing: ["file"] });

    const rendered = renderSnippetTemplate("tail -n {{n}} {{file}}", {
      n: "100",
      file: "/var/log/syslog",
    });
    expect(rendered).toEqual({ ok: true, command: "tail -n 100 /var/log/syslog" });
  });
});
