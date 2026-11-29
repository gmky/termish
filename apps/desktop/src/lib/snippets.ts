/** Extracts unique `{{variable}}` names from a snippet command template in order. */
export function extractSnippetVariables(template: string): string[] {
  const regex = /\{\{\s*([a-zA-Z0-9_-]+)\s*\}\}/g;
  const seen = new Set<string>();
  const vars: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = regex.exec(template)) !== null) {
    const name = match[1];
    if (!seen.has(name)) {
      seen.add(name);
      vars.push(name);
    }
  }
  return vars;
}

/** Substitutes `{{variable}}` placeholders with supplied values. */
export function renderSnippetTemplate(
  template: string,
  values: Record<string, string>
): { ok: true; command: string } | { ok: false; missing: string[] } {
  const vars = extractSnippetVariables(template);
  const missing = vars.filter((name) => !values[name]?.trim());
  if (missing.length > 0) {
    return { ok: false, missing };
  }

  const command = template.replace(
    /\{\{\s*([a-zA-Z0-9_-]+)\s*\}\}/g,
    (_, name: string) => values[name]
  );
  return { ok: true, command };
}
