use std::collections::{HashMap, HashSet};

/// Extracts unique `{{variable}}` placeholder names in order of first appearance.
pub fn extract_snippet_variables(template: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut vars = Vec::new();
    let mut rest = template;

    while let Some(start) = rest.find("{{") {
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find("}}") else {
            break;
        };
        let raw_name = after_start[..end].trim();
        if !raw_name.is_empty()
            && raw_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            && seen.insert(raw_name.to_owned())
        {
            vars.push(raw_name.to_owned());
        }
        rest = &after_start[end + 2..];
    }

    vars
}

/// Renders a snippet template by substituting `{{var}}` placeholders from `values`.
/// Returns `Err(missing_vars)` if any placeholder has no supplied value.
pub fn render_snippet(
    template: &str,
    values: &HashMap<String, String>,
) -> std::result::Result<String, Vec<String>> {
    let vars = extract_snippet_variables(template);
    let missing: Vec<String> = vars
        .iter()
        .filter(|v| values.get(*v).is_none_or(|val| val.is_empty()))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(missing);
    }

    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;

    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find("}}") else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let raw_name = after_start[..end].trim();
        if let Some(val) = values.get(raw_name) {
            out.push_str(val);
        } else {
            out.push_str(&rest[start..start + 2 + end + 2]);
        }
        rest = &after_start[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_deduplicated_variables_in_order() {
        let vars = extract_snippet_variables(
            "docker logs --tail {{lines}} -f {{ container }} && echo {{container}}",
        );
        assert_eq!(vars, vec!["lines", "container"]);
    }

    #[test]
    fn renders_template_and_reports_missing_variables() {
        let tpl = "kubectl -n {{namespace}} logs deploy/{{app}} --tail={{lines}}";
        let mut vals = HashMap::from([
            ("namespace".into(), "prod".into()),
            ("app".into(), "api".into()),
        ]);

        let err = render_snippet(tpl, &vals).unwrap_err();
        assert_eq!(err, vec!["lines"]);

        vals.insert("lines".into(), "200".into());
        let rendered = render_snippet(tpl, &vals).unwrap();
        assert_eq!(rendered, "kubectl -n prod logs deploy/api --tail=200");
    }
}
