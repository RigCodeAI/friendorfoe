use super::{HashMap, JsonValue, PolicyConfig};

/// How the application consumes a named input. These rules never grant access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    Prose,
    Code,
    Identifier,
    Url,
    Structured,
}

impl PayloadKind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Prose => "prose",
            Self::Code => "code",
            Self::Identifier => "identifier",
            Self::Url => "url",
            Self::Structured => "structured",
        }
    }
}

pub(super) fn parse(
    root: &JsonValue,
) -> Result<HashMap<String, HashMap<String, PayloadKind>>, String> {
    use PayloadKind::*;
    let mut out = HashMap::new();
    let Some(routes) = root.get("payload_fields").and_then(JsonValue::as_object) else {
        return Ok(out);
    };
    if routes.len() > 256 {
        return Err("too many payload_fields routes".into());
    }
    for (path, fields) in routes {
        if path.len() > 512
            || path != &PolicyConfig::canonicalize_route_path(path)
            || path.split('/').any(|s| s == "..")
            || !path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/-._~".contains(&c))
        {
            return Err("expected a literal payload_fields route".into());
        }
        let entries = fields
            .as_object()
            .filter(|e| (1..=64).contains(&e.len()))
            .ok_or("expected 1..64 payload_fields selectors")?;
        let mut map = HashMap::new();
        for (key, value) in entries {
            let Some(("query" | "body", name)) = key.split_once('.') else {
                return Err("expected query.name or body.name in payload_fields".into());
            };
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            {
                return Err("invalid payload_fields name".into());
            }
            let kind = [Prose, Code, Identifier, Url, Structured]
                .into_iter()
                .find(|k| Some(k.label()) == value.as_str())
                .ok_or("unknown payload_fields kind")?;
            map.insert(key.clone(), kind);
        }
        out.insert(path.clone(), map);
    }
    Ok(out)
}
