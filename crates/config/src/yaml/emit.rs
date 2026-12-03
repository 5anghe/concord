use super::{Map, RuleLines, Value, plain_resolves_to_string};

fn plain_safe(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphanumeric() || first == '_' || first == '/' || first == '.') {
        return false;
    }
    if text.ends_with([' ', ':']) || text.contains(": ") || text.contains(" #") {
        return false;
    }
    if !text.chars().all(|c| {
        c.is_alphanumeric()
            || matches!(
                c,
                '_' | '-' | '.' | '/' | ' ' | ':' | '@' | '+' | '(' | ')' | '=' | '*' | ','
            )
    }) {
        return false;
    }
    if first == '.' && text.len() > 1 {
        return false;
    }
    plain_resolves_to_string(text)
        && !matches!(
            text.to_ascii_lowercase().as_str(),
            "y" | "n" | "yes" | "no" | "on" | "off" | "<<"
        )
}

fn write_string(out: &mut String, text: &str) {
    if plain_safe(text) {
        out.push_str(text);
    } else {
        match serde_json::to_string(text) {
            Ok(quoted) => out.push_str(&quoted),
            Err(_) => out.push_str("\"\""),
        }
    }
}

fn write_key(out: &mut String, key: &str) {
    write_string(out, key);
    out.push(':');
}

fn write_scalar(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_string(out, s),
        Value::Array(_) => out.push_str("[]"),
        Value::Object(_) => out.push_str("{}"),
    }
}

fn indent(out: &mut String, depth: usize) {
    out.extend(std::iter::repeat_n(' ', depth * 2));
}

fn write_object(out: &mut String, map: &Map, depth: usize, in_seq: bool) {
    let mut first = true;
    for (key, item) in map {
        if !(first && in_seq) {
            indent(out, depth);
        }
        first = false;
        write_key(out, key);
        write_child(out, item, depth);
    }
}

fn write_value(out: &mut String, value: &Value, depth: usize, in_seq: bool) {
    match value {
        Value::Object(map) if map.is_empty() => {
            out.push_str("{}\n");
        }
        Value::Array(items) if items.is_empty() => {
            out.push_str("[]\n");
        }
        Value::Object(map) => write_object(out, map, depth, in_seq),
        Value::Array(items) => {
            let mut first = true;
            for item in items {
                if !(first && in_seq) {
                    indent(out, depth);
                }
                first = false;
                out.push_str("- ");
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        write_object(out, map, depth + 1, true);
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        write_value(out, item, depth + 1, true);
                    }
                    other => {
                        write_scalar_or_empty(out, other);
                        out.push('\n');
                    }
                }
            }
        }
        other => {
            write_scalar(out, other);
            out.push('\n');
        }
    }
}

fn write_scalar_or_empty(out: &mut String, value: &Value) {
    match value {
        Value::Object(_) => out.push_str("{}"),
        Value::Array(_) => out.push_str("[]"),
        other => write_scalar(out, other),
    }
}

fn write_child(out: &mut String, value: &Value, depth: usize) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            out.push('\n');
            write_value(out, value, depth + 1, false);
        }
        Value::Array(items) if !items.is_empty() => {
            out.push('\n');
            write_value(out, value, depth + 1, false);
        }
        other => {
            out.push(' ');
            write_scalar_or_empty(out, other);
            out.push('\n');
        }
    }
}

pub fn write_map(out: &mut String, map: &Map) {
    for (key, value) in map {
        write_key(out, key);
        write_child(out, value, 0);
    }
}

pub fn write_entry(out: &mut String, key: &str, value: &Value) {
    write_key(out, key);
    write_child(out, value, 0);
}

pub fn write_map_list(out: &mut String, key: &str, items: &[Map]) {
    write_key(out, key);
    if items.is_empty() {
        out.push_str(" []\n");
        return;
    }
    out.push('\n');
    for item in items {
        indent(out, 1);
        out.push_str("- ");
        if item.is_empty() {
            out.push_str("{}\n");
        } else {
            write_object(out, item, 2, true);
        }
    }
}

pub fn write_rules(out: &mut String, key: &str, rules: &RuleLines) {
    write_key(out, key);
    if rules.is_empty() {
        out.push_str(" []\n");
        return;
    }
    out.push('\n');
    for rule in rules.iter() {
        out.push_str("  - ");
        write_string(out, rule);
        out.push('\n');
    }
}

pub fn to_yaml(value: &Value) -> String {
    let mut out = String::new();
    match value {
        Value::Object(map) => write_map(&mut out, map),
        other => write_value(&mut out, other, 0, false),
    }
    out
}
