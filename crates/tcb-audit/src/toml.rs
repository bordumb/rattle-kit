//! Strict, deterministic TOML subset parser for `tcb-policy.toml`.
//!
//! Supports `[tables]`, inline tables `{ k = v }`, multi-line arrays `[...]`,
//! basic/literal strings, booleans, signed 64-bit integers, and `#` comments.
//! Rejects duplicate keys, malformed escapes, and trailing junk.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlValue {
    String(String),
    Int(i64),
    Bool(bool),
    Array(Vec<TomlValue>),
    Table(BTreeMap<String, TomlValue>),
}

impl TomlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[TomlValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_table(&self) -> Option<&BTreeMap<String, TomlValue>> {
        match self {
            Self::Table(t) => Some(t),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TOML parse error at line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TomlError {}

pub fn parse_toml(input: &str) -> Result<BTreeMap<String, TomlValue>, TomlError> {
    let mut parser = Parser::new(input);
    parser.parse_document()
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    depth: usize,
}

const MAX_DEPTH: usize = 32;

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            line: 1,
            depth: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> TomlError {
        TomlError {
            line: self.line,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r') => self.pos += 1,
                Some(b'\n') => {
                    self.pos += 1;
                    self.line += 1;
                }
                Some(b'#') => {
                    while let Some(b) = self.peek() {
                        if b == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn skip_to_eol(&mut self) -> Result<(), TomlError> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'#') => {
                while let Some(b) = self.peek() {
                    if b == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
                if self.peek() == Some(b'\n') {
                    self.advance();
                }
                Ok(())
            }
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.advance();
                }
                Ok(())
            }
            Some(b'\n') => {
                self.advance();
                Ok(())
            }
            Some(other) => Err(self.err(format!(
                "unexpected trailing character '{}'",
                other as char
            ))),
        }
    }

    fn parse_document(&mut self) -> Result<BTreeMap<String, TomlValue>, TomlError> {
        let mut root: BTreeMap<String, TomlValue> = BTreeMap::new();
        let mut current_section: Option<String> = None;

        loop {
            self.skip_ws_and_comments();
            let Some(ch) = self.peek() else {
                break;
            };

            if ch == b'[' {
                self.advance();
                if self.peek() == Some(b'[') {
                    return Err(self.err("array-of-tables [[...]] is not supported; use inline tables inside arrays"));
                }
                self.skip_inline_ws();
                let name = self.parse_bare_key()?;
                self.skip_inline_ws();
                if self.advance() != Some(b']') {
                    return Err(self.err("expected ']' after table header"));
                }
                self.skip_to_eol()?;
                if root.contains_key(&name) {
                    return Err(self.err(format!("duplicate table header [{name}]")));
                }
                root.insert(name.clone(), TomlValue::Table(BTreeMap::new()));
                current_section = Some(name);
            } else {
                let key = self.parse_key()?;
                self.skip_inline_ws();
                if self.advance() != Some(b'=') {
                    return Err(self.err(format!("expected '=' after key '{key}'")));
                }
                self.skip_inline_ws();
                let val = self.parse_value()?;
                self.skip_to_eol()?;

                let target = match &current_section {
                    None => &mut root,
                    Some(sec) => match root.get_mut(sec) {
                        Some(TomlValue::Table(t)) => t,
                        _ => return Err(self.err(format!("internal error resolving section [{sec}]"))),
                    },
                };
                if target.contains_key(&key) {
                    return Err(self.err(format!("duplicate key '{key}'")));
                }
                target.insert(key, val);
            }
        }

        Ok(root)
    }

    fn parse_bare_key(&mut self) -> Result<String, TomlError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier key"));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| self.err("invalid UTF-8 in key"))
    }

    fn parse_key(&mut self) -> Result<String, TomlError> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            _ => self.parse_bare_key(),
        }
    }

    fn parse_value(&mut self) -> Result<TomlValue, TomlError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.err("maximum TOML nesting depth exceeded"));
        }
        let result = match self.peek() {
            Some(b'"') => self.parse_basic_string().map(TomlValue::String),
            Some(b'\'') => self.parse_literal_string().map(TomlValue::String),
            Some(b'[') => self.parse_array().map(TomlValue::Array),
            Some(b'{') => self.parse_inline_table().map(TomlValue::Table),
            Some(b't') if self.starts_with(b"true") => {
                self.pos += 4;
                Ok(TomlValue::Bool(true))
            }
            Some(b'f') if self.starts_with(b"false") => {
                self.pos += 5;
                Ok(TomlValue::Bool(false))
            }
            Some(b'-' | b'+' | b'0'..=b'9') => self.parse_int().map(TomlValue::Int),
            Some(c) => Err(self.err(format!("unexpected value start '{}'", c as char))),
            None => Err(self.err("unexpected EOF while parsing value")),
        };
        self.depth -= 1;
        result
    }

    fn starts_with(&self, literal: &[u8]) -> bool {
        let end = self.pos + literal.len();
        if end > self.bytes.len() || &self.bytes[self.pos..end] != literal {
            return false;
        }
        match self.bytes.get(end) {
            None => true,
            Some(b) => !(b.is_ascii_alphanumeric() || *b == b'_'),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, TomlError> {
        if self.advance() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        let mut out = String::new();
        while let Some(b) = self.advance() {
            match b {
                b'"' => return Ok(out),
                b'\n' | b'\r' => return Err(self.err("unterminated string literal")),
                b'\\' => match self.advance() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(other) => {
                        return Err(self.err(format!("unsupported escape '\\{}'", other as char)))
                    }
                    None => return Err(self.err("unterminated escape sequence")),
                },
                _ => {
                    // Decode UTF-8 safely from remaining slice starting at b
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| self.err("invalid UTF-8 in string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in string"))?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err(self.err("unterminated basic string"))
    }

    fn parse_literal_string(&mut self) -> Result<String, TomlError> {
        if self.advance() != Some(b'\'') {
            return Err(self.err("expected '\\''"));
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map(str::to_owned)
                    .map_err(|_| self.err("invalid UTF-8 in literal string"))?;
                self.advance();
                return Ok(s);
            }
            if b == b'\n' || b == b'\r' {
                return Err(self.err("unterminated literal string"));
            }
            self.pos += 1;
        }
        Err(self.err("unterminated literal string"))
    }

    fn parse_int(&mut self) -> Result<i64, TomlError> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'+' | b'-')) {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        cleaned
            .parse::<i64>()
            .map_err(|_| self.err(format!("invalid integer literal '{raw}'")))
    }

    fn parse_array(&mut self) -> Result<Vec<TomlValue>, TomlError> {
        if self.advance() != Some(b'[') {
            return Err(self.err("expected '['"));
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.advance();
                return Ok(items);
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.advance();
                }
                Some(b']') => {
                    self.advance();
                    return Ok(items);
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<BTreeMap<String, TomlValue>, TomlError> {
        if self.advance() != Some(b'{') {
            return Err(self.err("expected '{'"));
        }
        let mut map = BTreeMap::new();
        self.skip_inline_ws();
        if self.peek() == Some(b'}') {
            self.advance();
            return Ok(map);
        }
        loop {
            self.skip_inline_ws();
            let key = self.parse_key()?;
            self.skip_inline_ws();
            if self.advance() != Some(b'=') {
                return Err(self.err(format!("expected '=' after inline key '{key}'")));
            }
            self.skip_inline_ws();
            let val = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(self.err(format!("duplicate inline key '{key}'")));
            }
            map.insert(key, val);
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    self.advance();
                }
                Some(b'}') => {
                    self.advance();
                    return Ok(map);
                }
                _ => return Err(self.err("expected ',' or '}' in inline table")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_policy_subset() {
        let src = r#"
schema_version = 1

[gates]
require_proved_verdict = true
fail_on_contract_hazards = ["pattern_binding_const", "confusable_ident",]

[allowed_axioms]
logic = [
  { name = "Prim.Axiom.lem", statement_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
]
"#;
        let doc = parse_toml(src).expect("valid toml");
        assert_eq!(doc.get("schema_version").and_then(TomlValue::as_i64), Some(1));
        let gates = doc.get("gates").and_then(TomlValue::as_table).expect("gates");
        assert_eq!(
            gates.get("require_proved_verdict").and_then(TomlValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn rejects_duplicate_keys() {
        let src = "schema_version = 1\nschema_version = 2\n";
        assert!(parse_toml(src).is_err());
    }
}
