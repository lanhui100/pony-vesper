//! Pure-`std` hardened JSON parser & serializer for MCP stdio framing.
//!
//! Hardening guarantees:
//! - `MAX_JSON_DEPTH = 32` prevents recursive stack overflow DoS.
//! - `MAX_FRAME_BYTES = 1_048_576` (1 MiB) caps per-message memory allocation.
//! - Duplicate object keys are rejected (prevents key-smuggling).
//! - Unescaped control characters (`0x00..=0x1F`) and lone UTF-16 surrogates are rejected.
//! - Trailing non-whitespace tokens after the root value are rejected.

use std::collections::BTreeMap;
use std::fmt;

/// Maximum allowed nesting depth for arrays/objects.
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum allowed incoming JSON-RPC frame size in bytes (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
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

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Serializes to compact single-line JSON (safe for JSONL stdio framing;
    /// contains no raw `\n` or `\r` characters).
    pub fn to_json_line(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::Float(f) => {
                if f.is_finite() {
                    out.push_str(&f.to_string());
                } else {
                    out.push_str("null");
                }
            }
            Self::String(s) => write_escaped_str(s, out),
            Self::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    FrameTooLarge,
    DepthExceeded,
    DuplicateKey(String),
    UnexpectedEof,
    UnexpectedToken(usize),
    InvalidNumber(usize),
    InvalidEscape(usize),
    InvalidUnicodeSurrogate(usize),
    ControlCharInString(usize),
    TrailingData(usize),
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge => write!(f, "JSON frame exceeds {MAX_FRAME_BYTES} bytes"),
            Self::DepthExceeded => write!(f, "JSON nesting depth exceeds {MAX_JSON_DEPTH}"),
            Self::DuplicateKey(k) => write!(f, "duplicate JSON object key: {k}"),
            Self::UnexpectedEof => write!(f, "unexpected end of JSON input"),
            Self::UnexpectedToken(pos) => write!(f, "unexpected token at byte {pos}"),
            Self::InvalidNumber(pos) => write!(f, "invalid number at byte {pos}"),
            Self::InvalidEscape(pos) => write!(f, "invalid string escape at byte {pos}"),
            Self::InvalidUnicodeSurrogate(pos) => {
                write!(f, "invalid UTF-16 surrogate pair at byte {pos}")
            }
            Self::ControlCharInString(pos) => {
                write!(f, "unescaped control character in string at byte {pos}")
            }
            Self::TrailingData(pos) => write!(f, "trailing data after JSON root at byte {pos}"),
        }
    }
}

impl std::error::Error for JsonError {}

pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    if input.len() > MAX_FRAME_BYTES {
        return Err(JsonError::FrameTooLarge);
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        src: input,
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::TrailingData(parser.pos));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let b = self.peek().ok_or(JsonError::UnexpectedEof)?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(JsonError::UnexpectedToken(self.pos)),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonError::UnexpectedToken(self.pos))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded);
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(_) => return Err(JsonError::UnexpectedToken(self.pos)),
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded);
        }
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::UnexpectedToken(self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::UnexpectedToken(self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(JsonError::DuplicateKey(key));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                Some(_) => return Err(JsonError::UnexpectedToken(self.pos)),
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or(JsonError::UnexpectedEof)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: must be followed by \uXXXX low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(JsonError::InvalidUnicodeSurrogate(self.pos));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(JsonError::InvalidUnicodeSurrogate(self.pos));
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined)
                                    .ok_or(JsonError::InvalidUnicodeSurrogate(self.pos))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(JsonError::InvalidUnicodeSurrogate(self.pos));
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or(JsonError::InvalidUnicodeSurrogate(self.pos))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(JsonError::InvalidEscape(self.pos - 1)),
                    }
                }
                0x00..=0x1F => return Err(JsonError::ControlCharInString(self.pos)),
                _ => {
                    // Advance by one valid UTF-8 char from `self.src`.
                    let rest = &self.src[self.pos..];
                    let ch = rest.chars().next().ok_or(JsonError::UnexpectedEof)?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(JsonError::UnexpectedEof)
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let slice = self
            .src
            .get(self.pos..self.pos + 4)
            .ok_or(JsonError::UnexpectedEof)?;
        let val = u16::from_str_radix(slice, 16).map_err(|_| JsonError::InvalidEscape(self.pos))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::InvalidNumber(start)),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber(self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber(self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = &self.src[start..self.pos];
        if !is_float {
            if let Ok(n) = slice.parse::<i64>() {
                return Ok(JsonValue::Int(n));
            }
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| JsonError::InvalidNumber(start))?;
        if !f.is_finite() {
            return Err(JsonError::InvalidNumber(start));
        }
        Ok(JsonValue::Float(f))
    }
}
