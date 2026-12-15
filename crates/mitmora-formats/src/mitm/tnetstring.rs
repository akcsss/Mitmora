//! Typed netstrings with mitmproxy's UTF-8 text tag (`;`).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use bytes::Bytes;

pub(super) type Map = BTreeMap<String, Value>;

pub(super) enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(Bytes),
    List(Vec<Value>),
    Map(Map),
}

macro_rules! from_value {
    ($($source:ty => $variant:ident),+ $(,)?) => {
        $(impl From<$source> for Value {
            fn from(value: $source) -> Self { Self::$variant(value.into()) }
        })+
    };
}

from_value!(
    bool => Bool, u16 => Int, u32 => Int, i64 => Int, f64 => Float,
    &str => Text, String => Text, Bytes => Bytes, Vec<Value> => List, Map => Map,
);

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

pub(super) fn map<const N: usize>(fields: [(&str, Value); N]) -> Map {
    fields
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect()
}

pub(super) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

impl Value {
    pub(super) fn map(self) -> io::Result<Map> {
        match self {
            Self::Map(map) => Ok(map),
            _ => Err(invalid("expected a dictionary")),
        }
    }

    pub(super) fn list(self) -> io::Result<Vec<Self>> {
        match self {
            Self::List(list) => Ok(list),
            _ => Err(invalid("expected a list")),
        }
    }

    pub(super) fn tuple<const N: usize>(self) -> io::Result<[Self; N]> {
        self.list()?
            .try_into()
            .map_err(|_| invalid(format!("expected {N} tuple elements")))
    }

    pub(super) fn text(self) -> io::Result<String> {
        match self {
            Self::Text(text) => Ok(text),
            Self::Bytes(bytes) => Ok(utf8(&bytes)?.into()),
            _ => Err(invalid("expected text")),
        }
    }

    pub(super) fn bytes(self) -> io::Result<Bytes> {
        match self {
            Self::Bytes(bytes) => Ok(Bytes::copy_from_slice(&bytes)),
            _ => Err(invalid("expected a byte string")),
        }
    }

    pub(super) fn integer<T: TryFrom<i64>>(self) -> io::Result<T> {
        match self {
            Self::Int(value) => T::try_from(value).map_err(|_| invalid("integer out of range")),
            _ => Err(invalid("expected an integer")),
        }
    }

    pub(super) fn time(self) -> io::Result<f64> {
        match self {
            Self::Float(value) if value.is_finite() => Ok(value),
            Self::Int(value) => Ok(value as f64),
            _ => Err(invalid("expected a finite timestamp")),
        }
    }

    pub(super) fn boolean(self) -> io::Result<bool> {
        match self {
            Self::Bool(value) => Ok(value),
            _ => Err(invalid("expected a boolean")),
        }
    }

    pub(super) fn optional<T>(
        self,
        decode: impl FnOnce(Self) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        match self {
            Self::Null => Ok(None),
            value => decode(value).map(Some),
        }
    }
}

pub(super) trait Fields {
    fn field(&mut self, key: &str) -> io::Result<Value>;
    fn optional<T>(
        &mut self,
        key: &str,
        decode: impl FnOnce(Value) -> io::Result<T>,
    ) -> io::Result<Option<T>>;
}

impl Fields for Map {
    fn field(&mut self, key: &str) -> io::Result<Value> {
        self.remove(key)
            .ok_or_else(|| invalid(format!("missing field {key}")))
    }

    fn optional<T>(
        &mut self,
        key: &str,
        decode: impl FnOnce(Value) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        self.remove(key).unwrap_or(Value::Null).optional(decode)
    }
}

// A record is parsed at a time. The limits cap work on malformed or untrusted files.
const MAX_RECORD_SIZE: usize = 256 * 1024 * 1024;
const MAX_NESTING: usize = 64;
const MAX_VALUES: usize = 1_000_000;

pub(super) fn read(input: &mut impl Read) -> io::Result<Option<Value>> {
    let mut digit = [0; 1];
    if input.read(&mut digit)? == 0 {
        return Ok(None);
    }
    let mut length = 0;
    let mut digits = 0;
    while digit[0] != b':' {
        length = length_digit(length, digit[0])?;
        digits += 1;
        if digits > 9 {
            return Err(invalid("invalid typed netstring length"));
        }
        input.read_exact(&mut digit)?;
    }
    if digits == 0 {
        return Err(invalid("missing typed netstring length"));
    }
    let mut record = Vec::new();
    input.take((length + 1) as u64).read_to_end(&mut record)?;
    if record.len() != length + 1 {
        return Err(invalid("incomplete typed netstring record"));
    }
    let mut record = Bytes::from(record);
    let payload = record.split_to(length);
    let mut budget = MAX_VALUES;
    parse(record[0], payload, 0, &mut budget).map(Some)
}

fn length_digit(length: usize, digit: u8) -> io::Result<usize> {
    if !digit.is_ascii_digit() {
        return Err(invalid("invalid typed netstring length"));
    }
    let length = length * 10 + usize::from(digit - b'0');
    if length > MAX_RECORD_SIZE {
        return Err(invalid("typed netstring record exceeds 256 MiB"));
    }
    Ok(length)
}

fn utf8(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| invalid("invalid UTF-8 in typed netstring"))
}

fn next(input: &mut Bytes, depth: usize, budget: &mut usize) -> io::Result<Value> {
    let mut length = 0;
    let mut digits = 0;
    for &byte in input.iter() {
        if byte == b':' {
            break;
        }
        digits += 1;
        if digits > 9 {
            return Err(invalid("invalid typed netstring length"));
        }
        length = length_digit(length, byte)?;
    }
    if digits == 0 || digits + length + 2 > input.len() {
        return Err(invalid("incomplete typed netstring value"));
    }
    drop(input.split_to(digits + 1));
    let payload = input.split_to(length);
    let tag = input.split_to(1)[0];
    parse(tag, payload, depth, budget)
}

fn parse(tag: u8, mut input: Bytes, depth: usize, budget: &mut usize) -> io::Result<Value> {
    if depth > MAX_NESTING || *budget == 0 {
        return Err(invalid("typed netstring structure is too complex"));
    }
    *budget -= 1;
    match tag {
        b',' => Ok(Value::Bytes(input)),
        b';' => Ok(utf8(&input)?.into()),
        b'#' => utf8(&input)?
            .parse::<i64>()
            .map(Value::Int)
            .map_err(|_| invalid("invalid integer")),
        b'^' => utf8(&input)?
            .parse::<f64>()
            .map(Value::Float)
            .map_err(|_| invalid("invalid float")),
        b'!' if input == b"true"[..] => Ok(Value::Bool(true)),
        b'!' if input == b"false"[..] => Ok(Value::Bool(false)),
        b'~' if input.is_empty() => Ok(Value::Null),
        b']' => {
            let mut values = Vec::new();
            while !input.is_empty() {
                values.push(next(&mut input, depth + 1, budget)?);
            }
            Ok(values.into())
        }
        b'}' => {
            let mut values = Map::new();
            while !input.is_empty() {
                let key = next(&mut input, depth + 1, budget)?.text()?;
                let value = next(&mut input, depth + 1, budget)?;
                if values.insert(key, value).is_some() {
                    return Err(invalid("duplicate typed netstring dictionary key"));
                }
            }
            Ok(values.into())
        }
        _ => Err(invalid("unknown or invalid typed netstring type")),
    }
}

fn frame_size(payload: usize) -> usize {
    payload + (payload.checked_ilog10().unwrap_or(0) as usize) + 3
}

impl Value {
    fn payload_size(&self) -> usize {
        match self {
            Self::Null => 0,
            Self::Bool(value) => {
                if *value {
                    4
                } else {
                    5
                }
            }
            Self::Int(value) => value.to_string().len(),
            Self::Float(value) => value.to_string().len(),
            Self::Text(value) => value.len(),
            Self::Bytes(value) => value.len(),
            Self::List(list) => list
                .iter()
                .map(|value| frame_size(value.payload_size()))
                .sum(),
            Self::Map(map) => map
                .iter()
                .map(|(key, value)| frame_size(key.len()) + frame_size(value.payload_size()))
                .sum(),
        }
    }

    fn write(&self, out: &mut impl Write) -> io::Result<()> {
        match self {
            Self::Null => out.write_all(b"0:~"),
            Self::Bool(value) => out.write_all(if *value { b"4:true!" } else { b"5:false!" }),
            Self::Int(value) => scalar(out, value.to_string().as_bytes(), b'#'),
            Self::Float(value) => scalar(out, value.to_string().as_bytes(), b'^'),
            Self::Text(value) => scalar(out, value.as_bytes(), b';'),
            Self::Bytes(value) => scalar(out, value, b','),
            Self::List(list) => {
                write!(out, "{}:", self.payload_size())?;
                for value in list {
                    value.write(out)?;
                }
                out.write_all(b"]")
            }
            Self::Map(map) => {
                write!(out, "{}:", self.payload_size())?;
                for (key, value) in map {
                    scalar(out, key.as_bytes(), b';')?;
                    value.write(out)?;
                }
                out.write_all(b"}")
            }
        }
    }
}

fn scalar(out: &mut impl Write, bytes: &[u8], tag: u8) -> io::Result<()> {
    write!(out, "{}:", bytes.len())?;
    out.write_all(bytes)?;
    out.write_all(&[tag])
}

pub(super) fn write(out: &mut impl Write, value: Value) -> io::Result<()> {
    if value.payload_size() > MAX_RECORD_SIZE {
        return Err(invalid("typed netstring record exceeds 256 MiB"));
    }
    value.write(out)
}
