//! Watchman BSER (v1 & v2) and newline-delimited JSON wire codec.

use std::io::{self, BufRead, Read};

const BSER_ARRAY: u8 = 0x00;
const BSER_OBJECT: u8 = 0x01;
const BSER_STRING: u8 = 0x02;
const BSER_INT8: u8 = 0x03;
const BSER_INT16: u8 = 0x04;
const BSER_INT32: u8 = 0x05;
const BSER_INT64: u8 = 0x06;
const BSER_REAL: u8 = 0x07;
const BSER_TRUE: u8 = 0x08;
const BSER_FALSE: u8 = 0x09;
const BSER_NULL: u8 = 0x0a;
const BSER_TEMPLATE: u8 = 0x0b;
const BSER_SKIP: u8 = 0x0c;
const BSER_UTF8STRING: u8 = 0x0d;

/// Maximum single PDU payload size (128 MiB) to guard against corrupt framing.
const MAX_PDU_SIZE: usize = 128 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    BserV1,
    BserV2 { capabilities: u32 },
    Json,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    String(Vec<u8>),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn str(s: impl Into<String>) -> Self {
        Value::String(s.into().into_bytes())
    }

    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Value::String(b.into())
    }

    pub fn object() -> Self {
        Value::Object(Vec::new())
    }

    pub fn insert(&mut self, key: impl Into<String>, val: Value) {
        if let Value::Object(entries) = self {
            let key = key.into();
            if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| *k == key) {
                *existing = val;
            } else {
                entries.push((key, val));
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        if let Value::Object(entries) = self {
            entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn from_json(v: serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(b) => Value::Bool(b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Value::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Value::Int(u as i64)
                } else {
                    Value::Real(n.as_f64().unwrap_or(0.0))
                }
            }
            serde_json::Value::String(s) => Value::String(s.into_bytes()),
            serde_json::Value::Array(a) => {
                Value::Array(a.into_iter().map(Value::from_json).collect())
            }
            serde_json::Value::Object(m) => Value::Object(
                m.into_iter()
                    .map(|(k, v)| (k, Value::from_json(v)))
                    .collect(),
            ),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Value::Null => serde_json::Value::Null,
            Value::Bool(b) => serde_json::Value::Bool(*b),
            Value::Int(i) => serde_json::Value::Number((*i).into()),
            Value::Real(r) => serde_json::Number::from_f64(*r)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            Value::String(b) => {
                serde_json::Value::String(String::from_utf8_lossy(b).into_owned())
            }
            Value::Array(a) => {
                serde_json::Value::Array(a.iter().map(Value::to_json).collect())
            }
            Value::Object(entries) => {
                let mut map = serde_json::Map::with_capacity(entries.len());
                for (k, v) in entries {
                    map.insert(k.clone(), v.to_json());
                }
                serde_json::Value::Object(map)
            }
        }
    }
}

/// Read one PDU from a buffered stream, auto-detecting BSER v1, BSER v2, or JSON.
/// Returns `Ok(None)` on clean EOF at a PDU boundary.
pub fn read_pdu<R: BufRead>(reader: &mut R) -> io::Result<Option<(Encoding, Value)>> {
    let first = loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(None);
        }
        let b = buf[0];
        // Skip leading whitespace between JSON messages.
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            reader.consume(1);
            continue;
        }
        break b;
    };

    if first == 0x00 {
        let mut magic = [0u8; 2];
        reader.read_exact(&mut magic)?;
        let encoding = match magic[1] {
            0x01 => Encoding::BserV1,
            0x02 => {
                let mut caps = [0u8; 4];
                reader.read_exact(&mut caps)?;
                Encoding::BserV2 {
                    capabilities: u32::from_le_bytes(caps),
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported BSER magic 0x00 0x{other:02x}"),
                ));
            }
        };
        let len = read_bser_int(reader)?;
        if len < 0 || (len as usize) > MAX_PDU_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid BSER PDU length: {len}"),
            ));
        }
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload)?;
        let mut pos = 0;
        let val = decode_value(&payload, &mut pos)?;
        Ok(Some((encoding, val)))
    } else {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let json: serde_json::Value = serde_json::from_str(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some((Encoding::Json, Value::from_json(json))))
    }
}

pub fn encode_pdu(encoding: Encoding, val: &Value) -> Vec<u8> {
    match encoding {
        Encoding::Json => {
            let mut out = serde_json::to_vec(&val.to_json()).unwrap_or_else(|_| b"{}".to_vec());
            out.push(b'\n');
            out
        }
        Encoding::BserV1 => {
            let mut body = Vec::with_capacity(256);
            encode_value(val, &mut body);
            let mut out = Vec::with_capacity(11 + body.len());
            out.extend_from_slice(&[0x00, 0x01]);
            encode_int(body.len() as i64, &mut out);
            out.extend_from_slice(&body);
            out
        }
        Encoding::BserV2 { capabilities } => {
            let mut body = Vec::with_capacity(256);
            encode_value(val, &mut body);
            let mut out = Vec::with_capacity(15 + body.len());
            out.extend_from_slice(&[0x00, 0x02]);
            out.extend_from_slice(&capabilities.to_le_bytes());
            encode_int(body.len() as i64, &mut out);
            out.extend_from_slice(&body);
            out
        }
    }
}

fn read_bser_int<R: Read>(reader: &mut R) -> io::Result<i64> {
    let mut tag = [0u8; 1];
    reader.read_exact(&mut tag)?;
    match tag[0] {
        BSER_INT8 => {
            let mut b = [0u8; 1];
            reader.read_exact(&mut b)?;
            Ok(i8::from_le_bytes(b) as i64)
        }
        BSER_INT16 => {
            let mut b = [0u8; 2];
            reader.read_exact(&mut b)?;
            Ok(i16::from_le_bytes(b) as i64)
        }
        BSER_INT32 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b)?;
            Ok(i32::from_le_bytes(b) as i64)
        }
        BSER_INT64 => {
            let mut b = [0u8; 8];
            reader.read_exact(&mut b)?;
            Ok(i64::from_le_bytes(b))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected BSER integer tag, got 0x{other:02x}"),
        )),
    }
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> io::Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "BSER offset overflow"))?;
    if end > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated BSER payload",
        ));
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn decode_int(buf: &[u8], pos: &mut usize) -> io::Result<i64> {
    let tag = take(buf, pos, 1)?[0];
    decode_int_after_tag(tag, buf, pos)
}

fn decode_int_after_tag(tag: u8, buf: &[u8], pos: &mut usize) -> io::Result<i64> {
    match tag {
        BSER_INT8 => Ok(i8::from_le_bytes(take(buf, pos, 1)?.try_into().unwrap()) as i64),
        BSER_INT16 => Ok(i16::from_le_bytes(take(buf, pos, 2)?.try_into().unwrap()) as i64),
        BSER_INT32 => Ok(i32::from_le_bytes(take(buf, pos, 4)?.try_into().unwrap()) as i64),
        BSER_INT64 => Ok(i64::from_le_bytes(take(buf, pos, 8)?.try_into().unwrap())),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected BSER int tag, got 0x{other:02x}"),
        )),
    }
}

fn decode_len(buf: &[u8], pos: &mut usize) -> io::Result<usize> {
    let n = decode_int(buf, pos)?;
    if n < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("negative BSER length: {n}"),
        ));
    }
    Ok(n as usize)
}

fn decode_value(buf: &[u8], pos: &mut usize) -> io::Result<Value> {
    let tag = take(buf, pos, 1)?[0];
    match tag {
        BSER_INT8 | BSER_INT16 | BSER_INT32 | BSER_INT64 => {
            Ok(Value::Int(decode_int_after_tag(tag, buf, pos)?))
        }
        BSER_REAL => {
            let bytes: [u8; 8] = take(buf, pos, 8)?.try_into().unwrap();
            Ok(Value::Real(f64::from_le_bytes(bytes)))
        }
        BSER_TRUE => Ok(Value::Bool(true)),
        BSER_FALSE => Ok(Value::Bool(false)),
        BSER_NULL => Ok(Value::Null),
        BSER_STRING | BSER_UTF8STRING => {
            let len = decode_len(buf, pos)?;
            let bytes = take(buf, pos, len)?;
            Ok(Value::String(bytes.to_vec()))
        }
        BSER_ARRAY => {
            let len = decode_len(buf, pos)?;
            let mut arr = Vec::with_capacity(len.min(4096));
            for _ in 0..len {
                arr.push(decode_value(buf, pos)?);
            }
            Ok(Value::Array(arr))
        }
        BSER_OBJECT => {
            let len = decode_len(buf, pos)?;
            let mut entries = Vec::with_capacity(len.min(4096));
            for _ in 0..len {
                let k = match decode_value(buf, pos)? {
                    Value::String(b) => String::from_utf8_lossy(&b).into_owned(),
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("expected string key in BSER object, got {other:?}"),
                        ));
                    }
                };
                let v = decode_value(buf, pos)?;
                entries.push((k, v));
            }
            Ok(Value::Object(entries))
        }
        BSER_TEMPLATE => {
            let keys_val = decode_value(buf, pos)?;
            let keys: Vec<String> = match keys_val {
                Value::Array(items) => items
                    .into_iter()
                    .map(|v| match v {
                        Value::String(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
                        other => Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("expected string key in BSER template, got {other:?}"),
                        )),
                    })
                    .collect::<io::Result<Vec<_>>>()?,
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("expected array of keys in BSER template, got {other:?}"),
                    ));
                }
            };
            let count = decode_len(buf, pos)?;
            let mut rows = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                let mut row = Vec::with_capacity(keys.len());
                for k in &keys {
                    if *pos < buf.len() && buf[*pos] == BSER_SKIP {
                        *pos += 1;
                    } else {
                        let v = decode_value(buf, pos)?;
                        row.push((k.clone(), v));
                    }
                }
                rows.push(Value::Object(row));
            }
            Ok(Value::Array(rows))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown BSER tag 0x{other:02x}"),
        )),
    }
}

fn encode_int(v: i64, out: &mut Vec<u8>) {
    if let Ok(x) = i8::try_from(v) {
        out.push(BSER_INT8);
        out.push(x as u8);
    } else if let Ok(x) = i16::try_from(v) {
        out.push(BSER_INT16);
        out.extend_from_slice(&x.to_le_bytes());
    } else if let Ok(x) = i32::try_from(v) {
        out.push(BSER_INT32);
        out.extend_from_slice(&x.to_le_bytes());
    } else {
        out.push(BSER_INT64);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn encode_bytes(b: &[u8], out: &mut Vec<u8>) {
    out.push(BSER_STRING);
    encode_int(b.len() as i64, out);
    out.extend_from_slice(b);
}

fn encode_value(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.push(BSER_NULL),
        Value::Bool(true) => out.push(BSER_TRUE),
        Value::Bool(false) => out.push(BSER_FALSE),
        Value::Int(i) => encode_int(*i, out),
        Value::Real(r) => {
            out.push(BSER_REAL);
            out.extend_from_slice(&r.to_le_bytes());
        }
        Value::String(b) => encode_bytes(b, out),
        Value::Array(items) => {
            out.push(BSER_ARRAY);
            encode_int(items.len() as i64, out);
            for item in items {
                encode_value(item, out);
            }
        }
        Value::Object(entries) => {
            out.push(BSER_OBJECT);
            encode_int(entries.len() as i64, out);
            for (k, v) in entries {
                encode_bytes(k.as_bytes(), out);
                encode_value(v, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_bser_v1_v2_and_json() {
        let mut obj = Value::object();
        obj.insert("version", Value::str("statwatch-0.1.0"));
        obj.insert("is_fresh_instance", Value::Bool(false));
        obj.insert("count", Value::Int(123_456));
        obj.insert("neg", Value::Int(-42));
        obj.insert("big", Value::Int(i64::MAX / 2));
        obj.insert("pi", Value::Real(std::f64::consts::PI));
        obj.insert("empty", Value::Null);
        let mut f = Value::object();
        f.insert("name", Value::str("src/main.rs"));
        f.insert("exists", Value::Bool(true));
        obj.insert("files", Value::Array(vec![f]));

        for enc in [
            Encoding::BserV1,
            Encoding::BserV2 { capabilities: 0 },
            Encoding::Json,
        ] {
            let bytes = encode_pdu(enc, &obj);
            let mut cur = Cursor::new(bytes);
            let (got_enc, got_val) = read_pdu(&mut cur).unwrap().unwrap();
            assert_eq!(got_enc, enc);
            if enc == Encoding::Json {
                assert_eq!(got_val.to_json(), obj.to_json());
            } else {
                assert_eq!(got_val, obj);
            }
            assert!(read_pdu(&mut cur).unwrap().is_none());
        }
    }

    #[test]
    fn decode_bser_template_with_skip() {
        // Template: keys ["a", "b"], 2 rows: {a: 1, b: 2}, {a: 3} (b skipped)
        let mut body = Vec::new();
        body.push(BSER_TEMPLATE);
        body.push(BSER_ARRAY);
        encode_int(2, &mut body);
        encode_bytes(b"a", &mut body);
        encode_bytes(b"b", &mut body);
        encode_int(2, &mut body);
        encode_int(1, &mut body);
        encode_int(2, &mut body);
        encode_int(3, &mut body);
        body.push(BSER_SKIP);

        let mut pdu = vec![0x00, 0x02, 0, 0, 0, 0];
        encode_int(body.len() as i64, &mut pdu);
        pdu.extend_from_slice(&body);

        let mut cur = Cursor::new(pdu);
        let (_, val) = read_pdu(&mut cur).unwrap().unwrap();
        let arr = val.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0].get("a"), Some(&Value::Int(1)));
        assert_eq!(arr[0].get("b"), Some(&Value::Int(2)));
        assert_eq!(arr[1].get("a"), Some(&Value::Int(3)));
        assert_eq!(arr[1].get("b"), None);
    }
}
