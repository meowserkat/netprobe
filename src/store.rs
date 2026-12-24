//! Test result storage (append-only JSON lines), result IDs, and admin settings.

use crate::certs::Paths;
use std::fs;
use std::io::{self, Write};
use std::sync::{Mutex, RwLock};

// ---------------------------------------------------------------- result IDs

/// Crockford base32: no I, L, O, U, so IDs are easy to read out loud.
const ID_ALPHA: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// New 8-character result ID (40 bits), stored without the dash.
pub fn new_id() -> io::Result<String> {
    let mut raw = [0u8; 8];
    crate::tls::random_bytes(&mut raw)?;
    Ok(raw.iter().map(|b| ID_ALPHA[(*b & 31) as usize] as char).collect())
}

/// Accept what people type: any case, with/without dash, O→0, I/L→1.
pub fn normalize_id(s: &str) -> Option<String> {
    let s: String = s
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    (s.len() == 8 && s.bytes().all(|b| ID_ALPHA.contains(&b))).then_some(s)
}

/// `ABCD1234` → `ABCD-1234`
pub fn display_id(id: &str) -> String {
    if id.len() == 8 {
        format!("{}-{}", &id[..4], &id[4..])
    } else {
        id.to_string()
    }
}

// ---------------------------------------------------------------- flat JSON

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Str(String),
    Raw(String), // number, true, false, null — kept verbatim
}

impl Val {
    pub fn to_json(&self) -> String {
        match self {
            Val::Str(s) => json_str(s),
            Val::Raw(r) => r.clone(),
        }
    }
    pub fn as_str(&self) -> &str {
        match self {
            Val::Str(s) | Val::Raw(s) => s,
        }
    }
}

pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '<' => o.push_str("\\u003c"), // safe to embed in HTML
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Parse a flat JSON object (string / number / bool / null values only),
/// which is all netprobe ever writes. Returns None on anything else.
pub fn parse_flat(line: &str) -> Option<Vec<(String, Val)>> {
    let b = line.trim().as_bytes();
    if b.first() != Some(&b'{') || b.last() != Some(&b'}') {
        return None;
    }
    let mut i = 1;
    let mut out = Vec::new();
    let ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_ascii_whitespace() {
            *i += 1
        }
    };
    let string = |i: &mut usize| -> Option<String> {
        if b.get(*i) != Some(&b'"') {
            return None;
        }
        *i += 1;
        let mut s = String::new();
        let mut buf = Vec::new();
        while *i < b.len() {
            match b[*i] {
                b'"' => {
                    *i += 1;
                    s.push_str(std::str::from_utf8(&buf).ok()?);
                    return Some(s);
                }
                b'\\' => {
                    *i += 1;
                    let c = *b.get(*i)?;
                    let ch = match c {
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let h = std::str::from_utf8(b.get(*i + 1..*i + 5)?).ok()?;
                            *i += 4;
                            char::from_u32(u32::from_str_radix(h, 16).ok()?).unwrap_or('?')
                        }
                        c => c as char,
                    };
                    let mut tmp = [0u8; 4];
                    buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                    *i += 1;
                }
                c => {
                    buf.push(c);
                    *i += 1;
                }
            }
        }
        None
    };
    loop {
        ws(&mut i);
        if b.get(i) == Some(&b'}') {
            return Some(out);
        }
        let k = string(&mut i)?;
        ws(&mut i);
        if b.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        ws(&mut i);
        let v = if b.get(i) == Some(&b'"') {
            Val::Str(string(&mut i)?)
        } else {
            let st = i;
            while i < b.len() && !matches!(b[i], b',' | b'}') && !b[i].is_ascii_whitespace() {
                i += 1;
            }
            let raw = std::str::from_utf8(&b[st..i]).ok()?.to_string();
            if raw.is_empty() || raw.starts_with('{') || raw.starts_with('[') {
                return None;
            }
            Val::Raw(raw)
        };
        out.push((k, v));
        ws(&mut i);
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => return Some(out),
            _ => return None,
        }
    }
}

pub fn get<'a>(obj: &'a [(String, Val)], k: &str) -> Option<&'a Val> {
    obj.iter().find(|(kk, _)| kk == k).map(|(_, v)| v)
}

/// Re-emit only the chosen keys (in the given order), plus extra pairs.
pub fn project(obj: &[(String, Val)], keys: &[&str], extra: &[(&str, String)]) -> String {
    let mut parts: Vec<String> = keys
        .iter()
        .filter_map(|k| get(obj, k).map(|v| format!("{}:{}", json_str(k), v.to_json())))
        .collect();
    parts.extend(extra.iter().map(|(k, v)| format!("{}:{}", json_str(k), v)));
    format!("{{{}}}", parts.join(","))
}

/// Measurement fields that are safe to show to anyone.
pub const PUBLIC_FIELDS: &[&str] =
    &["ts", "down", "up", "ping", "jitter", "loss", "down_lat", "up_lat", "streams", "dur"];

// ---------------------------------------------------------------- results

/// Stop saving at this size (tens of thousands of results), so the disk can't be filled.
const MAX_RESULTS_FILE: u64 = 32 * 1024 * 1024;

pub struct Results {
    lock: Mutex<()>,
}

impl Results {
    pub fn new() -> Results {
        Results { lock: Mutex::new(()) }
    }

    pub fn append(&self, p: &Paths, line: &str) -> io::Result<()> {
        let _g = self.lock.lock().unwrap();
        let path = p.results();
        let mut f = match fs::metadata(&path) {
            Ok(m) if m.len() >= MAX_RESULTS_FILE => {
                return Err(io::Error::other("result storage is full; an admin can export and clear the results"));
            }
            Ok(_) => fs::OpenOptions::new().append(true).open(&path)?,
            Err(_) => {
                // Holds IP addresses and computer names, so create it private.
                crate::certs::write_private(&path, b"")?;
                fs::OpenOptions::new().append(true).open(&path)?
            }
        };
        f.write_all(line.as_bytes())?;
        f.write_all(b"\n")
    }

    /// Parsed results, newest first, at most `limit`.
    pub fn recent(&self, p: &Paths, limit: usize) -> Vec<Vec<(String, Val)>> {
        let _g = self.lock.lock().unwrap();
        let text = fs::read_to_string(p.results()).unwrap_or_default();
        text.lines().rev().filter_map(parse_flat).take(limit).collect()
    }

    pub fn find(&self, p: &Paths, id: &str) -> Option<Vec<(String, Val)>> {
        let _g = self.lock.lock().unwrap();
        let text = fs::read_to_string(p.results()).ok()?;
        let needle = format!("\"id\":\"{id}\"");
        text.lines().rev().find(|l| l.contains(&needle)).and_then(parse_flat)
    }

    pub fn clear(&self, p: &Paths) -> io::Result<()> {
        let _g = self.lock.lock().unwrap();
        match fs::remove_file(p.results()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

// ---------------------------------------------------------------- settings

/// Main-page widgets the admin can show or hide.
pub const WIDGETS: &[(&str, &str)] = &[
    ("ping", "Ping card"),
    ("jitter", "Jitter card"),
    ("download", "Download card"),
    ("upload", "Upload card"),
    ("loss", "Packet loss card"),
    ("timeline", "Throughput graph"),
    ("bufferbloat", "Connection grade"),
    ("quality", "\"Good enough for…\" ratings"),
    ("histogram", "Latency distribution chart"),
    ("udp", "UDP packet loss instructions"),
    ("history", "Public results history"),
    ("options", "Test options (duration, streams, units)"),
];

#[derive(Clone, Debug)]
pub struct Settings {
    pub hidden: Vec<String>,
    pub duration: u32,
    pub streams: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { hidden: Vec::new(), duration: 10, streams: 5 }
    }
}

impl Settings {
    pub fn load(p: &Paths) -> Settings {
        let mut s = Settings::default();
        for line in fs::read_to_string(p.settings()).unwrap_or_default().lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            match k.trim() {
                "hidden" => s.hidden = parse_hidden(v),
                "duration" => s.duration = v.trim().parse().unwrap_or(10),
                "streams" => s.streams = v.trim().parse().unwrap_or(5),
                _ => {}
            }
        }
        s.sanitize();
        s
    }

    pub fn save(&self, p: &Paths) -> io::Result<()> {
        let body = format!(
            "# netprobe settings (edited from the admin page)\nhidden={}\nduration={}\nstreams={}\n",
            self.hidden.join(","),
            self.duration,
            self.streams
        );
        let tmp = p.dir.join("settings.conf.new");
        fs::write(&tmp, body)?;
        fs::rename(tmp, p.settings())
    }

    pub fn sanitize(&mut self) {
        self.hidden.retain(|w| WIDGETS.iter().any(|(id, _)| id == w));
        self.hidden.dedup();
        if ![5, 10, 15, 30].contains(&self.duration) {
            self.duration = 10;
        }
        self.streams = self.streams.clamp(1, 5);
    }

    pub fn shows(&self, w: &str) -> bool {
        !self.hidden.iter().any(|h| h == w)
    }

    pub fn to_json(&self) -> String {
        let hidden = self.hidden.iter().map(|h| json_str(h)).collect::<Vec<_>>().join(",");
        let widgets = WIDGETS
            .iter()
            .map(|(id, label)| format!("{{\"id\":{},\"label\":{}}}", json_str(id), json_str(label)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"hidden\":[{hidden}],\"duration\":{},\"streams\":{},\"widgets\":[{widgets}]}}",
            self.duration, self.streams
        )
    }
}

pub fn parse_hidden(v: &str) -> Vec<String> {
    v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

pub struct SettingsStore(pub RwLock<Settings>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        let id = new_id().unwrap();
        assert_eq!(id.len(), 8);
        assert_eq!(normalize_id(&display_id(&id).to_lowercase()), Some(id));
        assert_eq!(normalize_id("abcd-oil1"), Some("ABCD0111".into()));
        assert_eq!(normalize_id("short"), None);
    }

    #[test]
    fn flat_json() {
        let o = parse_flat(r#"{"id":"AB\"C","down":941.2,"x":null,"ok":true}"#).unwrap();
        assert_eq!(get(&o, "id"), Some(&Val::Str("AB\"C".into())));
        assert_eq!(get(&o, "down"), Some(&Val::Raw("941.2".into())));
        assert_eq!(project(&o, &["down", "missing"], &[("mine", "true".into())]), r#"{"down":941.2,"mine":true}"#);
        assert!(parse_flat("{\"a\":[1]}").is_none());
        assert!(parse_flat("not json").is_none());
    }
}
