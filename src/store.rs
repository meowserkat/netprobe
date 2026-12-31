//! Test result storage (append-only, encrypted JSON lines), result IDs, and admin settings.

use crate::auth::{b64decode, b64encode};
use crate::certs::{write_private, Paths};
use crate::tls;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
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
const MAX_RESULTS_FILE: u64 = 44 * 1024 * 1024;
/// Ties the encrypted lines to this file format.
const AAD: &[u8] = b"netprobe results v1";

/// Saved results: one line per result, each encrypted on its own with
/// AES-256-GCM so that saving stays a simple append.
///
/// The key is in the same folder, so this protects copies of the results file
/// (backups, a synced folder), not against someone who can read the whole folder.
pub struct Results {
    path: PathBuf,
    key: [u8; 32],
    index: Mutex<Index>,
}

/// Where the saved lines start, so that a lookup doesn't read and decrypt the whole file.
#[derive(Default)]
struct Index {
    lines: Vec<u64>,
    by_id: HashMap<String, u64>,
}

impl Index {
    fn add(&mut self, at: u64, line: Option<&str>) {
        self.lines.push(at);
        if let Some(id) = line.and_then(parse_flat).as_ref().and_then(|o| get(o, "id")) {
            self.by_id.insert(id.as_str().to_string(), at);
        }
    }
}

fn encrypt(key: &[u8; 32], line: &str) -> io::Result<String> {
    tls::seal(key, AAD, line.as_bytes()).map(|b| b64encode(&b) + "\n")
}

fn decrypt(key: &[u8; 32], line: &str) -> Option<String> {
    String::from_utf8(tls::open(key, AAD, &b64decode(line)?).ok()?).ok()
}

impl Results {
    /// Load the key (made on first start) and encrypt results saved by older versions.
    pub fn open(p: &Paths) -> io::Result<Results> {
        let saved = match fs::read(p.results_key()) {
            Ok(k) => k.try_into().ok(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(io::Error::new(e.kind(), format!("cannot read {}: {e}", p.results_key().display()))),
        };
        // Without its key the file can't be read, but keep it: the key may turn up in a backup.
        let text = read_lossy(&p.results())?;
        let readable = |k: &[u8; 32]| {
            text.is_empty() || text.lines().any(|l| decrypt(k, l).is_some())
        };
        if p.results().exists() && !saved.as_ref().is_some_and(readable) {
            let aside = p.dir.join(format!("results-unreadable-{}.enc", now()));
            fs::rename(p.results(), &aside)?;
            error!("the saved results don't match results.key; moved them to {} and started a new list", aside.display());
        }
        let key = match saved {
            Some(k) => k,
            None => {
                let mut k = [0u8; 32];
                tls::random_bytes(&mut k)?;
                write_private(&p.results_key(), &k)?;
                k
            }
        };
        let r = Results { path: p.results(), key, index: Mutex::default() };
        r.import(&p.old_results())?;
        let mut index = Index::default();
        let mut at = 0;
        for l in r.lines(0) {
            index.add(at, decrypt(&r.key, &String::from_utf8_lossy(&l)).as_deref());
            at += l.len() as u64 + 1;
        }
        *r.index.lock().unwrap() = index;
        Ok(r)
    }

    /// Move the unencrypted results of 0.0.13 and earlier into the encrypted file.
    fn import(&self, old: &Path) -> io::Result<()> {
        if !old.exists() {
            return Ok(());
        }
        let text = read_lossy(old)?;
        // Both files have results if the last attempt was interrupted.
        let mut out = read_lossy(&self.path)?;
        let known: HashSet<String> = out.lines().filter_map(|l| decrypt(&self.key, l)).collect();
        let mut n = 0;
        for l in text.lines().filter(|l| !l.trim().is_empty() && !known.contains(*l)) {
            out.push_str(&encrypt(&self.key, l)?);
            n += 1;
        }
        write_private(&self.path, out.as_bytes())?;
        fs::remove_file(old)?;
        info!("encrypted {n} saved results");
        Ok(())
    }

    pub fn append(&self, line: &str) -> io::Result<()> {
        let mut index = self.index.lock().unwrap();
        let mut sealed = encrypt(&self.key, line)?;
        match fs::metadata(&self.path) {
            Ok(m) if m.len() >= MAX_RESULTS_FILE => {
                return Err(io::Error::other("result storage is full; an admin can export and clear the results"));
            }
            Ok(_) => {}
            // Holds IP addresses and computer names, so create it private.
            Err(_) => write_private(&self.path, b"")?,
        }
        let mut f = fs::OpenOptions::new().read(true).append(true).open(&self.path)?;
        let mut at = f.seek(SeekFrom::End(0))?;
        // A half-written line (power cut) must not swallow this one.
        if f.seek(SeekFrom::End(-1)).is_ok() {
            let mut last = [0];
            f.read_exact(&mut last)?;
            if last != *b"\n" {
                sealed.insert(0, '\n');
                at += 1;
            }
        }
        f.write_all(sealed.as_bytes())?;
        index.add(at, Some(line));
        Ok(())
    }

    /// Parsed results, newest first, at most `limit`.
    pub fn recent(&self, limit: usize) -> Vec<Vec<(String, Val)>> {
        let from = {
            let lines = &self.index.lock().unwrap().lines;
            if limit < lines.len() { lines[lines.len() - limit] } else { 0 }
        };
        let mut found: Vec<_> = self.lines(from).filter_map(|l| self.parse(&l)).collect();
        found.reverse();
        found
    }

    pub fn find(&self, id: &str) -> Option<Vec<(String, Val)>> {
        let at = *self.index.lock().unwrap().by_id.get(id)?;
        // Checked again, because the results may have been cleared in the meantime.
        self.parse(&self.lines(at).next()?).filter(|o| get(o, "id").is_some_and(|v| v.as_str() == id))
    }

    fn parse(&self, line: &[u8]) -> Option<Vec<(String, Val)>> {
        parse_flat(&decrypt(&self.key, &String::from_utf8_lossy(line))?)
    }

    /// The saved lines from a position on, oldest first, one at a time so a big file isn't
    /// held in memory. No lock: a line still being written fails to decrypt and is skipped.
    fn lines(&self, from: u64) -> impl Iterator<Item = Vec<u8>> {
        fs::File::open(&self.path)
            .and_then(|mut f| f.seek(SeekFrom::Start(from)).map(|_| f))
            .ok()
            .into_iter()
            .flat_map(|f| BufReader::new(f).split(b'\n').map_while(Result::ok))
    }

    pub fn clear(&self) -> io::Result<()> {
        let mut index = self.index.lock().unwrap();
        match fs::remove_file(&self.path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => *index = Index::default(),
        }
        Ok(())
    }
}

/// Text of a file, empty when it doesn't exist. Damaged bytes only cost their own line.
fn read_lossy(path: &Path) -> io::Result<String> {
    match fs::read(path) {
        Ok(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(io::Error::new(e.kind(), format!("cannot read {}: {e}", path.display()))),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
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
    fn results_are_encrypted() {
        let dir = std::env::temp_dir().join(format!("netprobe-test-results-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::certs::create_data_dir(&dir).unwrap();
        let p = Paths { dir };
        let line = |id: &str| format!(r#"{{"id":"{id}","ip":"10.0.0.7","down":941.2}}"#);
        let ids = |r: &Results| r.recent(9).iter().map(|o| get(o, "id").unwrap().as_str().to_string()).collect::<Vec<_>>();

        // Results of 0.0.13 are taken over, once.
        let old = format!("{}\n{}\n", line("AAAAAAAA"), line("BBBBBBBB"));
        fs::write(p.old_results(), &old).unwrap();
        let r = Results::open(&p).unwrap();
        assert!(!p.old_results().exists());
        r.append(&line("CCCCCCCC")).unwrap();
        fs::write(p.old_results(), &old).unwrap(); // as if interrupted before the delete
        let r = Results::open(&p).unwrap();
        assert_eq!(ids(&r), ["CCCCCCCC", "BBBBBBBB", "AAAAAAAA"]);
        assert_eq!(get(&r.find("BBBBBBBB").unwrap(), "ip").unwrap().as_str(), "10.0.0.7");
        assert!(r.find("DDDDDDDD").is_none());
        assert_eq!(r.recent(2).len(), 2);
        assert_eq!(get(&r.recent(1)[0], "id").unwrap().as_str(), "CCCCCCCC");
        assert!(!fs::read_to_string(p.results()).unwrap().contains("10.0.0.7"));

        // A changed line is ignored, the rest still reads.
        let text = fs::read_to_string(p.results()).unwrap();
        let flipped = if text.as_bytes()[30] == b'A' { "B" } else { "A" };
        fs::write(p.results(), format!("{}{flipped}{}", &text[..30], &text[31..])).unwrap();
        assert_eq!(ids(&Results::open(&p).unwrap()), ["CCCCCCCC", "BBBBBBBB"]);

        // A lost key: the old file is kept aside.
        fs::remove_file(p.results_key()).unwrap();
        let r = Results::open(&p).unwrap();
        assert!(ids(&r).is_empty());
        assert!(fs::read_dir(&p.dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("results-unreadable-")));
        r.append(&line("EEEEEEEE")).unwrap();
        assert_eq!(ids(&Results::open(&p).unwrap()), ["EEEEEEEE"]);
        // A half-written line costs only itself.
        fs::OpenOptions::new().append(true).open(p.results()).unwrap().write_all(b"half").unwrap();
        r.append(&line("FFFFFFFF")).unwrap();
        assert_eq!(ids(&r), ["FFFFFFFF", "EEEEEEEE"]);
        // Found by position, both as saved and after a restart.
        for r in [&r, &Results::open(&p).unwrap()] {
            assert!(["EEEEEEEE", "FFFFFFFF"].iter().all(|id| get(&r.find(id).unwrap(), "id").unwrap().as_str() == *id));
            assert_eq!(get(&r.recent(1)[0], "id").unwrap().as_str(), "FFFFFFFF");
        }
        r.clear().unwrap();
        assert!(ids(&r).is_empty() && r.find("EEEEEEEE").is_none());
        r.append(&line("GGGGGGGG")).unwrap();
        assert!(r.find("GGGGGGGG").is_some());
        fs::remove_dir_all(&p.dir).unwrap();
    }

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
