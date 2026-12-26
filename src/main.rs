use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use rustls::pki_types::PrivateKeyDer;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tervia_connect::{parse, Gate, Msg};
use tungstenite::Message;
use xcap::Monitor;

type Res = Result<(), Box<dyn std::error::Error>>;

type Ws = tungstenite::WebSocket<Replay>;

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// Gives the already-read request head back to the WebSocket handshake.
struct Replay {
    head: std::io::Cursor<Vec<u8>>,
    inner: Box<dyn Stream>,
}
impl Read for Replay {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self.head.read(b)? {
            0 => self.inner.read(b),
            n => Ok(n),
        }
    }
}
impl Write for Replay {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.inner.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct Host {
    gate: Mutex<Gate>,
    view_only: bool,
    locked: AtomicBool,
    generation: AtomicU64,
    data: PathBuf,
    share: PathBuf,
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[allow(deprecated)]
fn tls_config(data: &Path, host: &str) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error>> {
    let (cert_path, key_path) = (data.join(format!("{host}.cert")), data.join(format!("{host}.key")));
    if !cert_path.exists() || !key_path.exists() {
        let made = rcgen::generate_simple_self_signed(vec![host.to_string(), "localhost".into()])?;
        std::fs::write(&cert_path, made.cert.der())?;
        std::fs::write(&key_path, made.key_pair.serialize_der())?;
        #[cfg(unix)]
        std::fs::set_permissions(&key_path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    }
    let cert = std::fs::read(cert_path)?;
    println!("Certificate SHA-256: {}", hex(&Sha256::digest(&cert)));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.into()], PrivateKeyDer::Pkcs8(std::fs::read(key_path)?.into()))?;
    Ok(Arc::new(config))
}

fn main() -> Res {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let view_only = args.iter().any(|a| a == "--view-only");
    let addr = args.iter().find(|a| !a.starts_with("--")).map_or("127.0.0.1:7443", |a| a.as_str());
    let host_name = addr.rsplit_once(':').map_or(addr, |p| p.0).trim_matches(['[', ']']);
    let https = args.iter().any(|a| a == "--https") || !(host_name.starts_with("127.") || host_name == "localhost");

    let home = PathBuf::from(std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).ok_or("no home folder")?);
    let (data, share) = (home.join(".tervia"), home.join("Downloads").join("TerviaShare"));
    std::fs::create_dir_all(&data)?;
    std::fs::create_dir_all(&share)?;
    let tls = if https { Some(tls_config(&data, &host_name.replace(':', "-"))?) } else { None };

    let code = format!("{:08}", u32::from_le_bytes(random()?) % 100_000_000);
    println!("Developed by: Aethryon Labs\nDeveloper: Md. Shakil Hossain");
    println!("Tervia Connect: {}://{addr}\nOne-time code: {code}", if https { "https" } else { "http" });
    println!("Type then Enter: k = disconnect all and lock, u = unlock, r = forget paired devices");

    let host = Arc::new(Host { gate: Mutex::new(Gate::new(code)), view_only, locked: false.into(), generation: 0.into(), data, share });
    let console = host.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            match line.trim() {
                "u" => console.locked.store(false, SeqCst),
                c @ ("k" | "r") => {
                    if c == "k" {
                        console.locked.store(true, SeqCst);
                    } else if let Err(e) = std::fs::remove_file(console.data.join("devices")) {
                        eprintln!("devices: {e}");
                    }
                    console.generation.fetch_add(1, SeqCst);
                }
                _ => {}
            }
        }
    });
    for stream in TcpListener::bind(addr)?.incoming().flatten() {
        let (host, tls) = (host.clone(), tls.clone());
        std::thread::spawn(move || {
            if let Err(e) = serve(stream, tls, &host) {
                eprintln!("connection closed: {e}");
            }
        });
    }
    Ok(())
}

fn serve(tcp: TcpStream, tls: Option<Arc<rustls::ServerConfig>>, host: &Host) -> Res {
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    let peer = tcp.peer_addr()?;
    let mut s: Box<dyn Stream> = match tls {
        Some(c) => Box::new(rustls::StreamOwned::new(rustls::ServerConnection::new(c)?, tcp)),
        None => Box::new(tcp),
    };
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut chunk)?;
        if n == 0 || head.len() > 8192 {
            return Ok(());
        }
        head.extend_from_slice(&chunk[..n]);
    }
    let req = String::from_utf8_lossy(&head).into_owned();
    if !req.to_ascii_lowercase().contains("upgrade: websocket") {
        let page = include_str!("viewer.html").replace("{{VERSION}}", env!("CARGO_PKG_VERSION"));
        let (kind, body): (&str, &[u8]) = match req.split(' ').nth(1) {
            Some("/logo.png") => ("image/png", include_bytes!("logo.png")),
            Some("/links.js") => ("text/javascript", include_bytes!("links.js")),
            _ => ("text/html; charset=utf-8", page.as_bytes()),
        };
        write!(s, "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
        s.write_all(body)?;
        s.flush()?;
        return Ok(());
    }
    let mut ws = tungstenite::accept(Replay { head: std::io::Cursor::new(head), inner: s }).map_err(|e| e.to_string())?;
    let first = ws.read()?;
    let first = first.to_text()?;
    let allowed = !host.locked.load(SeqCst)
        && match first.strip_prefix("t ") {
            Some(token) => {
                let known = std::fs::read_to_string(host.data.join("devices")).unwrap_or_default();
                let hash = hex(&Sha256::digest(token.as_bytes()));
                known.lines().any(|l| l == hash)
            }
            None => host.gate.lock().map_err(|_| "lock")?.check(first),
        };
    if !allowed {
        eprintln!("rejected {peer}");
        ws.send(Message::Text("denied".into()))?;
        return Ok(());
    }
    println!("*** CONNECTED: {peer} ***");
    let result = session(&mut ws, host);
    println!("*** DISCONNECTED: {peer} ***");
    result
}

fn session(ws: &mut Ws, host: &Host) -> Res {
    let view_only = host.view_only;
    let generation = host.generation.load(SeqCst);
    let mut monitors = Monitor::all()?;
    if monitors.is_empty() {
        return Err("no monitor".into());
    }
    let mut screen = 0;
    ws.send(Message::Text(format!("M {}", monitors.len())))?;
    let mut input = Enigo::new(&Settings::default())?;
    let (mut quality, mut prev) = (70u8, Vec::new());
    let mut file: Option<std::fs::File> = None;
    loop {
        let m = ws.read()?;
        if generation != host.generation.load(SeqCst) {
            return Ok(());
        }
        if let Message::Binary(chunk) = &m {
            if let Some(f) = file.as_mut().filter(|_| !view_only) {
                f.write_all(chunk)?;
            }
            continue;
        }
        if m.is_close() {
            return Ok(());
        }
        let Some(msg) = m.to_text().ok().and_then(parse) else { continue };
        if let Msg::Screen(i) = msg {
            if i < monitors.len() {
                screen = i;
                prev.clear();
            }
            continue;
        }
        let monitor = &mut monitors[screen];
        match msg {
            Msg::Screen(_) => {}
            Msg::Pair => {
                let token = hex(&random::<16>()?);
                let mut list = std::fs::File::options().create(true).append(true).open(host.data.join("devices"))?;
                writeln!(list, "{}", hex(&Sha256::digest(token.as_bytes())))?;
                ws.send(Message::Text(format!("p {token}")))?;
            }
            Msg::Quality(q) => {
                quality = q;
                prev.clear();
            }
            Msg::Feedback(category, contact, message) => {
                let sent = ureq::post("https://aus-update-server.anfat-ahmed.workers.dev/v1/feedback")
                    .timeout(Duration::from_secs(10))
                    .send_json(ureq::json!({
                        "source": "com.aethryonlabs.terviaconnect", "message": message, "category": category,
                        "contact": contact, "appVersion": env!("CARGO_PKG_VERSION"),
                        "platform": std::env::consts::OS, "website": ""
                    }));
                let status = match sent {
                    Ok(r) => r.status(),
                    Err(ureq::Error::Status(code, _)) => code,
                    Err(_) => 0,
                };
                ws.send(Message::Text(format!("b {status}")))?;
            }
            Msg::Next => {
                std::thread::sleep(Duration::from_millis(15));
                let img = monitor.capture_image()?;
                let (w, h) = (u16::try_from(img.width())?, u16::try_from(img.height())?);
                let mut jpg = Vec::new();
                if img.as_raw() == &prev {
                    ws.send(Message::Text("=".into()))?;
                    continue;
                }
                jpeg_encoder::Encoder::new(&mut jpg, quality).encode(img.as_raw(), w, h, jpeg_encoder::ColorType::Rgba)?;
                ws.send(Message::Binary(jpg))?;
                prev = img.into_raw();
            }
            _ if view_only => {}
            Msg::List => {
                let names: Vec<String> = std::fs::read_dir(&host.share)?
                    .flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect();
                ws.send(Message::Text(format!("L {}", names.join("\n"))))?;
            }
            Msg::Download(name) => {
                let path = host.share.join(&name);
                match std::fs::symlink_metadata(&path) {
                    Ok(m) if m.is_file() && m.len() <= 100_000_000 => {
                        let bytes = std::fs::read(path)?;
                        ws.send(Message::Text(format!("F {name}")))?;
                        ws.send(Message::Binary(bytes))?;
                    }
                    _ => ws.send(Message::Text("x File missing or over 100 MB".into()))?,
                }
            }
            Msg::FileStart(name) => {
                let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).ok_or("no home folder")?;
                let path = std::path::Path::new(&home).join("Downloads").join(name);
                match std::fs::File::options().write(true).create_new(true).open(&path) {
                    Ok(f) => file = Some(f),
                    Err(e) => ws.send(Message::Text(format!("x File not saved: {e}")))?,
                }
            }
            Msg::FileEnd => {
                if file.take().is_some() {
                    ws.send(Message::Text("x File saved in Downloads".into()))?;
                }
            }
            Msg::SetClip(text) => {
                if let Err(e) = arboard::Clipboard::new().and_then(|mut c| c.set_text(text)) {
                    eprintln!("clipboard: {e}");
                }
            }
            Msg::GetClip => match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
                Ok(text) => ws.send(Message::Text(format!("c {text}")))?,
                Err(e) => eprintln!("clipboard: {e}"),
            },
            Msg::Move(x, y) => {
                let px = monitor.x()? + (x * monitor.width()?.saturating_sub(1) as f32) as i32;
                let py = monitor.y()? + (y * monitor.height()?.saturating_sub(1) as f32) as i32;
                input.move_mouse(px, py, Coordinate::Abs)?;
            }
            Msg::Button(b, down) => {
                let button = [Button::Left, Button::Middle, Button::Right][b as usize];
                input.button(button, dir(down))?;
            }
            Msg::Wheel(d) => input.scroll(d, Axis::Vertical)?,
            Msg::Key(k, down) => {
                if let Some(key) = key(&k) {
                    input.key(key, dir(down))?;
                }
            }
        }
    }
}

fn dir(down: bool) -> Direction {
    if down { Direction::Press } else { Direction::Release }
}

fn key(k: &str) -> Option<Key> {
    Some(match k {
        "Enter" => Key::Return,
        "Backspace" => Key::Backspace,
        "Tab" => Key::Tab,
        "Escape" => Key::Escape,
        "Space" => Key::Space,
        "Shift" => Key::Shift,
        "Control" => Key::Control,
        "Alt" => Key::Alt,
        "Meta" => Key::Meta,
        "Delete" => Key::Delete,
        "ArrowUp" => Key::UpArrow,
        "ArrowDown" => Key::DownArrow,
        "ArrowLeft" => Key::LeftArrow,
        "ArrowRight" => Key::RightArrow,
        _ => {
            let mut c = k.chars();
            let first = c.next()?;
            if c.next().is_some() {
                return None;
            }
            Key::Unicode(first)
        }
    })
}
