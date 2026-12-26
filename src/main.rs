use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tervia_connect::{parse, Gate, Msg};
use tungstenite::Message;
use xcap::Monitor;

type Res = Result<(), Box<dyn std::error::Error>>;

fn main() -> Res {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let view_only = args.iter().any(|a| a == "--view-only");
    let addr = args.iter().find(|a| !a.starts_with("--")).map_or("127.0.0.1:7443", |a| a.as_str());

    let mut b = [0u8; 4];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    let code = format!("{:08}", u32::from_le_bytes(b) % 100_000_000);
    println!("Tervia Connect: http://{addr}\nOne-time code: {code}\nStop: Ctrl+C");

    let gate = Arc::new(Mutex::new(Gate::new(code)));
    for stream in TcpListener::bind(addr)?.incoming().flatten() {
        let gate = gate.clone();
        std::thread::spawn(move || {
            if let Err(e) = serve(stream, &gate, view_only) {
                eprintln!("connection closed: {e}");
            }
        });
    }
    Ok(())
}

fn serve(mut s: TcpStream, gate: &Mutex<Gate>, view_only: bool) -> Res {
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut head = [0u8; 2048];
    let n = s.peek(&mut head)?;
    if !String::from_utf8_lossy(&head[..n]).to_ascii_lowercase().contains("upgrade: websocket") {
        let _ = s.read(&mut head)?;
        let page = include_str!("viewer.html");
        write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len())?;
        return Ok(());
    }
    let peer = s.peer_addr()?;
    let mut ws = tungstenite::accept(s).map_err(|e| e.to_string())?;
    let first = ws.read()?;
    if !gate.lock().map_err(|_| "lock")?.check(first.to_text()?) {
        eprintln!("rejected code from {peer}");
        return Ok(());
    }
    println!("*** CONNECTED: {peer} ***");
    let result = session(&mut ws, view_only);
    println!("*** DISCONNECTED: {peer} ***");
    result
}

fn session(ws: &mut tungstenite::WebSocket<TcpStream>, view_only: bool) -> Res {
    let monitor = Monitor::all()?.into_iter().next().ok_or("no monitor")?;
    let mut input = Enigo::new(&Settings::default())?;
    loop {
        let m = ws.read()?;
        if m.is_close() {
            return Ok(());
        }
        let Some(msg) = m.to_text().ok().and_then(parse) else { continue };
        match msg {
            Msg::Next => {
                std::thread::sleep(Duration::from_millis(15));
                let img = monitor.capture_image()?;
                let (w, h) = (u16::try_from(img.width())?, u16::try_from(img.height())?);
                let mut jpg = Vec::new();
                jpeg_encoder::Encoder::new(&mut jpg, 70).encode(img.as_raw(), w, h, jpeg_encoder::ColorType::Rgba)?;
                ws.send(Message::Binary(jpg))?;
            }
            _ if view_only => {}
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
