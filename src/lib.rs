#[derive(Debug, PartialEq)]
pub enum Msg {
    Next,
    Move(f32, f32),
    Button(u8, bool),
    Wheel(i32),
    Key(String, bool),
    Screen(usize),
    SetClip(String),
    GetClip,
    Quality(u8),
    FileStart(String),
    FileEnd,
    Feedback(String, String, String),
    Pair,
    List,
    Download(String),
}

/// Keep only a plain file name, so an upload cannot leave the Downloads folder.
pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let clean: String = base.chars().filter(|c| !c.is_control() && !"<>:\"|?*".contains(*c)).take(120).collect();
    let clean = clean.trim_matches(['.', ' ']);
    if clean.is_empty() { "file".into() } else { format!("tervia-{clean}") }
}

pub fn parse(s: &str) -> Option<Msg> {
    if let Some(text) = s.strip_prefix("c ") {
        return (text.len() <= 1_000_000).then(|| Msg::SetClip(text.to_string()));
    }
    if let Some(name) = s.strip_prefix("f ") {
        return Some(Msg::FileStart(safe_name(name)));
    }
    if let Some(body) = s.strip_prefix("b ") {
        let mut l = body.splitn(3, '\n');
        let (cat, contact, text) = (l.next()?, l.next()?, l.next()?.trim());
        let valid = ["general", "bug", "idea", "praise", "other"].contains(&cat) && (3..=2000).contains(&text.chars().count());
        return valid.then(|| Msg::Feedback(cat.into(), contact.into(), text.into()));
    }
    if let Some(name) = s.strip_prefix("r ") {
        let plain = !name.is_empty() && !name.starts_with('.') && !name.contains(['/', '\\', ':']);
        return plain.then(|| Msg::Download(name.into()));
    }
    let mut p = s.split(' ');
    let msg = match p.next()? {
        "n" => Msg::Next,
        "g" => Msg::GetClip,
        "fe" => Msg::FileEnd,
        "p" => Msg::Pair,
        "l" => Msg::List,
        "q" => Msg::Quality(p.next()?.parse::<u8>().ok()?.clamp(30, 90)),
        "s" => Msg::Screen(p.next()?.parse().ok()?),
        "m" => {
            let x: f32 = p.next()?.parse().ok()?;
            let y: f32 = p.next()?.parse().ok()?;
            if !(0.0..=1.0).contains(&x) || !(0.0..=1.0).contains(&y) {
                return None;
            }
            Msg::Move(x, y)
        }
        c @ ("d" | "u") => Msg::Button(p.next()?.parse().ok().filter(|b| *b < 3)?, c == "d"),
        "w" => Msg::Wheel(p.next()?.parse::<i32>().ok()?.clamp(-10, 10)),
        c @ ("kd" | "ku") => Msg::Key(p.next()?.to_string(), c == "kd"),
        _ => return None,
    };
    Some(msg)
}

/// One-time code check that locks after five wrong attempts.
pub struct Gate {
    code: String,
    fails: u32,
}

impl Gate {
    pub fn new(code: String) -> Self {
        Gate { code, fails: 0 }
    }
    pub fn check(&mut self, attempt: &str) -> bool {
        if self.fails >= 5 {
            return false;
        }
        let ok = attempt == self.code;
        if !ok {
            self.fails += 1;
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_and_rejects() {
        assert_eq!(parse("m 0.5 1"), Some(Msg::Move(0.5, 1.0)));
        assert_eq!(parse("kd Enter"), Some(Msg::Key("Enter".into(), true)));
        assert_eq!(parse("m 2 0"), None);
        assert_eq!(parse("d 9"), None);
    }
    #[test]
    fn clipboard_keeps_spaces_and_lines() {
        assert_eq!(parse("c a  b\nc"), Some(Msg::SetClip("a  b\nc".into())));
        assert_eq!(parse("s 1"), Some(Msg::Screen(1)));
        assert_eq!(parse("s -1"), None);
    }
    #[test]
    fn uploads_and_feedback_are_validated() {
        assert_eq!(safe_name("../../a.txt"), "tervia-a.txt");
        assert_eq!(safe_name("C:\\x\\.."), "file");
        assert!(parse("b bug\n\nit broke").is_some());
        assert_eq!(parse("b bug\n\nno"), None);
    }
    #[test]
    fn download_cannot_leave_share() {
        assert_eq!(parse("r a b.txt"), Some(Msg::Download("a b.txt".into())));
        assert_eq!(parse("r ../x"), None);
        assert_eq!(parse("r C:x"), None);
    }
    #[test]
    fn gate_locks() {
        let mut g = Gate::new("123".into());
        assert!(g.check("123"));
        for _ in 0..5 {
            assert!(!g.check("0"));
        }
        assert!(!g.check("123"));
    }
}
