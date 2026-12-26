#[derive(Debug, PartialEq)]
pub enum Msg {
    Next,
    Move(f32, f32),
    Button(u8, bool),
    Wheel(i32),
    Key(String, bool),
}

pub fn parse(s: &str) -> Option<Msg> {
    let mut p = s.split(' ');
    let msg = match p.next()? {
        "n" => Msg::Next,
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
    fn gate_locks() {
        let mut g = Gate::new("123".into());
        assert!(g.check("123"));
        for _ in 0..5 {
            assert!(!g.check("0"));
        }
        assert!(!g.check("123"));
    }
}
