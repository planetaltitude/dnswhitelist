//! Minimal JSON value tree (objects, arrays, strings, numbers, bools) —
//! enough for our flat config; no serde dependency.

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Str(String),
    Num(f64),
    Bool(bool),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

pub fn parse(input: &str) -> Result<Json, String> {
    let b: Vec<char> = input.chars().collect();
    let (v, _) = parse_value(&b, skip_ws(&b, 0))?;
    Ok(v)
}

fn skip_ws(b: &[char], mut i: usize) -> usize {
    while i < b.len() && b[i].is_whitespace() {
        i += 1;
    }
    i
}

fn parse_value(b: &[char], i: usize) -> Result<(Json, usize), String> {
    if i >= b.len() {
        return Err("unexpected end".into());
    }
    match b[i] {
        '{' => parse_obj(b, i),
        '[' => parse_arr(b, i),
        '"' => {
            let (s, ni) = parse_str(b, i)?;
            Ok((Json::Str(s), ni))
        }
        't' if b[i..].starts_with(&['t', 'r', 'u', 'e']) => Ok((Json::Bool(true), i + 4)),
        'f' if b[i..].starts_with(&['f', 'a', 'l', 's', 'e']) => Ok((Json::Bool(false), i + 5)),
        _ => parse_num(b, i),
    }
}

fn parse_obj(b: &[char], mut i: usize) -> Result<(Json, usize), String> {
    i += 1;
    let mut pairs = Vec::new();
    i = skip_ws(b, i);
    if i < b.len() && b[i] == '}' {
        return Ok((Json::Obj(pairs), i + 1));
    }
    loop {
        i = skip_ws(b, i);
        let (key, ni) = parse_str(b, i)?;
        i = skip_ws(b, ni);
        if i >= b.len() || b[i] != ':' {
            return Err("expected ':'".into());
        }
        i = skip_ws(b, i + 1);
        let (val, ni) = parse_value(b, i)?;
        pairs.push((key, val));
        i = skip_ws(b, ni);
        match b.get(i) {
            Some(',') => i += 1,
            Some('}') => return Ok((Json::Obj(pairs), i + 1)),
            _ => return Err("expected ',' or '}'".into()),
        }
    }
}

fn parse_arr(b: &[char], mut i: usize) -> Result<(Json, usize), String> {
    i += 1;
    let mut items = Vec::new();
    i = skip_ws(b, i);
    if i < b.len() && b[i] == ']' {
        return Ok((Json::Arr(items), i + 1));
    }
    loop {
        i = skip_ws(b, i);
        let (val, ni) = parse_value(b, i)?;
        items.push(val);
        i = skip_ws(b, ni);
        match b.get(i) {
            Some(',') => i += 1,
            Some(']') => return Ok((Json::Arr(items), i + 1)),
            _ => return Err("expected ',' or ']'".into()),
        }
    }
}

fn parse_str(b: &[char], mut i: usize) -> Result<(String, usize), String> {
    if i >= b.len() || b[i] != '"' {
        return Err("expected string".into());
    }
    i += 1;
    let mut s = String::new();
    while i < b.len() {
        match b[i] {
            '"' => return Ok((s, i + 1)),
            '\\' if i + 1 < b.len() => {
                s.push(b[i + 1]);
                i += 2;
            }
            c => {
                s.push(c);
                i += 1;
            }
        }
    }
    Err("unterminated string".into())
}

fn parse_num(b: &[char], i: usize) -> Result<(Json, usize), String> {
    let start = i;
    let mut j = i;
    while j < b.len() && (b[j].is_ascii_digit() || b[j] == '.' || b[j] == '-') {
        j += 1;
    }
    let text: String = b[start..j].iter().collect();
    text.parse::<f64>()
        .map(|n| (Json::Num(n), j))
        .map_err(|_| "bad number".to_string())
}
