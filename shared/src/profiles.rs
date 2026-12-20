#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[repr(u8)]
pub enum Browser {
    Chrome,
    Edge,
    Brave,
    Vivaldi,
    Opera,
    OperaGx,
    Firefox,
}

pub const ROOTS: &[(Browser, &str)] = &[
    (Browser::Chrome, r"Google\Chrome\User Data"),
    (Browser::Edge, r"Microsoft\Edge\User Data"),
    (Browser::Brave, r"BraveSoftware\Brave-Browser\User Data"),
    (Browser::Vivaldi, r"Vivaldi\User Data"),
    (Browser::Opera, r"Opera Software\Opera Stable"),
    (Browser::OperaGx, r"Opera Software\Opera GX Stable"),
    (Browser::Firefox, r"Mozilla\Firefox\Profiles"),
];

fn same(a: &[u16], b: &str) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.bytes())
            .all(|(&c, d)| c < 128 && (c as u8).eq_ignore_ascii_case(&d))
}

fn strip<'a>(path: &'a [u16], prefix: &str) -> Option<&'a [u16]> {
    let (head, tail) = path.split_at_checked(prefix.len())?;
    same(head, prefix).then_some(tail)
}

const SEP: u16 = b'\\' as u16;

pub fn service_image(name: &[u16]) -> bool {
    let Some(rest) = strip(name, r"\Device\HarddiskVolume") else {
        return false;
    };
    let (number, path) = component(rest);
    !number.is_empty()
        && number.iter().all(|v| (48..=57).contains(v))
        && same(
            path,
            r"Program Files\TryPullCookie\TryPullCookieService.exe",
        )
}

fn component(path: &[u16]) -> (&[u16], &[u16]) {
    match path.iter().position(|&c| c == SEP) {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (path, &[]),
    }
}

fn database(name: &[u16], base: &str) -> bool {
    strip(name, base).is_some_and(|tail| {
        ["", "-wal", "-shm", "-journal"]
            .iter()
            .any(|s| same(tail, s))
    })
}

fn sensitive(browser: Browser, path: &[u16]) -> bool {
    if browser == Browser::Firefox {
        return database(path, "cookies.sqlite")
            || database(path, "webappsstore.sqlite")
            || same(path, "sessionstore.jsonlz4")
            || strip(path, "sessionstore-backups\\").is_some();
    }
    let path = strip(path, "Network\\").unwrap_or(path);
    ["Cookies", "Login Data", "Web Data"]
        .iter()
        .any(|s| database(path, s))
        || ["Session Storage", "Local Storage", "Sessions"]
            .iter()
            .any(|s| same(component(path).0, s))
}

pub fn protected(path: &[u16]) -> Option<Browser> {
    let path = strip(path, "\\TryPullCookieLab\\")?;
    let path = path.split(|&c| c == b':' as u16).next()?;
    for &(browser, root) in ROOTS {
        let Some(rest) = strip(path, root).and_then(|p| p.strip_prefix(&[SEP])) else {
            continue;
        };
        if (browser != Browser::Firefox && same(rest, "Local State"))
            || (matches!(browser, Browser::Opera | Browser::OperaGx) && sensitive(browser, rest))
        {
            return Some(browser);
        }
        let (profile, file) = component(rest);
        if !profile.is_empty()
            && !same(profile, ".")
            && !same(profile, "..")
            && sensitive(browser, file)
        {
            return Some(browser);
        }
    }
    None
}
