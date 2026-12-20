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
        && same(path, r"Program Files\Muffin\muffin-service.exe")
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
    let path = strip(path, "\\MuffinLab\\")?;
    match_relative(path, None)
}

pub fn user_profile(path: &[u16]) -> Option<Browser> {
    let (user, rest) = component(strip(path, "\\Users\\")?);
    if user.is_empty() || same(user, ".") || same(user, "..") {
        return None;
    }
    let (area, rest) = component(strip(rest, "AppData\\")?);
    if same(area, "Local") {
        match_relative(rest, Some(false))
    } else if same(area, "Roaming") {
        match_relative(rest, Some(true))
    } else {
        None
    }
}

fn match_relative(path: &[u16], roaming: Option<bool>) -> Option<Browser> {
    let path = path.split(|&c| c == b':' as u16).next()?;
    for &(browser, root) in ROOTS {
        let in_roaming = matches!(
            browser,
            Browser::Opera | Browser::OperaGx | Browser::Firefox
        );
        if roaming.is_some_and(|value| value != in_roaming) {
            continue;
        }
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

// Each slot represents exactly one machine-wide installation. A validated
// installation in Program Files must never enable its x86 counterpart.
pub const IMAGES: &[(Browser, &str, &str)] = &[
    (
        Browser::Chrome,
        r"Google\Chrome\Application\chrome.exe",
        "Google LLC",
    ),
    (
        Browser::Edge,
        r"Microsoft\Edge\Application\msedge.exe",
        "Microsoft Corporation",
    ),
    (
        Browser::Brave,
        r"BraveSoftware\Brave-Browser\Application\brave.exe",
        "Brave Software, Inc.",
    ),
    (
        Browser::Vivaldi,
        r"Vivaldi\Application\vivaldi.exe",
        "Vivaldi Technologies AS",
    ),
    (Browser::Opera, r"Opera\opera.exe", "Opera Norway AS"),
    (Browser::OperaGx, r"Opera GX\opera.exe", "Opera Norway AS"),
    (
        Browser::Firefox,
        r"Mozilla Firefox\firefox.exe",
        "Mozilla Corporation",
    ),
];
pub const DIRECTORIES: [&str; 2] = ["Program Files", "Program Files (x86)"];
pub const SLOTS: usize = 14;
const FLAG: u64 = 0x4d46_0000_0000_0000;

pub fn volume(name: &[u16]) -> Option<(u16, &[u16])> {
    let (digits, rest) = component(strip(name, r"\Device\HarddiskVolume")?);
    let mut id = 0u16;
    for &digit in digits {
        if !(48..=57).contains(&digit) {
            return None;
        }
        id = id.checked_mul(10)?.checked_add(digit - 48)?;
    }
    (id > 0).then_some((id, rest))
}

pub fn policy(volume: u16, slots: u16) -> u64 {
    if volume == 0 || slots == 0 || slots >= (1 << SLOTS) {
        return 0;
    }
    FLAG | (u64::from(volume) << 16) | u64::from(slots)
}

pub fn valid_policy(word: u64) -> bool {
    word != 0 && policy((word >> 16) as u16, word as u16) == word
}

pub fn enabled(word: u64, browser: Browser) -> bool {
    let slot = 1u64 << (browser as usize);
    valid_policy(word) && word & (slot | slot << IMAGES.len()) != 0
}

pub fn browser_image(name: &[u16], word: u64) -> Option<Browser> {
    let (id, relative) = volume(name)?;
    if !valid_policy(word) || id != (word >> 16) as u16 {
        return None;
    }
    let (dir, path) = component(relative);
    let offset = DIRECTORIES.iter().position(|d| same(dir, d))? * IMAGES.len();
    IMAGES
        .iter()
        .enumerate()
        .find_map(|(i, &(browser, exe, _))| {
            (word & (1 << (offset + i)) != 0 && same(path, exe)).then_some(browser)
        })
}
