#![cfg(test)]

use shared::{
    VERSION,
    profiles::{Browser, ROOTS, protected},
    restrict_handle, valid_reply,
};

fn classify(name: &str) -> Option<Browser> {
    protected(&name.encode_utf16().collect::<Vec<_>>())
}

#[test]
fn browser_profiles_and_sidecars() {
    for &(browser, root) in ROOTS {
        let base = format!(r"\MuffinLab\{root}");
        if browser == Browser::Firefox {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                assert_eq!(
                    classify(&format!(r"{base}\x.default\cookies.sqlite{suffix}")),
                    Some(browser)
                );
            }
            continue;
        }
        assert_eq!(classify(&format!(r"{base}\Local State")), Some(browser));
        for item in [
            r"Network\Cookies",
            "Cookies-wal",
            "Login Data-shm",
            "Web Data-journal",
            r"Local Storage\leveldb\00001.ldb",
            r"Session Storage\CURRENT",
            r"Sessions\Session_123",
        ] {
            for profile in ["Default", "Profile 42", "Kullanıcı"] {
                assert_eq!(
                    classify(&format!(r"{base}\{profile}\{item}")),
                    Some(browser)
                );
            }
        }
        if matches!(browser, Browser::Opera | Browser::OperaGx) {
            assert_eq!(classify(&format!(r"{base}\Network\Cookies")), Some(browser));
        }
    }
}

#[test]
fn scope_is_component_bound() {
    for path in [
        r"\Users\fixture\Google\Chrome\User Data\Default\Cookies",
        r"\MuffinLab2\Google\Chrome\User Data\Default\Cookies",
        r"\MuffinLab\Google\Chrome\User Data\..\Cookies",
        r"\MuffinLab\Google\Chrome\User Data\Default\Cookies.bak",
        r"\MuffinLab\Google\Chrome\User Data\Default\Session Storage2\test",
        r"\MuffinLab\Google\Chrome\User Data\Default\Bookmarks",
        r"\MuffinLab\Mozilla\Firefox\Profiles\foo\cookies.sqlite-shm.old",
        "",
    ] {
        assert_eq!(classify(path), None);
    }
    assert_eq!(
        classify(r"\MUFFINLAB\google\chrome\USER DATA\Default\COOKIES::$DATA"),
        Some(Browser::Chrome)
    );
}

#[test]
fn malformed_policy_replies_cannot_grant_access() {
    assert!(valid_reply(8, VERSION));
    for pair in [
        (0, VERSION),
        (7, VERSION),
        (9, VERSION),
        (8, 0),
        (8, u64::MAX),
    ] {
        assert!(!valid_reply(pair.0, pair.1));
    }
}

#[test]
fn only_documented_handle_rights_are_removed() {
    for desired in 0..=0xffff {
        let result = restrict_handle(desired);
        assert_eq!(result & 0x6a, 0);
        assert_eq!(result & 0x10, desired & 0x10);
        assert_eq!(result & !desired, 0);
        assert_eq!(result, restrict_handle(result));
    }
}

#[test]
fn service_path_is_exact() {
    let valid = |s: &str| shared::profiles::service_image(&s.encode_utf16().collect::<Vec<_>>());
    assert!(valid(
        r"\Device\HarddiskVolume3\Program Files\Muffin\muffin-service.exe"
    ));
    assert!(!valid(r"\Device\HarddiskVolume3\Temp\muffin-service.exe"));
    assert!(!valid(
        r"\Device\HarddiskVolume3\Temp\Program Files\Muffin\muffin-service.exe"
    ));
    assert!(!valid(r"muffin-service.exe"));
}

#[test]
fn parallel_classification() {
    std::thread::scope(|scope| {
        for _ in 0..12 {
            scope.spawn(|| {
                for _ in 0..500 {
                    assert_eq!(
                        classify(r"\MuffinLab\Vivaldi\User Data\Default\Cookies-wal"),
                        Some(Browser::Vivaldi)
                    );
                    assert_eq!(
                        classify(r"\Other\Vivaldi\User Data\Default\Cookies-wal"),
                        None
                    );
                }
            });
        }
    });
}

#[test]
fn default_windows_profiles_are_distinct_from_synthetic_data() {
    use shared::profiles::user_profile;
    let lookup = |s: &str| user_profile(&s.encode_utf16().collect::<Vec<_>>());
    for &(browser, root) in ROOTS {
        let roaming = matches!(
            browser,
            Browser::Firefox | Browser::Opera | Browser::OperaGx
        );
        let (area, other) = if roaming {
            ("Roaming", "Local")
        } else {
            ("Local", "Roaming")
        };
        let item = if browser == Browser::Firefox {
            r"x.default-release\cookies.sqlite"
        } else {
            r"Default\Network\Cookies"
        };
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let path = format!(r"\Users\Zoë\AppData\{area}\{root}\{item}{suffix}");
            assert_eq!(lookup(&path), Some(browser));
            assert_eq!(classify(&path), None);
            assert_eq!(lookup(&path.replace(area, other)), None);
            assert_eq!(lookup(&path.replace("Users", "Users-old")), None);
            assert_eq!(lookup(&format!("{path}.bak")), None);
        }
    }
}
#[test]
fn enrollment_is_bound_to_the_exact_installation_and_volume() {
    use shared::profiles::*;
    for (dir, base) in DIRECTORIES.iter().enumerate() {
        for (i, &(family, file, _)) in IMAGES.iter().enumerate() {
            let word = policy(3, 1 << (dir * IMAGES.len() + i));
            let image = |s: &str| browser_image(&s.encode_utf16().collect::<Vec<_>>(), word);
            let path = format!(r"\Device\HarddiskVolume3\{base}\{file}");
            assert_eq!(image(&path), Some(family));
            assert_eq!(image(&path.replace("Volume3", "Volume13")), None);
            assert_eq!(image(&path.replace(base, "Temp")), None);
            assert_eq!(image(&path.replace(base, DIRECTORIES[1 - dir])), None);
            assert_eq!(image(&format!("{path}.exe")), None);
            for &(b, _) in ROOTS {
                assert_eq!(enabled(word, b), b == family)
            }
        }
    }
    for word in [
        0,
        1,
        VERSION,
        u64::MAX,
        policy(0, 1),
        policy(4, 0),
        policy(3, 1 << 14),
    ] {
        assert!(!valid_policy(word));
    }
}
#[test]
fn thread_rights_are_only_reduced() {
    for mask in 0..=0xffff {
        assert_eq!(shared::restrict_thread(mask), mask & !0x30);
    }
}
