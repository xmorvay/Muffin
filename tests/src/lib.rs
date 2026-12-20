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
        let base = format!(r"\TryPullCookieLab\{root}");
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
        r"\TryPullCookieLab2\Google\Chrome\User Data\Default\Cookies",
        r"\TryPullCookieLab\Google\Chrome\User Data\..\Cookies",
        r"\TryPullCookieLab\Google\Chrome\User Data\Default\Cookies.bak",
        r"\TryPullCookieLab\Google\Chrome\User Data\Default\Session Storage2\test",
        r"\TryPullCookieLab\Google\Chrome\User Data\Default\Bookmarks",
        r"\TryPullCookieLab\Mozilla\Firefox\Profiles\foo\cookies.sqlite-shm.old",
        "",
    ] {
        assert_eq!(classify(path), None);
    }
    assert_eq!(
        classify(r"\TRYPULLCOOKIELAB\google\chrome\USER DATA\Default\COOKIES::$DATA"),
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
        r"\Device\HarddiskVolume3\Program Files\TryPullCookie\TryPullCookieService.exe"
    ));
    assert!(!valid(
        r"\Device\HarddiskVolume3\Temp\TryPullCookieService.exe"
    ));
    assert!(!valid(
        r"\Device\HarddiskVolume3\Temp\Program Files\TryPullCookie\TryPullCookieService.exe"
    ));
    assert!(!valid(r"TryPullCookieService.exe"));
}

#[test]
fn parallel_classification() {
    std::thread::scope(|scope| {
        for _ in 0..12 {
            scope.spawn(|| {
                for _ in 0..500 {
                    assert_eq!(
                        classify(r"\TryPullCookieLab\Vivaldi\User Data\Default\Cookies-wal"),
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
