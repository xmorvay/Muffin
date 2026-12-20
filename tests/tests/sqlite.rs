mod support;

use std::{
    fs,
    io::Read,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn synthetic_sqlite_files() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("TryPullCookie-{}-{nonce}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for name in [
        r"TryPullCookieLab\Google\Chrome\User Data\Default\Network\Cookies",
        r"TryPullCookieLab\Mozilla\Firefox\Profiles\lab.default\cookies.sqlite",
    ] {
        let path = root.join(name);
        support::create(&path);
        let relative = format!("\\{name}").encode_utf16().collect::<Vec<_>>();
        assert!(shared::profiles::protected(&relative).is_some());
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let mut header = [0u8; 16];
                    fs::File::open(&path)
                        .unwrap()
                        .read_exact(&mut header)
                        .unwrap();
                    assert_eq!(&header, b"SQLite format 3\0");
                });
            }
        });
    }
    fs::remove_dir_all(root).unwrap();
}
