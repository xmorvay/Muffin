use std::{
    fmt::Display,
    io::{self, IsTerminal},
    sync::atomic::{AtomicBool, Ordering},
};
use windows_sys::Win32::System::Console::*;

static COLOR: AtomicBool = AtomicBool::new(false);

pub struct Console(u32);
impl Console {
    pub fn open() -> Self {
        let mut mode = 0;
        let output = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if io::stdout().is_terminal()
            && unsafe {
                GetConsoleMode(output, &mut mode) != 0
                    && SetConsoleMode(output, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
            }
        {
            COLOR.store(true, Ordering::Relaxed);
        }
        Self(mode)
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        if COLOR.load(Ordering::Relaxed) {
            unsafe {
                SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), self.0);
            }
        }
    }
}

pub enum Level {
    Ok,
    Fail,
}
impl Level {
    fn line(&self, message: impl Display, color: bool) -> String {
        let (tag, rgb) = match self {
            Self::Ok => ("OK", "126;156;124"),
            Self::Fail => ("FAIL", "231;89;80"),
        };
        if color {
            let white = "\x1b[38;2;255;255;255m";
            format!(
                "\x1b[48;2;0;0;0m{white}[\x1b[38;2;{rgb}m{tag:^6}{white}] {message}.\x1b[K\x1b[0m"
            )
        } else {
            format!("[{tag:^6}] {message}.")
        }
    }

    pub fn log(&self, message: impl Display) {
        println!("{}", self.line(message, COLOR.load(Ordering::Relaxed)));
    }
}

#[test]
fn terminal_colors() {
    let white = "\x1b[38;2;255;255;255m";
    for (level, label) in [
        (Level::Ok, "\x1b[38;2;126;156;124m  OK  "),
        (Level::Fail, "\x1b[38;2;231;89;80m FAIL "),
    ] {
        assert_eq!(
            level.line("test", true),
            format!("\x1b[48;2;0;0;0m{white}[{label}{white}] test.\x1b[K\x1b[0m")
        );
    }
}

#[test]
fn status_width() {
    for (level, expected) in [(Level::Ok, "[  OK  ]"), (Level::Fail, "[ FAIL ]")] {
        assert_eq!(level.line("test", false), format!("{expected} test."));
    }
}
