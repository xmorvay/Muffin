use std::{ffi::c_void, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};

#[link(name = "winsqlite3")]
unsafe extern "C" {
    fn sqlite3_open16(path: *const u16, db: *mut *mut c_void) -> i32;
    fn sqlite3_exec(
        db: *mut c_void,
        sql: *const i8,
        callback: *const c_void,
        context: *mut c_void,
        error: *mut *mut i8,
    ) -> i32;
    fn sqlite3_close(db: *mut c_void) -> i32;
}

pub fn create(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::File::create_new(path).unwrap();
    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut db = null_mut();
    let sql = c"CREATE TABLE cookies (id INTEGER PRIMARY KEY, fixture TEXT); INSERT INTO cookies VALUES (1,'synthetic');";
    unsafe {
        assert_eq!(sqlite3_open16(name.as_ptr(), &mut db), 0);
        let status = sqlite3_exec(db, sql.as_ptr(), null_mut(), null_mut(), null_mut());
        assert_eq!(sqlite3_close(db), 0);
        assert_eq!(status, 0);
    }
}
