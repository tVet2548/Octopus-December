pub mod macho;
pub mod vfs;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::catch_unwind;
use std::path::Path;
use std::slice;
use std::sync::{Mutex, OnceLock};

use macho::{build_minimal_arm64_stub, validate_macho_arm64};
use vfs::SandboxVfs;

static SANDBOX_INSTANCE: OnceLock<Mutex<Option<SandboxVfs>>> = OnceLock::new();
static LAST_ERROR: OnceLock<Mutex<String>> = OnceLock::new();

fn set_last_error(msg: impl Into<String>) {
    let lock = LAST_ERROR.get_or_init(|| Mutex::new(String::new()));
    if let Ok(mut guard) = lock.lock() {
        *guard = msg.into();
    }
}

fn write_c_string(src: &str, out_buf: *mut c_char, out_cap: usize) -> i32 {
    if out_buf.is_null() || out_cap == 0 {
        return -1;
    }
    let bytes = src.as_bytes();
    if bytes.len() + 1 > out_cap {
        return -2;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf as *mut u8, bytes.len());
        *out_buf.add(bytes.len()) = 0;
    }
    bytes.len() as i32
}

#[no_mangle]
pub extern "C" fn sandbox_init(sandbox_root: *const c_char) -> i32 {
    catch_unwind(|| {
        if sandbox_root.is_null() {
            set_last_error("sandbox_root pointer is null");
            return -1;
        }
        let c_str = unsafe { CStr::from_ptr(sandbox_root) };
        let root_str = match c_str.to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid UTF-8 sandbox root: {}", e));
                return -2;
            }
        };

        match SandboxVfs::init(Path::new(root_str)) {
            Ok(vfs) => {
                let store = SANDBOX_INSTANCE.get_or_init(|| Mutex::new(None));
                if let Ok(mut guard) = store.lock() {
                    *guard = Some(vfs);
                    set_last_error("");
                    0
                } else {
                    set_last_error("Mutex poisoned");
                    -3
                }
            }
            Err(e) => {
                set_last_error(e.to_string());
                -4
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn sandbox_resolve_path(
    guest_path: *const c_char,
    out_buf: *mut c_char,
    out_cap: usize,
) -> i32 {
    catch_unwind(|| {
        if guest_path.is_null() || out_buf.is_null() || out_cap == 0 {
            set_last_error("Null pointer argument to sandbox_resolve_path");
            return -1;
        }
        let c_str = unsafe { CStr::from_ptr(guest_path) };
        let guest_str = match c_str.to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid UTF-8 guest path: {}", e));
                return -2;
            }
        };

        let store = match SANDBOX_INSTANCE.get() {
            Some(s) => s,
            None => {
                set_last_error("Sandbox VFS not initialized");
                return -3;
            }
        };
        let guard = match store.lock() {
            Ok(g) => g,
            Err(_) => {
                set_last_error("Sandbox mutex poisoned");
                return -4;
            }
        };
        let vfs = match guard.as_ref() {
            Some(v) => v,
            None => {
                set_last_error("Sandbox VFS instance empty");
                return -3;
            }
        };

        match vfs.resolve_guest_path(guest_str) {
            Ok(resolved) => match resolved.to_str() {
                Some(s) => {
                    let written = write_c_string(s, out_buf, out_cap);
                    if written < 0 {
                        set_last_error("Output buffer too small for resolved path");
                    }
                    written
                }
                None => {
                    set_last_error("Resolved path is not valid UTF-8");
                    -5
                }
            },
            Err(e) => {
                set_last_error(e.to_string());
                -6
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn sandbox_validate_macho(data_ptr: *const u8, data_len: usize) -> i32 {
    catch_unwind(|| {
        if data_ptr.is_null() || data_len == 0 {
            set_last_error("Empty Mach-O buffer");
            return -1;
        }
        let bytes = unsafe { slice::from_raw_parts(data_ptr, data_len) };
        match validate_macho_arm64(bytes) {
            Ok(info) => {
                if info.has_text_segment && (info.has_lc_main || info.has_unix_thread) {
                    0
                } else {
                    set_last_error("Mach-O missing __TEXT/__TEXT_EXEC or LC_MAIN/LC_UNIXTHREAD");
                    -2
                }
            }
            Err(e) => {
                set_last_error(format!("Mach-O validation failed: {:?}", e));
                -3
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn sandbox_self_test(sandbox_root: *const c_char) -> i32 {
    catch_unwind(|| {
        let rc = sandbox_init(sandbox_root);
        if rc != 0 {
            return -10;
        }

        let mut buf = vec![0u8; 1024];
        let valid_guest = CString::new("/var/mobile/Library/SpringBoard").unwrap();
        let resolved_len = sandbox_resolve_path(
            valid_guest.as_ptr(),
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
        );
        if resolved_len <= 0 {
            set_last_error("Failed to resolve valid iOS guest path");
            return -11;
        }

        let escape_guest = CString::new("/System/../../data/local/tmp").unwrap();
        let escape_rc = sandbox_resolve_path(
            escape_guest.as_ptr(),
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
        );
        if escape_rc >= 0 {
            set_last_error("Security regression: traversal path was not blocked");
            return -12;
        }

        let stub = build_minimal_arm64_stub();
        if sandbox_validate_macho(stub.as_ptr(), stub.len()) != 0 {
            return -13;
        }

        set_last_error("");
        0
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn sandbox_last_error(out_buf: *mut c_char, out_cap: usize) -> i32 {
    catch_unwind(|| {
        let lock = LAST_ERROR.get_or_init(|| Mutex::new(String::new()));
        let msg = lock
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "Lock error".to_string());
        write_c_string(&msg, out_buf, out_cap)
    })
    .unwrap_or(-99)
}
