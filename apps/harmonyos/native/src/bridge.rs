use crate::profile::{import_file, saved_profile};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::CStr,
    fs::File,
    os::{
        fd::FromRawFd,
        raw::{c_char, c_int},
    },
    path::Path,
};

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_import_profile(root: *const c_char, fd: c_int) -> c_int {
    // SAFETY: The N-API worker transfers a live, owned duplicate exactly once.
    let source = unsafe { File::from_raw_fd(fd) };
    run_profile_operation(root, |root| {
        import_file(root, source)?;
        Ok(true)
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_saved_profile(root: *const c_char) -> c_int {
    run_profile_operation(root, saved_profile)
}

fn run_profile_operation(
    root: *const c_char,
    operation: impl FnOnce(&Path) -> Result<bool>,
) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ensure!(!root.is_null(), "Missing application files directory");
        // SAFETY: The N-API worker keeps the checked, NUL-terminated path alive for this call.
        let root = Path::new(unsafe { CStr::from_ptr(root) }.to_str()?);
        ensure!(
            root.is_absolute(),
            "Expected an absolute application files directory"
        );
        operation(root).context("Unable to load the private profile")
    })) {
        Ok(Ok(result)) => c_int::from(result),
        _ => -1,
    }
}
