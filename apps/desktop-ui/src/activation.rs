//! Showing a recreated window must wait for its native handle, then activate it.
use crate::{repaint, view_state};
use clash_client_ui::AppWindow;
use slint::{ComponentHandle, winit_030::WinitWindowAccessor};

pub(super) async fn show(window: &AppWindow) -> Result<(), slint::PlatformError> {
    window.show()?;
    // Slint may defer native window creation until the event loop is running.
    // Do not retain the returned Arc: that would prevent hide() destroying it.
    drop(window.window().winit_window().await?);
    #[cfg(target_os = "macos")]
    window.window().with_winit_window(|native| {
        eprintln!(
            "Window activation: requested={}, visible={:?}, minimized={:?}, decorated={}, size={:?}, position={:?}",
            window.window().is_visible(),
            native.is_visible(),
            native.is_minimized(),
            native.is_decorated(),
            native.inner_size(),
            native.outer_position()
        );
    });
    if !window.window().is_visible() {
        return Ok(()); // A close command overtook this pending activation.
    }
    window.window().set_minimized(false);
    view_state::ensure_reachable(window);
    window.window().with_winit_window(|native| {
        native.set_minimized(false);
        native.set_visible(true);
        #[cfg(windows)]
        reveal(native);
        native.focus_window();
    });
    repaint::invalidate(window.window());
    Ok(())
}

#[cfg(windows)]
#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: windows_sys::Win32::Foundation::HWND,
        dwattribute: u32,
        pvattribute: *const core::ffi::c_void,
        cbattribute: u32,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateRoundRectRgn(
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        w: i32,
        h: i32,
    ) -> *mut core::ffi::c_void;
    fn DeleteObject(ho: *mut core::ffi::c_void) -> i32;
}

#[cfg(windows)]
#[link(name = "user32")]
unsafe extern "system" {
    fn SetWindowRgn(
        hwnd: windows_sys::Win32::Foundation::HWND,
        hrgn: *mut core::ffi::c_void,
        b_redraw: i32,
    ) -> i32;
}

#[cfg(windows)]
pub(super) fn apply_window_corners(native: &slint::winit_030::winit::window::Window) {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Foundation::HWND;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_DONOTROUND: u32 = 1;
    const MAC_CORNER_RADIUS_LOGICAL: f64 = 22.0;

    let Ok(handle) = native.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as HWND;
    let preference = DWMWCP_DONOTROUND;
    // SAFETY: `hwnd` is a live Win32 window handle borrowed from `native` on the
    // UI event-loop thread, and `preference` is a valid, aligned `u32` whose exact
    // byte size is passed as `cbattribute` for `DWMWA_WINDOW_CORNER_PREFERENCE`.
    // Unsupported OS versions ignore the hint.
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const preference).cast(),
            core::mem::size_of::<u32>() as u32,
        )
    };
    if native.is_maximized() || native.fullscreen().is_some() {
        // SAFETY: `hwnd` is live on the UI thread; passing null removes any prior window region.
        let _ = unsafe { SetWindowRgn(hwnd, core::ptr::null_mut(), 1) };
        return;
    }
    let size = native.inner_size();
    if size.width == 0 || size.height == 0 {
        return;
    }
    let diameter = ((MAC_CORNER_RADIUS_LOGICAL * native.scale_factor()).round() as i32 * 2).max(16);
    // SAFETY: `CreateRoundRectRgn` allocates a new GDI region; on non-zero `SetWindowRgn`
    // return, Windows takes ownership of the region handle so it must not be deleted here.
    unsafe {
        let region = CreateRoundRectRgn(
            0,
            0,
            size.width.saturating_add(1) as i32,
            size.height.saturating_add(1) as i32,
            diameter,
            diameter,
        );
        if !region.is_null() && SetWindowRgn(hwnd, region, 1) == 0 {
            DeleteObject(region);
        }
    }
}

/// Applies Win11 dark-mode frame hint on the native window handle.
#[cfg(windows)]
pub(super) fn apply_window_dark_mode(
    native: &slint::winit_030::winit::window::Window,
    dark: bool,
) {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Foundation::HWND;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;

    let Ok(handle) = native.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as HWND;
    let dark_flag: i32 = i32::from(dark);
    // SAFETY: `hwnd` is a live Win32 window handle borrowed from `native` on the
    // UI thread; `dark_flag` is a valid aligned `i32` matching `BOOL` size for
    // `DWMWA_USE_IMMERSIVE_DARK_MODE`.
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark_flag).cast(),
            core::mem::size_of::<i32>() as u32,
        )
    };
}

#[cfg(windows)]
fn reveal(native: &slint::winit_030::winit::window::Window) {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::{
        Foundation::HWND,
        UI::WindowsAndMessaging::{IsIconic, SW_RESTORE, SW_SHOW, ShowWindow},
    };
    apply_window_corners(native);
    let Ok(handle) = native.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as HWND;
    // Slint show() is a no-op when it already considers a window visible.
    // Restore the actual Win32 window too, preserving a maximized window.
    unsafe {
        ShowWindow(
            hwnd,
            if IsIconic(hwnd) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            },
        )
    };
}
