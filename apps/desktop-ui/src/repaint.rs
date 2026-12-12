//! Software-surface compatibility, isolated from application state.
use slint::private_unstable_api::re_exports::{LogicalRect, WindowInner};

#[derive(Default)]
pub(super) struct RepaintState {
    size: Option<(u32, u32, u32)>,
}

impl RepaintState {
    pub(super) fn before_draw(&mut self, window: &slint::Window) {
        let size = window.size();
        let scale = window.scale_factor();
        let next = (size.width, size.height, scale.to_bits());
        if size.width > 0 && size.height > 0 && self.size != Some(next) {
            self.size = Some(next);
            let logical = size.to_logical(scale);
            mark_size_dirty(window, logical.width, logical.height);
        }
        #[cfg(windows)]
        windows::before_draw(window);
    }
}

fn mark_size_dirty(window: &slint::Window, width: f32, height: f32) {
    let region = LogicalRect::new(Default::default(), [width, height].into());
    WindowInner::from_pub(window)
        .window_adapter()
        .renderer()
        .mark_dirty_region(region.into());
}

pub(super) fn invalidate_size(window: &slint::Window, width: f32, height: f32) {
    if width > 0.0 && height > 0.0 {
        mark_size_dirty(window, width, height);
        window.request_redraw();
    }
}

pub(super) fn resized(window: &slint::Window, width: f32, height: f32) {
    invalidate_size(window, width, height);
    #[cfg(target_os = "linux")]
    if width > 0.0 && height > 0.0 {
        use slint::winit_030::WinitWindowAccessor;
        window.with_winit_window(|native| native.request_redraw());
    }
}

pub(super) fn invalidate(window: &slint::Window) {
    let size = window.size().to_logical(window.scale_factor());
    invalidate_size(window, size.width, size.height);
}

#[cfg(windows)]
pub(super) fn ensure_windows_subclass(native: &slint::winit_030::winit::window::Window) {
    windows::ensure_subclass(native);
}

#[cfg(test)]
mod x11_resize_sync {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vendor/winit/src/platform_impl/linux/x11/resize_sync.rs"
    ));
}

#[cfg(windows)]
mod windows {
    use core::cell::Cell;
    use slint::winit_030::{
        WinitWindowAccessor,
        winit::raw_window_handle::{HasWindowHandle, RawWindowHandle},
    };
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        UI::{
            Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
            WindowsAndMessaging::{
                DefWindowProcW, GWL_STYLE, GetWindowLongW, GetWindowTextLengthW, GetWindowTextW,
                IsIconic, KillTimer, SetTimer, SetWindowLongW, WM_ENTERSIZEMOVE, WM_ERASEBKGND,
                WM_EXITSIZEMOVE, WM_NCACTIVATE, WM_NCCALCSIZE, WM_NCDESTROY, WM_NCPAINT,
                WM_SETICON, WM_SETTEXT, WM_TIMER, WS_VISIBLE,
            },
        },
    };
    const DRAG_TIMER: usize = 0x434f5255;

    thread_local! {
        static SUBCLASSED_HWND: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn ensure_subclass(native: &slint::winit_030::winit::window::Window) {
        let Ok(handle) = native.window_handle() else {
            return;
        };
        let RawWindowHandle::Win32(handle) = handle.as_raw() else {
            return;
        };
        let hwnd_raw = handle.hwnd.get() as usize;
        if SUBCLASSED_HWND.with(|slot| slot.get() == hwnd_raw) {
            return;
        }
        let hwnd = hwnd_raw as HWND;
        // SAFETY: `hwnd` is a live Win32 window handle borrowed from `native` on the
        // UI thread; the fixed procedure/id replaces itself without heap state.
        if unsafe { SetWindowSubclass(hwnd, Some(drag_proc), DRAG_TIMER, 0) } != 0 {
            SUBCLASSED_HWND.with(|slot| slot.set(hwnd_raw));
        }
    }

    pub(super) fn before_draw(window: &slint::Window) {
        // Winit's native move/size loop delivers paints, but does not run its
        // usual NewEvents callback, which Slint relies on to advance timers.
        slint::platform::update_timers_and_animations();
        window.with_winit_window(ensure_subclass);
    }

    unsafe fn window_text_matches(hwnd: HWND, new_text: *const u16) -> bool {
        if new_text.is_null() {
            return false;
        }
        // SAFETY: `hwnd` is a valid window handle on the UI thread, and `WM_SETTEXT`
        // guarantees `new_text` points to a NUL-terminated UTF-16 string.
        unsafe {
            let current_len = GetWindowTextLengthW(hwnd);
            if current_len < 0 || (current_len as usize) >= 256 {
                return false;
            }
            let current_len = current_len as usize;
            if current_len == 0 {
                return *new_text == 0;
            }
            let mut current = [0u16; 256];
            let copied = GetWindowTextW(hwnd, current.as_mut_ptr(), current.len() as i32);
            if copied < 0 || copied as usize != current_len {
                return false;
            }
            for (index, &ch) in current[..current_len].iter().enumerate() {
                if *new_text.add(index) != ch {
                    return false;
                }
            }
            *new_text.add(current_len) == 0
        }
    }

    unsafe fn def_subclass_without_nc_paint(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: `hwnd` is a live window handle inside its subclass procedure on the UI
        // thread; clearing and restoring `WS_VISIBLE` without `SWP_FRAMECHANGED` prevents
        // `DefWindowProcW` from painting a classic caption strip during title/icon updates.
        unsafe {
            let style = GetWindowLongW(hwnd, GWL_STYLE);
            let visible_bit = WS_VISIBLE as i32;
            if (style & visible_bit) != 0 && IsIconic(hwnd) == 0 {
                SetWindowLongW(hwnd, GWL_STYLE, style & !visible_bit);
                let result = DefSubclassProc(hwnd, message, wparam, lparam);
                let current_style = GetWindowLongW(hwnd, GWL_STYLE);
                SetWindowLongW(hwnd, GWL_STYLE, current_style | visible_bit);
                result
            } else {
                DefSubclassProc(hwnd, message, wparam, lparam)
            }
        }
    }

    unsafe extern "system" fn drag_proc(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _id: usize,
        _data: usize,
    ) -> LRESULT {
        match message {
            WM_NCCALCSIZE => {
                if wparam != 0 {
                    // SAFETY: `hwnd` is a live Win32 window handle on the UI thread inside
                    // `drag_proc`. Iconic frameless windows must delegate `WM_NCCALCSIZE` to
                    // `DefWindowProcW` so Windows computes a 0x0 client area instead of keeping
                    // the minimized bounding rect as a non-zero client size.
                    unsafe {
                        if IsIconic(hwnd) != 0 {
                            return DefWindowProcW(hwnd, message, wparam, lparam);
                        }
                    }
                }
            }
            WM_NCPAINT => {
                // SAFETY: `hwnd` is a live Win32 handle on the UI thread; frameless windows
                // paint their entire surface inside the client area.
                if unsafe { IsIconic(hwnd) } == 0 {
                    return 0;
                }
            }
            WM_NCACTIVATE => {
                // SAFETY: `hwnd` is a live Win32 handle on the UI thread; passing `-1` as
                // `lparam` updates activation state via winit while suppressing classic NC paint.
                if unsafe { IsIconic(hwnd) } == 0 {
                    return unsafe { DefSubclassProc(hwnd, message, wparam, -1isize) };
                }
            }
            WM_SETTEXT => {
                // SAFETY: `lparam` for `WM_SETTEXT` is either null or a NUL-terminated UTF-16 string.
                if unsafe { window_text_matches(hwnd, lparam as *const u16) } {
                    return 1;
                }
                // SAFETY: `hwnd` is live on the UI thread inside `drag_proc`.
                return unsafe { def_subclass_without_nc_paint(hwnd, message, wparam, lparam) };
            }
            WM_SETICON => {
                // SAFETY: `hwnd` is live on the UI thread inside `drag_proc`.
                return unsafe { def_subclass_without_nc_paint(hwnd, message, wparam, lparam) };
            }
            WM_ERASEBKGND => {
                return 1;
            }
            WM_ENTERSIZEMOVE => {
                // SAFETY: `hwnd` is live on the UI thread; starts the drag-repaint timer.
                unsafe { SetTimer(hwnd, DRAG_TIMER, 33, None) };
            }
            WM_EXITSIZEMOVE => {
                // SAFETY: `hwnd` is live on the UI thread; stops the drag-repaint timer.
                unsafe { KillTimer(hwnd, DRAG_TIMER) };
            }
            WM_TIMER if wparam == DRAG_TIMER => {
                // Request a normal winit paint instead of starting a nested Slint event loop.
                // SAFETY: `hwnd` is live on the UI thread; invalidates internal paint only.
                let _ = unsafe {
                    ::windows::Win32::Graphics::Gdi::RedrawWindow(
                        Some(::windows::Win32::Foundation::HWND(hwnd)),
                        None,
                        None,
                        ::windows::Win32::Graphics::Gdi::RDW_INTERNALPAINT,
                    )
                };
                return 0;
            }
            WM_NCDESTROY => {
                SUBCLASSED_HWND.with(|slot| {
                    if slot.get() == hwnd as usize {
                        slot.set(0);
                    }
                });
                // SAFETY: `hwnd` is being destroyed on the UI thread; release timer and subclass.
                unsafe {
                    KillTimer(hwnd, DRAG_TIMER);
                    RemoveWindowSubclass(hwnd, Some(drag_proc), DRAG_TIMER);
                }
            }
            _ => {}
        }
        // SAFETY: forwards all remaining messages down the subclass chain.
        unsafe { DefSubclassProc(hwnd, message, wparam, lparam) }
    }
}
