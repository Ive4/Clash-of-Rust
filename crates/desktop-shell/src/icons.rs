//! Shared artwork for the sidebar, native window, and tray.

use std::time::{Duration, Instant};

pub const SIZE: u32 = 128;
pub const MACOS_TRAY_SIZE: u32 = 44;
pub const MACOS_TRAY_FRAMES: usize = 8;

const APP: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/app.rgba"
));
const SYSTEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/system.rgba"
));
const TUN: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/tun.rgba"
));
const MACOS_TRAY_ALPHA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/icons/macos-tray-frames.bin"
));

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    App,
    SystemProxy,
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Idle = 0,
    Starting = 1,
    Proxy = 2,
    Tun = 3,
    Guard = 4,
    Error = 5,
}

pub fn pixels(kind: Kind) -> &'static [u8] {
    match kind {
        Kind::App => APP,
        Kind::SystemProxy => SYSTEM,
        Kind::Tun => TUN,
    }
}

pub fn tray_kind(system_proxy: bool, tun: bool) -> Kind {
    if tun {
        Kind::Tun
    } else if system_proxy {
        Kind::SystemProxy
    } else {
        Kind::App
    }
}

pub fn status_from_state(
    running: bool,
    starting: bool,
    reloading: bool,
    system_proxy: bool,
    tun: bool,
    pac: bool,
    protected: bool,
    error: bool,
) -> Status {
    if starting || reloading {
        Status::Starting
    } else if error {
        Status::Error
    } else if protected {
        Status::Guard
    } else if !running {
        Status::Idle
    } else if tun {
        Status::Tun
    } else {
        let _ = (system_proxy, pac);
        Status::Proxy
    }
}

pub fn macos_frame_interval(status: Status) -> Duration {
    match status {
        Status::Idle => Duration::from_millis(420),
        Status::Starting => Duration::from_millis(160),
        Status::Proxy => Duration::from_millis(240),
        Status::Tun => Duration::from_millis(180),
        Status::Guard => Duration::from_millis(260),
        Status::Error => Duration::from_millis(200),
    }
}

pub fn macos_frame_rgba(status: Status, frame: usize) -> Vec<u8> {
    let stride = (MACOS_TRAY_SIZE as usize) * (MACOS_TRAY_SIZE as usize);
    let slot = (status as usize) * MACOS_TRAY_FRAMES + (frame % MACOS_TRAY_FRAMES);
    let offset = slot * stride;
    let alpha = &MACOS_TRAY_ALPHA[offset..offset + stride];
    let mut rgba = Vec::with_capacity(stride * 4);
    for &a in alpha {
        rgba.extend_from_slice(&[0, 0, 0, a]);
    }
    rgba
}

pub struct MacTrayAnimator {
    status: Status,
    frame: usize,
    last_step: Instant,
}

impl MacTrayAnimator {
    pub fn new(status: Status, now: Instant) -> Self {
        Self {
            status,
            frame: 0,
            last_step: now,
        }
    }

    pub fn sync(&mut self, status: Status, now: Instant) -> Option<(Status, usize)> {
        if self.status != status {
            self.status = status;
            self.frame = 0;
            self.last_step = now;
            Some((self.status, self.frame))
        } else {
            None
        }
    }

    pub fn poll(&mut self, now: Instant) -> Option<(Status, usize)> {
        if now.duration_since(self.last_step) >= macos_frame_interval(self.status) {
            self.frame = (self.frame + 1) % MACOS_TRAY_FRAMES;
            self.last_step = now;
            Some((self.status, self.frame))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn macos_tray_frames_cover_all_six_states_with_distinct_animation_frames() {
        let stride = (MACOS_TRAY_SIZE as usize) * (MACOS_TRAY_SIZE as usize);
        assert_eq!(MACOS_TRAY_ALPHA.len(), 6 * MACOS_TRAY_FRAMES * stride);
        for status in [
            Status::Idle,
            Status::Starting,
            Status::Proxy,
            Status::Tun,
            Status::Guard,
            Status::Error,
        ] {
            let mut distinct = HashSet::new();
            for frame in 0..MACOS_TRAY_FRAMES {
                let rgba = macos_frame_rgba(status, frame);
                assert_eq!(rgba.len(), stride * 4);
                assert!(rgba.iter().skip(3).step_by(4).any(|&a| a > 0));
                distinct.insert(rgba);
            }
            assert!(
                distinct.len() > 1,
                "status {status:?} must have distinct animation frames"
            );
        }
    }

    #[test]
    fn status_priority_and_animator_stepping() {
        assert_eq!(
            status_from_state(false, false, false, false, false, false, false, false),
            Status::Idle
        );
        assert_eq!(
            status_from_state(false, true, false, false, false, false, true, true),
            Status::Starting
        );
        assert_eq!(
            status_from_state(true, false, true, false, true, false, false, false),
            Status::Starting
        );
        assert_eq!(
            status_from_state(true, false, false, false, true, false, true, true),
            Status::Error
        );
        assert_eq!(
            status_from_state(true, false, false, false, true, false, true, false),
            Status::Guard
        );
        assert_eq!(
            status_from_state(true, false, false, false, true, false, false, false),
            Status::Tun
        );
        assert_eq!(
            status_from_state(true, false, false, true, false, false, false, false),
            Status::Proxy
        );

        let t0 = Instant::now();
        let mut animator = MacTrayAnimator::new(Status::Idle, t0);
        assert_eq!(animator.poll(t0 + Duration::from_millis(100)), None);
        assert_eq!(
            animator.poll(t0 + macos_frame_interval(Status::Idle)),
            Some((Status::Idle, 1))
        );
        assert_eq!(
            animator.sync(Status::Tun, t0 + Duration::from_millis(500)),
            Some((Status::Tun, 0))
        );
        assert_eq!(
            animator.sync(Status::Tun, t0 + Duration::from_millis(550)),
            None
        );
    }
}
