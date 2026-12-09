#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    #[default]
    Off,
    System,
    Tun,
    Pac,
}

impl ProxyMode {
    pub fn uses_system_proxy(self) -> bool {
        matches!(self, Self::System | Self::Pac)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ProxySelection {
    pub system_proxy: bool,
    pub tun: bool,
    pub pac: bool,
}

impl ProxySelection {
    pub const fn off() -> Self {
        Self {
            system_proxy: false,
            tun: false,
            pac: false,
        }
    }

    pub const fn from_legacy(mode: ProxyMode) -> Self {
        match mode {
            ProxyMode::Off => Self::off(),
            ProxyMode::System => Self {
                system_proxy: true,
                tun: false,
                pac: false,
            },
            ProxyMode::Tun => Self {
                system_proxy: false,
                tun: true,
                pac: false,
            },
            ProxyMode::Pac => Self {
                system_proxy: false,
                tun: false,
                pac: true,
            },
        }
    }

    /// System proxy and PAC share the OS proxy setting; prefer PAC if both bits are set.
    pub const fn normalized(self) -> Self {
        Self {
            system_proxy: self.system_proxy && !self.pac,
            tun: self.tun,
            pac: self.pac,
        }
    }

    pub const fn is_off(self) -> bool {
        !self.system_proxy && !self.tun && !self.pac
    }

    pub const fn uses_system_proxy(self) -> bool {
        self.system_proxy || self.pac
    }

    pub const fn system_mode(self) -> ProxyMode {
        if self.pac {
            ProxyMode::Pac
        } else if self.system_proxy {
            ProxyMode::System
        } else {
            ProxyMode::Off
        }
    }

    pub const fn legacy_mode(self) -> ProxyMode {
        let normalized = self.normalized();
        if normalized.tun {
            ProxyMode::Tun
        } else {
            normalized.system_mode()
        }
    }

    pub const fn is_combined(self) -> bool {
        let normalized = self.normalized();
        normalized.tun && normalized.uses_system_proxy()
    }

    pub const fn with_system_proxy(self, enabled: bool) -> Self {
        Self {
            system_proxy: enabled,
            tun: self.tun,
            pac: if enabled { false } else { self.pac },
        }
    }

    pub const fn with_tun(self, enabled: bool) -> Self {
        Self {
            system_proxy: self.system_proxy,
            tun: enabled,
            pac: self.pac,
        }
        .normalized()
    }

    pub const fn with_pac(self, enabled: bool) -> Self {
        Self {
            system_proxy: if enabled { false } else { self.system_proxy },
            tun: self.tun,
            pac: enabled,
        }
    }

    pub const fn toggle_system_proxy(self) -> Self {
        let normalized = self.normalized();
        normalized.with_system_proxy(!normalized.system_proxy)
    }

    pub const fn toggle_tun(self) -> Self {
        let normalized = self.normalized();
        normalized.with_tun(!normalized.tun)
    }

    pub const fn toggle_pac(self) -> Self {
        let normalized = self.normalized();
        normalized.with_pac(!normalized.pac)
    }
}

pub fn contains_query(value: &str, lower_query: &str) -> bool {
    if lower_query.is_empty() {
        return true;
    }
    if value.is_ascii() && lower_query.is_ascii() {
        value
            .as_bytes()
            .windows(lower_query.len())
            .any(|part| part.eq_ignore_ascii_case(lower_query.as_bytes()))
    } else {
        value.to_lowercase().contains(lower_query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_selection_toggles_tun_independently_and_keeps_system_and_pac_exclusive() {
        let state = ProxySelection::off().toggle_system_proxy();
        assert_eq!(state, ProxySelection::from_legacy(ProxyMode::System));
        assert!(!state.is_combined());

        let combined = state.toggle_tun();
        assert!(combined.system_proxy && combined.tun && !combined.pac);
        assert!(combined.is_combined());
        assert_eq!(combined.legacy_mode(), ProxyMode::Tun);
        assert_eq!(combined.system_mode(), ProxyMode::System);

        let tun_and_pac = combined.toggle_pac();
        assert!(!tun_and_pac.system_proxy && tun_and_pac.tun && tun_and_pac.pac);
        assert!(tun_and_pac.is_combined());
        assert_eq!(tun_and_pac.legacy_mode(), ProxyMode::Tun);
        assert_eq!(tun_and_pac.system_mode(), ProxyMode::Pac);

        let pac_only = tun_and_pac.toggle_tun();
        assert_eq!(pac_only, ProxySelection::from_legacy(ProxyMode::Pac));
        assert!(!pac_only.is_combined());

        let off = pac_only.toggle_pac();
        assert!(off.is_off());
        assert_eq!(off.legacy_mode(), ProxyMode::Off);
    }

    #[test]
    fn proxy_selection_normalizes_conflicting_os_proxy_bits() {
        let raw = ProxySelection {
            system_proxy: true,
            tun: true,
            pac: true,
        };
        let normalized = raw.normalized();
        assert!(!normalized.system_proxy && normalized.tun && normalized.pac);
    }
}
