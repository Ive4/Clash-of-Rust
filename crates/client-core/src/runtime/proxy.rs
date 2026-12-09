use anyhow::Result;

pub use crate::model::{ProxyMode, ProxySelection};

/// Native proxy operations. Shared transition logic handles ordering and rollback.
#[allow(async_fn_in_trait)]
pub trait Backend {
    async fn tun_enabled(&self) -> Result<bool>;
    fn system_mode(&self) -> Result<ProxyMode>;
    async fn set_tun(&self, enabled: bool) -> Result<()>;
    async fn restore_tun(&self) -> Result<()> {
        self.set_tun(true).await
    }
    async fn set_system_mode(&self, mode: ProxyMode) -> Result<()>;
}

async fn apply_selection(
    backend: &impl Backend,
    selection: ProxySelection,
    reassert: bool,
) -> Result<()> {
    let selection = selection.normalized();
    let tun = backend.tun_enabled().await?;
    if !selection.tun && tun {
        backend.set_tun(false).await?;
    }
    let target_system = selection.system_mode();
    let current_system = backend.system_mode()?;
    if target_system.uses_system_proxy() {
        if (reassert && target_system == ProxyMode::Pac) || current_system != target_system {
            backend.set_system_mode(target_system).await?;
        }
    } else if (reassert && selection.is_off()) || current_system != ProxyMode::Off {
        backend.set_system_mode(ProxyMode::Off).await?;
    }
    if selection.tun && !tun {
        if reassert {
            backend.restore_tun().await?;
        } else {
            backend.set_tun(true).await?;
        }
    }
    Ok(())
}

pub async fn current_selection(backend: &impl Backend) -> Result<ProxySelection> {
    let tun = backend.tun_enabled().await?;
    let system = backend.system_mode()?;
    Ok(ProxySelection {
        system_proxy: system == ProxyMode::System,
        tun,
        pac: system == ProxyMode::Pac,
    }
    .normalized())
}

pub async fn current(backend: &impl Backend) -> Result<ProxyMode> {
    Ok(current_selection(backend).await?.legacy_mode())
}

/// Restore the previous network mode after a failed mutation or settings commit.
pub async fn restore(backend: &impl Backend, previous: ProxyMode) -> Result<()> {
    apply_selection(backend, ProxySelection::from_legacy(previous), true).await
}

/// Restore the previous proxy combination after a failed mutation or settings commit.
pub async fn restore_selection(backend: &impl Backend, previous: ProxySelection) -> Result<()> {
    apply_selection(backend, previous, true).await
}

async fn apply_selection_with_rollback(
    backend: &impl Backend,
    selection: ProxySelection,
    reassert: bool,
) -> Result<()> {
    let previous = current_selection(backend).await?;
    if let Err(error) = apply_selection(backend, selection, reassert).await {
        return match restore_selection(backend, previous).await {
            Ok(()) => Err(error.context("代理模式切换失败，已恢复原模式")),
            Err(rollback) => {
                Err(error.context(format!("代理模式切换失败，恢复原模式也失败：{rollback:#}")))
            }
        };
    }
    Ok(())
}

pub async fn select_selection(backend: &impl Backend, selection: ProxySelection) -> Result<()> {
    apply_selection_with_rollback(backend, selection, false).await
}

pub async fn select(backend: &impl Backend, mode: ProxyMode) -> Result<()> {
    apply_selection_with_rollback(backend, ProxySelection::from_legacy(mode), true).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake(Mutex<(bool, ProxyMode, bool, bool, Vec<&'static str>)>);
    impl Fake {
        fn exclusive(tun: bool, system: ProxyMode, fail_tun: bool) -> Self {
            Self(Mutex::new((tun, system, fail_tun, false, Vec::new())))
        }

        fn combined(tun: bool, system: ProxyMode, fail_tun: bool) -> Self {
            Self(Mutex::new((tun, system, fail_tun, true, Vec::new())))
        }
    }

    impl Backend for Fake {
        async fn tun_enabled(&self) -> Result<bool> {
            Ok(self.0.lock().unwrap().0)
        }
        fn system_mode(&self) -> Result<ProxyMode> {
            Ok(self.0.lock().unwrap().1)
        }
        async fn set_tun(&self, enabled: bool) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            assert!(
                state.3 || !enabled || state.1 == ProxyMode::Off,
                "TUN must never overlap system proxy in legacy single-mode switches"
            );
            state.0 = enabled;
            state.4.push(if enabled { "tun on" } else { "tun off" });
            if enabled && state.2 {
                state.2 = false;
                anyhow::bail!("simulated controller failure after applying TUN");
            }
            Ok(())
        }
        async fn set_system_mode(&self, mode: ProxyMode) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            assert!(
                state.3 || mode == ProxyMode::Off || !state.0,
                "System proxy must never overlap TUN in legacy single-mode switches"
            );
            state.1 = mode;
            state.4.push(match mode {
                ProxyMode::Off => "system off",
                ProxyMode::System => "system on",
                ProxyMode::Pac => "pac on",
                ProxyMode::Tun => panic!("invalid system proxy mode"),
            });
            Ok(())
        }
    }

    #[tokio::test]
    async fn switches_both_ways_and_off_without_overlap() {
        let backend = Fake::exclusive(false, ProxyMode::System, false);
        select(&backend, ProxyMode::Pac).await.unwrap();
        assert_eq!(current(&backend).await.unwrap(), ProxyMode::Pac);
        select(&backend, ProxyMode::Pac).await.unwrap();
        select(&backend, ProxyMode::Tun).await.unwrap();
        select(&backend, ProxyMode::System).await.unwrap();
        select(&backend, ProxyMode::Off).await.unwrap();
        let state = backend.0.lock().unwrap();
        assert_eq!((state.0, state.1), (false, ProxyMode::Off));
        assert_eq!(
            state.4,
            [
                "pac on",
                "pac on",
                "system off",
                "tun on",
                "tun off",
                "system on",
                "system off"
            ]
        );
    }

    #[tokio::test]
    async fn pac_reselection_runs_the_idempotent_native_transition_again() {
        let backend = Fake::exclusive(false, ProxyMode::Pac, false);
        select(&backend, ProxyMode::Pac).await.unwrap();
        assert_eq!(backend.0.lock().unwrap().4, ["pac on"]);
    }

    #[tokio::test]
    async fn failed_tun_switch_rolls_back_even_after_partial_success() {
        for (mode, event) in [(ProxyMode::System, "system on"), (ProxyMode::Pac, "pac on")] {
            let backend = Fake::exclusive(false, mode, true);
            assert!(select(&backend, ProxyMode::Tun).await.is_err());
            let state = backend.0.lock().unwrap();
            assert_eq!((state.0, state.1), (false, mode));
            assert_eq!(state.4, ["system off", "tun on", "tun off", event]);
        }
    }

    #[tokio::test]
    async fn independent_selection_allows_tun_with_system_or_pac_and_disables_each_cleanly() {
        let backend = Fake::combined(false, ProxyMode::Off, false);
        let state = ProxySelection::off().with_system_proxy(true);
        select_selection(&backend, state).await.unwrap();
        let combined = state.with_tun(true);
        select_selection(&backend, combined).await.unwrap();
        assert_eq!(current_selection(&backend).await.unwrap(), combined);

        let tun_pac = combined.with_pac(true);
        select_selection(&backend, tun_pac).await.unwrap();
        assert_eq!(current_selection(&backend).await.unwrap(), tun_pac);

        let pac_only = tun_pac.with_tun(false);
        select_selection(&backend, pac_only).await.unwrap();
        assert_eq!(current_selection(&backend).await.unwrap(), pac_only);

        select_selection(&backend, ProxySelection::off())
            .await
            .unwrap();
        let state = backend.0.lock().unwrap();
        assert_eq!((state.0, state.1), (false, ProxyMode::Off));
        assert_eq!(
            state.4,
            ["system on", "tun on", "pac on", "tun off", "system off"]
        );
    }

    struct FailingSystem(Fake);
    impl Backend for FailingSystem {
        async fn tun_enabled(&self) -> Result<bool> {
            self.0.tun_enabled().await
        }
        fn system_mode(&self) -> Result<ProxyMode> {
            self.0.system_mode()
        }
        async fn set_tun(&self, enabled: bool) -> Result<()> {
            self.0.set_tun(enabled).await
        }
        async fn set_system_mode(&self, mode: ProxyMode) -> Result<()> {
            self.0.set_system_mode(mode).await?;
            if mode.uses_system_proxy() {
                let mut state = self.0.0.lock().unwrap();
                if state.2 {
                    state.2 = false;
                    anyhow::bail!("simulated OS proxy failure after partial application");
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn failed_system_switch_restores_tun_without_overlap() {
        for (mode, event) in [(ProxyMode::System, "system on"), (ProxyMode::Pac, "pac on")] {
            let backend = FailingSystem(Fake::exclusive(true, ProxyMode::Off, true));
            assert!(select(&backend, mode).await.is_err());
            let state = backend.0.0.lock().unwrap();
            assert_eq!((state.0, state.1), (true, ProxyMode::Off));
            assert_eq!(state.4, ["tun off", event, "system off", "tun on"]);
        }
    }

    #[tokio::test]
    async fn failed_combined_switch_rolls_back_while_preserving_active_layers() {
        let backend = FailingSystem(Fake::combined(true, ProxyMode::System, true));
        assert!(
            select_selection(
                &backend,
                ProxySelection {
                    system_proxy: false,
                    tun: true,
                    pac: true,
                }
            )
            .await
            .is_err()
        );
        let state = backend.0.0.lock().unwrap();
        assert_eq!((state.0, state.1), (true, ProxyMode::System));
        assert_eq!(state.4, ["pac on", "system on"]);
    }

    struct RestoringTun(Fake);
    impl Backend for RestoringTun {
        async fn tun_enabled(&self) -> Result<bool> {
            self.0.tun_enabled().await
        }
        fn system_mode(&self) -> Result<ProxyMode> {
            self.0.system_mode()
        }
        async fn set_tun(&self, enabled: bool) -> Result<()> {
            self.0.set_tun(enabled).await
        }
        async fn restore_tun(&self) -> Result<()> {
            self.0.0.lock().unwrap().4.push("restore tun");
            self.0.set_tun(true).await
        }
        async fn set_system_mode(&self, mode: ProxyMode) -> Result<()> {
            self.0.set_system_mode(mode).await
        }
    }

    #[tokio::test]
    async fn restore_uses_restore_tun_without_overlapping_system_proxy() {
        let backend = RestoringTun(Fake::exclusive(false, ProxyMode::Pac, false));
        restore(&backend, ProxyMode::Tun).await.unwrap();
        let state = backend.0.0.lock().unwrap();
        assert_eq!((state.0, state.1), (true, ProxyMode::Off));
        assert_eq!(state.4, ["system off", "restore tun", "tun on"]);
    }
}
