use anyhow::Result;

pub use crate::model::ProxyMode;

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

async fn apply(backend: &impl Backend, mode: ProxyMode, restoring: bool) -> Result<()> {
    let tun = backend.tun_enabled().await?;
    if mode != ProxyMode::Tun && tun {
        backend.set_tun(false).await?;
    }
    if mode.uses_system_proxy() {
        if mode == ProxyMode::Pac || backend.system_mode()? != mode {
            backend.set_system_mode(mode).await?;
        }
    } else {
        backend.set_system_mode(ProxyMode::Off).await?;
        if mode == ProxyMode::Tun && !tun {
            if restoring {
                backend.restore_tun().await?;
            } else {
                backend.set_tun(true).await?;
            }
        }
    }
    Ok(())
}

pub async fn current(backend: &impl Backend) -> Result<ProxyMode> {
    Ok(if backend.tun_enabled().await? {
        ProxyMode::Tun
    } else {
        backend.system_mode()?
    })
}

/// Restore the previous network mode after a failed mutation or settings commit.
pub async fn restore(backend: &impl Backend, previous: ProxyMode) -> Result<()> {
    apply(backend, previous, true).await
}

pub async fn select(backend: &impl Backend, mode: ProxyMode) -> Result<()> {
    let previous = current(backend).await?;
    if let Err(error) = apply(backend, mode, false).await {
        return match restore(backend, previous).await {
            Ok(()) => Err(error.context("代理模式切换失败，已恢复原模式")),
            Err(rollback) => {
                Err(error.context(format!("代理模式切换失败，恢复原模式也失败：{rollback:#}")))
            }
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake(Mutex<(bool, ProxyMode, bool, Vec<&'static str>)>);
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
                !enabled || state.1 == ProxyMode::Off,
                "TUN must never overlap system proxy"
            );
            state.0 = enabled;
            state.3.push(if enabled { "tun on" } else { "tun off" });
            if enabled && state.2 {
                state.2 = false;
                anyhow::bail!("simulated controller failure after applying TUN");
            }
            Ok(())
        }
        async fn set_system_mode(&self, mode: ProxyMode) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            assert!(
                mode == ProxyMode::Off || !state.0,
                "System proxy must never overlap TUN"
            );
            state.1 = mode;
            state.3.push(match mode {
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
        let backend = Fake(Mutex::new((false, ProxyMode::System, false, Vec::new())));
        select(&backend, ProxyMode::Pac).await.unwrap();
        assert_eq!(current(&backend).await.unwrap(), ProxyMode::Pac);
        select(&backend, ProxyMode::Pac).await.unwrap();
        select(&backend, ProxyMode::Tun).await.unwrap();
        select(&backend, ProxyMode::System).await.unwrap();
        select(&backend, ProxyMode::Off).await.unwrap();
        let state = backend.0.lock().unwrap();
        assert_eq!((state.0, state.1), (false, ProxyMode::Off));
        assert_eq!(
            state.3,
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
        let backend = Fake(Mutex::new((false, ProxyMode::Pac, false, Vec::new())));
        select(&backend, ProxyMode::Pac).await.unwrap();
        assert_eq!(backend.0.lock().unwrap().3, ["pac on"]);
    }

    #[tokio::test]
    async fn failed_tun_switch_rolls_back_even_after_partial_success() {
        for (mode, event) in [(ProxyMode::System, "system on"), (ProxyMode::Pac, "pac on")] {
            let backend = Fake(Mutex::new((false, mode, true, Vec::new())));
            assert!(select(&backend, ProxyMode::Tun).await.is_err());
            let state = backend.0.lock().unwrap();
            assert_eq!((state.0, state.1), (false, mode));
            assert_eq!(state.3, ["system off", "tun on", "tun off", event]);
        }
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
            let backend = FailingSystem(Fake(Mutex::new((true, ProxyMode::Off, true, Vec::new()))));
            assert!(select(&backend, mode).await.is_err());
            let state = backend.0.0.lock().unwrap();
            assert_eq!((state.0, state.1), (true, ProxyMode::Off));
            assert_eq!(state.3, ["tun off", event, "system off", "tun on"]);
        }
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
            self.0.0.lock().unwrap().3.push("restore tun");
            self.0.set_tun(true).await
        }
        async fn set_system_mode(&self, mode: ProxyMode) -> Result<()> {
            self.0.set_system_mode(mode).await
        }
    }

    #[tokio::test]
    async fn restore_uses_restore_tun_without_overlapping_system_proxy() {
        let backend = RestoringTun(Fake(Mutex::new((false, ProxyMode::Pac, false, Vec::new()))));
        restore(&backend, ProxyMode::Tun).await.unwrap();
        let state = backend.0.0.lock().unwrap();
        assert_eq!((state.0, state.1), (true, ProxyMode::Off));
        assert_eq!(state.3, ["system off", "restore tun", "tun on"]);
    }
}
