use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct ApplicationRoute {
    pub package: String,
    pub target: String,
    #[serde(default)]
    pub reject_missing: bool,
    #[serde(default)]
    pub missing_target: bool,
    #[serde(skip)]
    pub disable_udp: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetStatus {
    Available,
    Missing,
    NoUdp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApplicationDecision {
    Match,
    FollowRules,
    RejectMissing,
    RejectUdp,
}

impl ApplicationRoute {
    pub(crate) fn same_policy(&self, other: &Self) -> bool {
        self.target == other.target
            && self.reject_missing == other.reject_missing
            && self.missing_target == other.missing_target
            && self.disable_udp == other.disable_udp
    }

    pub(crate) fn decision(&self, status: TargetStatus, udp: bool) -> ApplicationDecision {
        if !self.missing_target && matches!(self.target.as_str(), "DIRECT" | "REJECT" | "PASS") {
            return ApplicationDecision::Match;
        }
        if self.missing_target || self.target.is_empty() || status == TargetStatus::Missing {
            return if self.reject_missing {
                ApplicationDecision::RejectMissing
            } else {
                ApplicationDecision::FollowRules
            };
        }
        if udp && (self.disable_udp || status == TargetStatus::NoUdp) {
            return ApplicationDecision::RejectUdp;
        }
        ApplicationDecision::Match
    }
}

#[cfg(test)]
mod tests {
    use super::{ApplicationDecision, ApplicationRoute, TargetStatus};

    #[test]
    fn unavailable_targets_and_unsupported_udp_have_distinct_policies() {
        let mut route = ApplicationRoute {
            package: "org.example.app".into(),
            target: "provider-node".into(),
            reject_missing: false,
            missing_target: false,
            disable_udp: false,
        };
        assert_eq!(
            route.decision(TargetStatus::Missing, false),
            ApplicationDecision::FollowRules
        );
        assert_eq!(
            route.decision(TargetStatus::NoUdp, true),
            ApplicationDecision::RejectUdp
        );
        assert_eq!(
            route.decision(TargetStatus::NoUdp, false),
            ApplicationDecision::Match
        );
        route.reject_missing = true;
        assert_eq!(
            route.decision(TargetStatus::Missing, true),
            ApplicationDecision::RejectMissing
        );

        let mut shared_uid = ApplicationRoute {
            package: "org.example.shared".into(),
            target: route.target.clone(),
            reject_missing: true,
            missing_target: false,
            disable_udp: false,
        };
        assert_ne!(route.package, shared_uid.package);
        assert!(route.same_policy(&shared_uid));
        shared_uid.disable_udp = true;
        assert!(!route.same_policy(&shared_uid));
        assert_eq!(
            shared_uid.decision(TargetStatus::Available, true),
            ApplicationDecision::RejectUdp
        );
    }

    #[test]
    fn built_in_target_and_a_missing_target_reject_stay_distinct() {
        let mut route = ApplicationRoute {
            package: "org.example.app".into(),
            target: "REJECT".into(),
            reject_missing: true,
            missing_target: false,
            disable_udp: true,
        };
        assert_eq!(
            route.decision(TargetStatus::Missing, true),
            ApplicationDecision::Match
        );
        route.missing_target = true;
        assert_eq!(
            route.decision(TargetStatus::Missing, true),
            ApplicationDecision::RejectMissing
        );
    }
}
