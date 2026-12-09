use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

const LIMIT: usize = 64;
const CALLBACK_BUDGET: Duration = Duration::from_millis(400);

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct OwnerRequest {
    id: u32,
    protocol: String,
    local: String,
    remote: String,
}

#[derive(Deserialize)]
pub(crate) struct OwnerAnswer {
    #[serde(flatten)]
    request: OwnerRequest,
    uid: Option<i32>,
    bundle: Option<String>,
}

#[derive(Default)]
pub(crate) struct OwnerRequests {
    pending: HashMap<u32, (OwnerRequest, Instant)>,
}

impl OwnerRequests {
    pub(crate) fn accept(
        &mut self,
        requests: Vec<OwnerRequest>,
        now: Instant,
    ) -> Vec<OwnerRequest> {
        self.pending.retain(|_, (_, deadline)| now < *deadline);
        let mut accepted = Vec::new();
        for request in requests {
            if self.pending.len() >= LIMIT {
                break;
            }
            if request.protocol == "tcp" && !self.pending.contains_key(&request.id) {
                self.pending
                    .insert(request.id, (request.clone(), now + CALLBACK_BUDGET));
                accepted.push(request);
            }
        }
        accepted
    }

    pub(crate) fn resolve(
        &mut self,
        answer: OwnerAnswer,
        policies: &BTreeMap<String, String>,
        now: Instant,
    ) -> Option<(u32, i32, String)> {
        let id = answer.request.id;
        let (request, deadline) = self.pending.get(&id)?;
        if request != &answer.request || now >= *deadline {
            return None;
        }
        self.pending.remove(&id);
        let owner = answer
            .uid
            .zip(answer.bundle)
            .filter(|(uid, bundle)| *uid >= 0 && policies.contains_key(bundle));
        let (uid, bundle) = owner.unwrap_or_else(|| (-1, String::new()));
        Some((id, uid, bundle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn harmony_owner_rejects_stale_identity() {
        let now = Instant::now();
        let captured =
            json!({"id": 1, "protocol":"tcp", "local":"[fd00::1]:43892", "remote":"[fd00::2]:443"});
        let mut prior = OwnerRequests::default();
        let mut current = OwnerRequests::default();
        assert_eq!(
            prior
                .accept(vec![serde_json::from_value(captured.clone()).unwrap()], now)
                .len(),
            1
        );
        let policies = BTreeMap::from([("test.app".into(), "DIRECT".into())]);
        let reply = || {
            let mut answer = captured.clone();
            answer["uid"] = 42.into();
            answer["bundle"] = "test.app".into();
            serde_json::from_value(answer).unwrap()
        };
        assert!(current.resolve(reply(), &policies, now).is_none());
        let mut changed = reply();
        changed.request.remote = "[fd00::3]:443".into();
        assert!(prior.resolve(changed, &policies, now).is_none());
        assert!(
            prior
                .resolve(reply(), &policies, now + CALLBACK_BUDGET)
                .is_none()
        );
        assert_eq!(
            prior.resolve(reply(), &policies, now).unwrap(),
            (1, 42, "test.app".into())
        );
        assert!(prior.resolve(reply(), &policies, now).is_none());
    }
}
