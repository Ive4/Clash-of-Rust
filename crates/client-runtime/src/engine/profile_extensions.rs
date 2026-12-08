use super::Engine;
use anyhow::Result;
use clash_client_core::config::profile_extensions::{ScriptApproval, ScriptDraft};

impl Engine {
    pub fn save_script_draft(&mut self, draft: ScriptDraft) -> Result<()> {
        self.store.save_script_draft(&draft)
    }

    pub fn read_approved_script(&self, approval: &ScriptApproval) -> Result<String> {
        self.store.read_approved_script(approval)
    }
}
#[cfg(test)]
mod tests {
    use super::super::test_support;
    use crate::config::Store;
    use clash_client_core::config::profile_extensions::{ScriptApproval, ScriptDraft};
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    fn draft(id: Uuid, source: &str) -> ScriptDraft {
        ScriptDraft {
            id,
            source: source.into(),
            origin: Some("https://example.test/routing.js".parse().unwrap()),
            content_sha256: clash_client_core::file_hash::hex(Sha256::digest(source.as_bytes())),
        }
    }

    #[test]
    fn script_update_requires_approval_for_the_new_digest() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().into()).unwrap();
        let mut engine = test_support::fixture(store.clone());
        let id = Uuid::new_v4();
        let first = draft(id, "function main(c){return c;}");
        let next = draft(id, "function main(c){c.rules=[];return c;}");
        let first_approval = ScriptApproval {
            script_id: id,
            content_sha256: first.content_sha256.clone(),
        };
        let next_approval = ScriptApproval {
            script_id: id,
            content_sha256: next.content_sha256.clone(),
        };

        engine.save_script_draft(first.clone()).unwrap();
        assert_eq!(
            engine.read_approved_script(&first_approval).unwrap(),
            first.source
        );
        assert!(engine.read_approved_script(&next_approval).is_err());
        engine.save_script_draft(next.clone()).unwrap();
        engine.save_script_draft(first.clone()).unwrap();
        let mut impostor = first.clone();
        impostor.source = next.source.clone();
        assert!(engine.save_script_draft(impostor).is_err());
        assert!(
            engine
                .read_approved_script(&ScriptApproval {
                    script_id: Uuid::new_v4(),
                    content_sha256: first.content_sha256.clone(),
                })
                .is_err()
        );
        assert!(
            engine
                .read_approved_script(&ScriptApproval {
                    script_id: id,
                    content_sha256: "../../settings.json".into(),
                })
                .is_err()
        );

        let reopened = test_support::fixture(store);
        assert_eq!(
            reopened.read_approved_script(&first_approval).unwrap(),
            first.source
        );
        assert_eq!(
            reopened.read_approved_script(&next_approval).unwrap(),
            next.source
        );
    }

    #[test]
    fn a_corrupt_script_snapshot_is_never_used_for_an_approval() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().into()).unwrap();
        let mut engine = test_support::fixture(store.clone());
        let first = draft(Uuid::new_v4(), "function main(c){return c;}");
        let approval = ScriptApproval {
            script_id: first.id,
            content_sha256: first.content_sha256.clone(),
        };
        engine.save_script_draft(first.clone()).unwrap();
        let path = store.root.join("profile-scripts").join(format!(
            "{}-{}.json",
            approval.script_id, approval.content_sha256
        ));
        let mut tampered = first.clone();
        tampered.source = "function main(){return {};}".into();
        std::fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(engine.read_approved_script(&approval).is_err());
        assert!(engine.save_script_draft(first).is_err());
        assert_eq!(
            std::fs::read(path).unwrap(),
            serde_json::to_vec(&tampered).unwrap()
        );
    }
}
