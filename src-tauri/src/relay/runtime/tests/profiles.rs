//! Independent SQLite databases and the real desktop naming code over
//! one fake OS keychain. Never touch the machine's credentials.

use super::*;
use crate::relay::identity::desktop::{DesktopBackend, Keychain};
use std::path::Path;

// Windows uses the whole account.service string as its credential target.
impl Keychain for Arc<MemorySecrets> {
    fn get(&self, service: &str, account: &str) -> Result<Option<String>, String> {
        assert_ne!(service, "codeg", "never read shared credentials");
        self.as_ref().get(&format!("{account}.{service}"))
    }

    fn set(&self, service: &str, account: &str, value: &str) -> Result<(), String> {
        assert_ne!(service, "codeg");
        self.as_ref().set(&format!("{account}.{service}"), value)
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), String> {
        assert_ne!(service, "codeg");
        self.as_ref().delete(&format!("{account}.{service}"))
    }
}

async fn boot(
    db: DatabaseConnection,
    keychain: &Arc<MemorySecrets>,
    dir: &Path,
    version: &str,
) -> Harness {
    let backend = DesktopBackend::new(keychain.clone(), "app.whcodeg", dir, "codeg.db");
    harness_on(db, PATIENT, test_regions(), Arc::new(backend), version).await
}

#[tokio::test]
async fn same_endpoint_id_is_independent_across_profiles_restarts_and_upgrades() {
    let keychain = Arc::new(MemorySecrets::default());
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let db_a = fresh_in_memory_db().await.conn;
    let db_b = fresh_in_memory_db().await.conn;
    let a = boot(db_a.clone(), &keychain, dir_a.path(), "1.0.0-wh01").await;
    let b = boot(db_b.clone(), &keychain, dir_b.path(), "1.0.0-wh01").await;
    let ka = AccessKey::generate();
    let kb = AccessKey::generate();
    let la = ka.relay_link("https://a.example");
    let lb = kb.relay_link("https://b.example");
    let (first, second) = tokio::join!(a.runtime.add_own(&la, None), b.runtime.add_own(&lb, None));
    assert_eq!(first.unwrap().id, "own-1");
    assert_eq!(second.unwrap().id, "own-1");
    let ids = (a.host_id(), b.host_id());
    assert_ne!(ids.0, ids.1);
    let va = a.identity.vapid_key().await.unwrap();
    let vb = b.identity.vapid_key().await.unwrap();
    assert_ne!(va.public_key(), vb.public_key());
    for (app, db) in [("app.other", "codeg.db"), ("app.whcodeg", "codeg-dev.db")] {
        let backend = DesktopBackend::new(keychain.clone(), app, dir_a.path(), db);
        for name in ["relay-identity", "relay-key:1", "relay-vapid"] {
            assert_eq!(backend.get(name).unwrap(), None);
        }
    }
    for (h, key) in [(&a, &ka), (&b, &kb)] {
        let endpoints = relay_service::list_relay_endpoints(&h.db).await.unwrap();
        assert!(!format!("{endpoints:?}").contains(key.as_str()));
        assert!(!serde_json::to_string(&h.runtime.status())
            .unwrap()
            .contains(key.as_str()));
        assert_eq!(
            h.identity.relay_key(1).await.unwrap().as_deref(),
            Some(key.as_str())
        );
        h.runtime.shut_down();
    }
    drop((a, b));
    let a = boot(db_a, &keychain, &dir_a.path().join("."), "1.1.0-wh02").await;
    let b = boot(db_b.clone(), &keychain, dir_b.path(), "1.1.0-wh02").await;
    assert_eq!(a.host_id(), ids.0);
    assert_eq!(b.host_id(), ids.1);
    assert_eq!(a.links.latest("own-1").key.as_deref(), Some(ka.as_str()));
    assert_eq!(b.links.latest("own-1").key.as_deref(), Some(kb.as_str()));
    assert_eq!(
        a.identity.vapid_key().await.unwrap().public_key(),
        va.public_key()
    );
    assert_eq!(
        b.identity.vapid_key().await.unwrap().public_key(),
        vb.public_key()
    );
    let phone = b.add_device("Phone").await;
    let new_key = AccessKey::generate();
    a.runtime
        .provision(&[new_key.relay_link("https://a.example")])
        .await;
    a.runtime.start().await;
    assert_eq!(
        a.links.latest("own-1").key.as_deref(),
        Some(new_key.as_str())
    );
    a.runtime.reset_identity().await.unwrap();
    assert_ne!(a.host_id(), ids.0);
    a.runtime.remove_own("own-1").await.unwrap();
    assert!(a.identity.relay_key(1).await.unwrap().is_none());
    assert_eq!(
        b.identity.relay_key(1).await.unwrap().as_deref(),
        Some(kb.as_str())
    );
    b.runtime.shut_down();
    let b = boot(db_b, &keychain, dir_b.path(), "1.1.0-wh02").await;
    assert_eq!(b.host_id(), ids.1);
    assert_eq!(b.links.latest("own-1").key.as_deref(), Some(kb.as_str()));
    assert_eq!(b.runtime.list_devices().await.unwrap()[0].id, phone.id);
    assert!(!dir_a.path().join("tokens.json").exists());
    assert!(!dir_b.path().join("tokens.json").exists());
}

#[tokio::test]
async fn existing_endpoint_never_borrows_or_changes_the_official_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let keychain = Arc::new(MemorySecrets::default());
    let db = fresh_in_memory_db().await.conn;
    let legacy = HostIdentity::generate().unwrap();
    let official = [
        (
            "secret:relay-identity.codeg",
            b64u_encode(legacy.to_secret_bytes()),
        ),
        ("secret:relay-vapid.codeg", "official-vapid".into()),
        (
            "secret:relay-key:1.codeg",
            AccessKey::generate().as_str().to_string(),
        ),
    ];
    for (name, value) in &official {
        keychain.as_ref().set(name, value).unwrap();
    }
    relay_service::insert_relay_endpoint(&db, "Mine", "https://mine.example")
        .await
        .unwrap();
    let h = boot(db, &keychain, dir.path(), "2").await;
    assert_ne!(h.host_id(), legacy.host_id());
    assert_eq!(h.link("own-1").error.unwrap().code, error_code::KEY_MISSING);
    assert_eq!(h.links.count("own-1"), 0);
    let link = AccessKey::generate().relay_link("https://mine.example");
    h.runtime.replace_own_key("own-1", &link).await.unwrap();
    h.identity.vapid_key().await.unwrap();
    h.runtime.remove_own("own-1").await.unwrap();
    h.runtime.reset_identity().await.unwrap();
    for (name, value) in official {
        assert_eq!(keychain.as_ref().get(name).unwrap(), Some(value));
    }
}
