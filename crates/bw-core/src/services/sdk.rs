//! SDK Client Integration
//!
//! This module provides the SDK client for all cryptographic and vault operations.
//! It re-exports types from the Bitwarden SDK for use throughout the CLI.

use anyhow::Result;
use bitwarden_auth::token_management::PasswordManagerTokenHandler;
use bitwarden_core::client::persisted_state::{BASE_URLS, BaseUrls, OrganizationSharedKey};
use bitwarden_core::key_management::LocalUserDataKeyState;
use bitwarden_send::Send as SendItem;
use bitwarden_state::PersistedValueItem;
use bitwarden_state::repository::{RepositoryItem, RepositoryMigrationStep, RepositoryMigrations};
use bitwarden_vault::{Cipher, Folder};
use bitwarden_state::registry::StateRegistry;
use bitwarden_state::DatabaseConfiguration;
use std::path::PathBuf;
use std::sync::Arc;

/// The SDK 3.0 settings table, replaced by `PersistedValue` in SDK 4.0, which
/// neither copies nor drops it. Registered so [`open_state`] can copy a pre-4.0
/// login across and then drop the table, which would otherwise keep that
/// login's tokens and API-key secret out of reach of `bw logout`.
#[derive(serde::Serialize, serde::Deserialize)]
struct LegacySettingItem(serde_json::Value);
bitwarden_state::register_repository_item!(String => LegacySettingItem, "Setting");

/// Every persisted value the SDK reads. SDK 4.0 kept these names and their
/// JSON encoding when it moved them out of `Setting`, so each row copies as is.
const PERSISTED_VALUE_KEYS: &[&str] = &[
    "account_crypto_state",
    "authentication_tokens",
    "base_urls",
    "flags",
    "flags_fetched_at",
    "last_sync",
    "pending_send_deletions",
    "session_protected_user_key",
    "user_email",
    "user_id",
    "user_login_method",
];

// Re-export SDK types for use throughout the crate
pub use bitwarden_core::{Client, ClientSettings, DeviceType};

/// Get the appropriate DeviceType for the current platform
pub fn get_device_type() -> DeviceType {
    #[cfg(target_os = "linux")]
    {
        DeviceType::LinuxCLI
    }

    #[cfg(target_os = "macos")]
    {
        DeviceType::MacOsCLI
    }

    #[cfg(target_os = "windows")]
    {
        DeviceType::WindowsCLI
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        DeviceType::SDK
    }
}

/// Create the SDK client for all crypto and vault operations
///
/// # Arguments
/// * `api_url` - Optional API server URL (default: https://api.bitwarden.com)
/// * `identity_url` - Optional Identity server URL (default: https://identity.bitwarden.com)
///
/// # Returns
/// Configured SDK client ready for authentication and vault operations
pub fn create_sdk_client(api_url: Option<String>, identity_url: Option<String>) -> Result<Client> {
    Ok(Client::new(Some(client_settings(api_url, identity_url))))
}

/// Open the SDK's state database.
///
/// State lives in `{appdata}/user.sqlite`, one table per registered repository
/// (`Cipher`, `Folder`, `Send`, `PersistedValue`, `OrganizationSharedKey`). This is
/// the store the SDK's own clients read and write, so registering it is what
/// lets us hand vault CRUD, sync and unlock over to the SDK instead of
/// maintaining parallel implementations.
///
/// `db_name` is fixed rather than per-user: the CLI has a single active account
/// at a time, and `logout` wipes the registry.
///
/// Separate from [`create_sdk_client_with_state`] because the server URLs the
/// client is built with are themselves *in* this database (`BASE_URLS`), so it
/// has to be readable before the client exists.
pub async fn open_state(appdata_dir: PathBuf) -> Result<StateRegistry> {
    let registry = open_db(appdata_dir.clone(), state_migrations()).await?;
    // Best-effort, like `state_import`: a copy that fails leaves the user
    // logged out, which `bw login` fixes, rather than unable to start.
    match carry_over_legacy_settings(&registry).await {
        Ok(false) => {}
        Ok(true) => {
            let drop_legacy = RepositoryMigrations::new(vec![RepositoryMigrationStep::Remove(
                LegacySettingItem::data(),
            )]);
            if let Err(e) = open_db(appdata_dir, drop_legacy).await {
                tracing::warn!("could not drop the pre-SDK-4.0 settings table: {e:#}");
            }
        }
        Err(e) => tracing::warn!("could not carry pre-SDK-4.0 settings over: {e:#}"),
    }
    Ok(registry)
}

async fn open_db(appdata_dir: PathBuf, migrations: RepositoryMigrations) -> Result<StateRegistry> {
    StateRegistry::new_with_db(
        DatabaseConfiguration::Sqlite {
            db_name: "user".to_string(),
            folder_path: appdata_dir,
        },
        migrations,
    )
    .await
    .map_err(|e| anyhow::anyhow!("could not open the local state database: {e}"))
}

/// Copy a pre-SDK-4.0 `Setting` table into `PersistedValue`, so upgrading keeps
/// the login and `BW_SESSION`. Writes only values `PersistedValue` lacks.
/// Returns whether the table was there to be dropped.
async fn carry_over_legacy_settings(registry: &StateRegistry) -> Result<bool> {
    let legacy = registry.get::<LegacySettingItem>()?;
    let current = registry.get::<PersistedValueItem>()?;

    // Reading is the only existence check the SDK offers, and it fails once the
    // table is gone. Probing with schema changes instead would make every start
    // take the write lock, and concurrent `bw` runs then fail with "database is
    // locked", since the SDK sets no busy timeout.
    if legacy.list().await.is_err() {
        return Ok(false);
    }
    for key in PERSISTED_VALUE_KEYS.iter().map(|k| k.to_string()) {
        if let Some(LegacySettingItem(value)) = legacy.get(key.clone()).await?
            && current.get(key.clone()).await?.is_none()
        {
            current.set(key, serde_json::from_value(value)?).await?;
        }
    }
    Ok(true)
}

/// The server URLs recorded at login, if any.
///
/// Read back so a self-hosted user does not have to repeat `--server` on every
/// invocation — and, more importantly, so token renewal targets the server the
/// refresh token actually came from.
pub async fn stored_base_urls(registry: &StateRegistry) -> Option<BaseUrls> {
    registry.value::<BASE_URLS>().try_get().await.ok().flatten()
}

/// Create the SDK client over an already-open state database.
///
/// Authentication is [`PasswordManagerTokenHandler`], which reads and writes the
/// `AUTHENTICATION_TOKENS` setting in that same database. It attaches the bearer
/// token to requests the generated clients mark as authenticated, renews it
/// proactively (5-minute margin) and once more on a 401, and serializes
/// concurrent renewals behind a mutex. It replaces our `TokenManager`, whose
/// hand-rolled equivalent of all three had bugs in each.
pub fn create_sdk_client_with_state(
    api_url: Option<String>,
    identity_url: Option<String>,
    registry: StateRegistry,
) -> Client {
    Client::builder()
        .with_settings(client_settings(api_url, identity_url))
        .with_token_handler(Arc::new(PasswordManagerTokenHandler::default()))
        .with_state(registry)
        .build()
}

/// Repository tables to create in the state database.
///
/// This mirrors `bitwarden_pm::migrations::get_sdk_managed_migrations` and adds
/// `LocalUserDataKeyState`, which that list omits even though
/// `initialize_user_crypto` tries to initialize it — without the table, every
/// unlock logs `Unable to initialize local user data key` at ERROR level.
/// `crates/bw` hits the same thing.
///
/// Order matters and is append-only: removing a repository needs an explicit
/// `Remove` step, not a deletion from this list. Keep the shared entries in the
/// same order as the SDK's list so the two stay compatible.
fn state_migrations() -> RepositoryMigrations {
    use RepositoryMigrationStep::*;

    RepositoryMigrations::new(vec![
        Add(Cipher::data()),
        Add(Folder::data()),
        Add(PersistedValueItem::data()),
        Add(OrganizationSharedKey::data()),
        Add(SendItem::data()),
        Add(LocalUserDataKeyState::data()),
    ])
}

/// Settings shared by every client we build.
fn client_settings(api_url: Option<String>, identity_url: Option<String>) -> ClientSettings {
    // Start from the SDK defaults (correct for Bitwarden cloud) and override only
    // what the CLI is responsible for. Spreading `..default()` rather than listing
    // every field keeps this compiling when the SDK adds settings, which is how
    // this broke on the 2.0 -> 3.0 upgrade.
    let mut settings = ClientSettings {
        device_type: get_device_type(),
        user_agent: format!("Bitwarden CLI/{}", env!("CARGO_PKG_VERSION")),
        bitwarden_client_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        bitwarden_package_type: Some("cli".to_string()),
        ..ClientSettings::default()
    };

    // Self-hosted overrides.
    if let Some(url) = api_url {
        settings.api_url = url;
    }
    if let Some(url) = identity_url {
        settings.identity_url = url;
    }

    settings
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitwarden_core::client::persisted_state::{AUTHENTICATION_TOKENS, USER_EMAIL, USER_ID};

    #[test]
    fn test_create_sdk_client_defaults() {
        let client = create_sdk_client(None, None);
        assert!(client.is_ok(), "Should create client with default URLs");
    }

    #[test]
    fn test_create_sdk_client_custom_urls() {
        let client = create_sdk_client(
            Some("https://api.example.com".to_string()),
            Some("https://identity.example.com".to_string()),
        );
        assert!(client.is_ok(), "Should create client with custom URLs");
    }

    #[test]
    fn test_get_device_type() {
        let device_type = get_device_type();
        // Should return a CLI device type for the current platform
        #[cfg(target_os = "linux")]
        assert!(matches!(device_type, DeviceType::LinuxCLI));

        #[cfg(target_os = "macos")]
        assert!(matches!(device_type, DeviceType::MacOsCLI));

        #[cfg(target_os = "windows")]
        assert!(matches!(device_type, DeviceType::WindowsCLI));
    }

    const USER: &str = "6f9a1c3e-2b4d-4e8f-9a7b-1c2d3e4f5a6b";

    fn legacy_db(dir: &std::path::Path) -> DatabaseConfiguration {
        DatabaseConfiguration::Sqlite {
            db_name: "user".to_string(),
            folder_path: dir.to_path_buf(),
        }
    }

    /// A database as an SDK 3.0 build left it: settings live in `Setting`.
    async fn seed_legacy(dir: &std::path::Path, rows: Vec<(&str, serde_json::Value)>) {
        let old = StateRegistry::new_with_db(
            legacy_db(dir),
            RepositoryMigrations::new(vec![
                RepositoryMigrationStep::Add(PersistedValueItem::data()),
                RepositoryMigrationStep::Add(LegacySettingItem::data()),
            ]),
        )
        .await
        .unwrap();
        let legacy = old.get::<LegacySettingItem>().unwrap();
        for (key, value) in rows {
            legacy
                .set(key.to_string(), LegacySettingItem(value))
                .await
                .unwrap();
        }
    }

    async fn legacy_row(dir: &std::path::Path, key: &str) -> Option<LegacySettingItem> {
        let registry = StateRegistry::new_with_db(
            legacy_db(dir),
            RepositoryMigrations::new(vec![
                RepositoryMigrationStep::Add(LegacySettingItem::data()),
            ]),
        )
        .await
        .unwrap();
        registry
            .get::<LegacySettingItem>()
            .unwrap()
            .get(key.to_string())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn opening_state_carries_legacy_settings_over() {
        let dir = tempfile::TempDir::new().unwrap();
        seed_legacy(
            dir.path(),
            vec![
                ("user_id", serde_json::json!(USER)),
                (
                    "authentication_tokens",
                    serde_json::json!({
                        "access_token": "access",
                        "refresh_token": "refresh",
                        "expires_on": 0
                    }),
                ),
            ],
        )
        .await;

        let registry = open_state(dir.path().to_path_buf()).await.unwrap();

        let user_id = registry.value::<USER_ID>().try_get().await.unwrap();
        assert_eq!(user_id.map(|id| id.to_string()).as_deref(), Some(USER));
        let tokens = registry
            .value::<AUTHENTICATION_TOKENS>()
            .try_get()
            .await
            .unwrap()
            .expect("the login must survive the upgrade");
        assert_eq!(tokens.refresh_token.as_deref(), Some("refresh"));
    }

    #[tokio::test]
    async fn opening_state_drops_the_legacy_setting_table() {
        let dir = tempfile::TempDir::new().unwrap();
        seed_legacy(
            dir.path(),
            vec![(
                "authentication_tokens",
                serde_json::json!({ "access_token": "stale" }),
            )],
        )
        .await;

        drop(open_state(dir.path().to_path_buf()).await.unwrap());

        assert!(
            legacy_row(dir.path(), "authentication_tokens")
                .await
                .is_none(),
            "stale tokens must not survive the upgrade"
        );
    }

    #[tokio::test]
    async fn a_value_already_in_persisted_value_is_kept() {
        let dir = tempfile::TempDir::new().unwrap();
        seed_legacy(
            dir.path(),
            vec![("user_email", serde_json::json!("old@example.com"))],
        )
        .await;
        open_state(dir.path().to_path_buf())
            .await
            .unwrap()
            .value::<USER_EMAIL>()
            .set("new@example.com".to_string())
            .await
            .unwrap();
        seed_legacy(
            dir.path(),
            vec![("user_email", serde_json::json!("old@example.com"))],
        )
        .await;

        let registry = open_state(dir.path().to_path_buf()).await.unwrap();

        let email = registry.value::<USER_EMAIL>().try_get().await.unwrap();
        assert_eq!(email.as_deref(), Some("new@example.com"));
    }
}
