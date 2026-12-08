//! Integration tests for vault write operations
//!
//! These tests verify:
//! - CRUD operations for ciphers (create, update, delete, restore, move)
//! - CRUD operations for folders
//! - Cache consistency after operations
//! - Error handling for invalid operations
//! - Validation enforcement
//!
//! Note: These tests use the placeholder encryption implementation.
//! Real SDK integration will require updating these tests.
//! Write operations require a session key for encryption - tests that need
//! encryption pass a dummy session key.

use bw_core::models::vault::{Cipher, CipherType, CipherView, Folder};
use bitwarden_vault::{CipherRepromptType, LoginView};
use chrono::Utc;
use bw_core::services::create_sdk_client;
use bw_core::services::storage::{AccountManager, JsonFileStorage, Storage, StorageKey};
use bw_core::services::vault::{
    CipherService, ConfirmationService, ValidationService, VaultError, WriteService,
};
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::Mutex;

// Test user ID for setting up storage
const TEST_USER_ID: &str = "test-user-12345";

// ============================================================================
// Test Helpers
// ============================================================================

fn create_test_cipher_view() -> CipherView {
    let now = Utc::now();

    CipherView {
        id: None,
        organization_id: None,
        folder_id: None,
        collection_ids: vec![],
        key: None,
        name: "Test Login".to_string(),
        notes: Some("Test notes".to_string()),
        r#type: CipherType::Login,
        login: Some(LoginView {
            username: Some("user@example.com".to_string()),
            password: Some("secure_password".to_string()),
            password_revision_date: None,
            http_authentication_enabled: None,
            uris: None,
            totp: None,
            autofill_on_page_load: None,
            fido2_credentials: None,
        }),
        identity: None,
        card: None,
        secure_note: None,
        ssh_key: None,
        bank_account: None,
        drivers_license: None,
        passport: None,
        favorite: false,
        reprompt: CipherRepromptType::None,
        organization_use_totp: false,
        edit: true,
        permissions: None,
        view_password: true,
        local_data: None,
        attachments: None,
        attachment_decryption_failures: None,
        fields: None,
        password_history: None,
        creation_date: now,
        deleted_date: None,
        revision_date: now,
        archived_date: None,
        partial: false,
    }
}

/// Everything `WriteService::new` needs, plus the storage handle and the
/// `TempDir`, which must outlive the state database.
async fn setup_test_environment() -> (
    Arc<bitwarden_core::Client>,
    Arc<Mutex<JsonFileStorage>>,
    Arc<CipherService>,
    Arc<ValidationService>,
    Arc<ConfirmationService>,
    TempDir,
) {
    let temp_dir = TempDir::new().unwrap();
    let storage_path = temp_dir.path().to_path_buf();

    // Create storage and initialize with empty vault data using flat storage format
    let mut storage = JsonFileStorage::new(Some(storage_path.clone())).unwrap();

    // Set active user ID
    storage
        .set(
            &StorageKey::GlobalActiveAccountId.format(None),
            &TEST_USER_ID.to_string(),
        )
        .await
        .unwrap();

    // Initialize vault data using flat storage keys (HashMap format like TypeScript CLI)
    let empty_ciphers: HashMap<String, Cipher> = HashMap::new();
    let empty_folders: HashMap<String, Folder> = HashMap::new();
    let empty_collections: HashMap<String, serde_json::Value> = HashMap::new();
    let empty_organizations: HashMap<String, serde_json::Value> = HashMap::new();

    storage
        .set(
            &StorageKey::UserCiphers.format(Some(TEST_USER_ID)),
            &empty_ciphers,
        )
        .await
        .unwrap();
    storage
        .set(
            &StorageKey::UserFolders.format(Some(TEST_USER_ID)),
            &empty_folders,
        )
        .await
        .unwrap();
    storage
        .set(
            &StorageKey::UserCollections.format(Some(TEST_USER_ID)),
            &empty_collections,
        )
        .await
        .unwrap();
    storage
        .set(
            &StorageKey::UserOrganizations.format(Some(TEST_USER_ID)),
            &empty_organizations,
        )
        .await
        .unwrap();
    storage
        .set(
            &StorageKey::UserLastSync.format(Some(TEST_USER_ID)),
            &chrono::Utc::now().to_rfc3339(),
        )
        .await
        .unwrap();

    let storage = Arc::new(Mutex::new(storage));

    // Create SDK client
    let sdk_client = Arc::new(create_sdk_client(None, None).unwrap());

    let cipher_service = Arc::new(CipherService::new(Arc::clone(&sdk_client)));

    (
        sdk_client,
        storage,
        cipher_service,
        Arc::new(ValidationService::new()),
        Arc::new(ConfirmationService::new(true)), // no_interaction
        temp_dir,
    )
}

// ============================================================================
// Validation Integration Tests
// ============================================================================

#[tokio::test]
async fn test_create_cipher_rejects_invalid_input() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    // Create invalid cipher (missing name)
    let mut cipher_view = create_test_cipher_view();
    cipher_view.name = String::new();

    // Dummy session - won't be used since validation fails first
    let result = write_service.create_cipher(cipher_view, "dummy").await;

    // Should fail validation
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_)
    ));
}

// NOTE: `test_validate_cipher_exists_returns_error_when_not_found` and its folder
// twin were removed here. They asserted that a write against an unknown id
// produced ItemNotFound/FolderNotFound from a *local cache* pre-check. Existence
// is now the server's business — the SDK writes go straight out — so there is no
// local lookup to assert on, and the tests only exercised the removed design.
//
// NOTE: `test_create_cipher_rejects_invalid_uuid` was removed here. It set
// `cipher_view.folder_id = Some("not-a-uuid".to_string())` to assert that
// runtime validation rejected malformed UUIDs. `CipherView::folder_id` is now
// `Option<FolderId>`, a typed UUID newtype, so a malformed value is
// unrepresentable and the compiler enforces the invariant the test guarded.
// Parse-time rejection of user input belongs in the command layer instead.

#[tokio::test]
async fn test_create_cipher_rejects_field_too_long() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    // Create cipher with name too long
    let mut cipher_view = create_test_cipher_view();
    cipher_view.name = "a".repeat(1001);

    let result = write_service.create_cipher(cipher_view, "dummy").await;

    // Should fail validation
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_)
    ));
}

// ============================================================================
// Cache Management Tests
// ============================================================================



// ============================================================================
// Folder Validation Tests
// ============================================================================

#[tokio::test]
async fn test_create_folder_rejects_empty_name() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    let result = write_service.create_folder(String::new(), "dummy").await;

    // Should fail validation
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_)
    ));
}

#[tokio::test]
async fn test_create_folder_rejects_name_too_long() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    let result = write_service.create_folder("a".repeat(1001), "dummy").await;

    // Should fail validation
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_)
    ));
}

#[tokio::test]
async fn test_update_folder_rejects_empty_name() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    let result = write_service
        .update_folder("some-id", String::new(), "dummy")
        .await;

    // Should fail validation before checking if folder exists
    assert!(result.is_err());
    // Could be either ValidationError or FolderNotFound depending on order
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_) | VaultError::FolderNotFound
    ));
}

// ============================================================================
// Cipher Type Validation Tests
// ============================================================================

#[tokio::test]
async fn test_create_login_without_login_data_fails() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    let mut cipher_view = create_test_cipher_view();
    cipher_view.r#type = CipherType::Login;
    cipher_view.login = None; // Missing required login data

    let result = write_service.create_cipher(cipher_view, "dummy").await;

    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_)
    ));
}

#[tokio::test]
async fn test_create_secure_note_without_secure_note_data_fails() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    let mut cipher_view = create_test_cipher_view();
    cipher_view.r#type = CipherType::SecureNote;
    cipher_view.login = None;
    cipher_view.secure_note = None; // Missing required secure_note data

    let result = write_service.create_cipher(cipher_view, "dummy").await;

    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_)
    ));
}

#[tokio::test]
async fn test_create_card_without_card_data_fails() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    let mut cipher_view = create_test_cipher_view();
    cipher_view.r#type = CipherType::Card;
    cipher_view.login = None;
    cipher_view.card = None; // Missing required card data

    let result = write_service.create_cipher(cipher_view, "dummy").await;

    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_)
    ));
}

#[tokio::test]
async fn test_create_identity_without_identity_data_fails() {
    let (
        sdk,
        _storage,
        cipher_service,
        validation_service,
        confirmation_service,
        _temp_dir,
    ) = setup_test_environment().await;

    let write_service = WriteService::new(
        sdk,
        cipher_service,
        validation_service,
        confirmation_service,
    );

    let mut cipher_view = create_test_cipher_view();
    cipher_view.r#type = CipherType::Identity;
    cipher_view.login = None;
    cipher_view.identity = None; // Missing required identity data

    let result = write_service.create_cipher(cipher_view, "dummy").await;

    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        VaultError::ValidationError(_)
    ));
}

// ============================================================================
// Test Summary
// ============================================================================

// Note: Full integration tests that actually create/update/delete items
// would require either:
// 1. A mock HTTP server (using wiremock or similar)
// 2. A test Bitwarden server
// 3. Dependency injection to mock the API client
// 4. A valid session key with stored user key in protected storage
//
// The tests above focus on validation and error handling, which can be
// tested without actual API calls. The cache management methods are
// private and will be tested indirectly through the public API once
// we have proper mocking in place.
//
// Future enhancements:
// - Add wiremock-based tests for full CRUD operations
// - Test cache consistency after successful operations
// - Test concurrent operations
// - Test restore operation with deleted items
// - Test move operation between folders
