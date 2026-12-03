//! Metadata, per-purpose policy, retention sweeps and verification against a
//! real database (encrypted in-memory store).
use bytes::Bytes;
use futures::StreamExt;
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    files::{FileStorage, NewFile, normalize_content_type, sanitize_filename},
    sweep::{sweep_once, verify},
    *,
};
use crate::store::Store;

struct Fixture {
    pool: PgPool,
    files: FileStorage,
    ws: Uuid,
    other_ws: Uuid,
    user: Uuid,
    key: Uuid,
}

async fn fixture(pool: PgPool) -> Fixture {
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email) VALUES($1,$2)")
        .bind(user)
        .bind(format!("{user}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
    let (ws, other_ws) = (Uuid::new_v4(), Uuid::new_v4());
    for id in [ws, other_ws] {
        sqlx::query("INSERT INTO workspaces(id,name,kind) VALUES($1,'Files','project')")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    let key = Uuid::new_v4();
    sqlx::query("INSERT INTO api_keys(id,workspace_id,issued_to_user_id,name,secret_hash) VALUES($1,$2,$3,'k',decode(repeat('00',32),'hex'))")
        .bind(key)
        .bind(ws)
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    Fixture {
        files: FileStorage::new(Store::new(pool.clone()), FileStoreRuntime::memory()),
        pool,
        ws,
        other_ws,
        user,
        key,
    }
}

fn body(data: &[u8]) -> ByteStream {
    futures::stream::iter([Ok(Bytes::copy_from_slice(data))]).boxed()
}

async fn read(mut s: ByteStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(p) = s.next().await {
        out.extend_from_slice(&p.unwrap());
    }
    out
}

async fn enable_batch(pool: &PgPool) {
    sqlx::query("UPDATE installation_settings SET file_batch_enabled=true")
        .execute(pool)
        .await
        .unwrap();
}

#[test]
fn filenames_and_content_types_are_sanitized() {
    assert_eq!(
        sanitize_filename("../../etc/passwd").as_deref(),
        Some("passwd")
    );
    assert_eq!(
        sanitize_filename("C:\\Users\\a\\report.csv").as_deref(),
        Some("report.csv")
    );
    assert_eq!(
        sanitize_filename("in\u{202e}put\n.jsonl").as_deref(),
        Some("input.jsonl")
    );
    assert_eq!(sanitize_filename(" .. "), None);
    assert_eq!(sanitize_filename("dir/"), None);
    assert_eq!(
        sanitize_filename(&"é".repeat(300)).unwrap().chars().count(),
        255
    );
    assert_eq!(
        normalize_content_type("Application/JSONL; charset=utf-8").as_deref(),
        Some("application/jsonl")
    );
    assert_eq!(normalize_content_type("text/html\r\nx: y"), None);
    assert_eq!(normalize_content_type("nonsense"), None);
}

#[dbtest::test]
async fn files_are_scoped_toggled_and_tracked(pool: PgPool) {
    let f = fixture(pool).await;
    let mut new = NewFile::new(Purpose::BatchInput, Some(f.ws));
    new.created_by_user_id = Some(f.user);
    new.created_by_api_key_id = Some(f.key);
    new.filename = Some("../../in\u{202e}put.jsonl".into());
    new.content_type = Some("Application/JSONL; charset=utf-8".into());
    // Customer-content purposes start off.
    assert!(!f.files.accepts(Purpose::BatchInput).await.unwrap());
    assert_eq!(
        f.files.create(new.clone(), body(b"x")).await.unwrap_err(),
        FileError::Disabled
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM stored_files")
            .fetch_one(&f.pool)
            .await
            .unwrap(),
        0
    );
    enable_batch(&f.pool).await;
    let file = f
        .files
        .create(new.clone(), body(b"{\"a\":1}\n"))
        .await
        .unwrap();
    assert_eq!(file.filename.as_deref(), Some("input.jsonl"));
    assert_eq!(file.content_type.as_deref(), Some("application/jsonl"));
    assert_eq!(file.size_bytes, 8);
    assert_eq!(file.encryption_key_id, "memory");
    assert_eq!(
        file.key.as_str(),
        format!("batch_input/{}/{}", f.ws, file.id)
    );
    // Default batch retention: 7 days.
    let days = (file.expires_at.unwrap() - file.created_at).whole_days();
    assert_eq!(days, 7);
    // Scope is exact: another workspace or installation scope sees nothing.
    assert!(
        f.files
            .get(file.id, Some(f.other_ws))
            .await
            .unwrap()
            .is_none()
    );
    assert!(f.files.get(file.id, None).await.unwrap().is_none());
    let (meta, stream) = f.files.open(file.id, Some(f.ws)).await.unwrap();
    assert_eq!(meta, file);
    assert_eq!(read(stream).await, b"{\"a\":1}\n");
    assert_eq!(f.files.workspace_stored_bytes(f.ws).await.unwrap(), 8);
    assert_eq!(f.files.workspace_stored_bytes(f.other_ws).await.unwrap(), 0);
    // A key from another workspace cannot be recorded as the creator.
    let mut foreign = NewFile::new(Purpose::BatchInput, Some(f.other_ws));
    foreign.created_by_api_key_id = Some(f.key);
    assert_eq!(
        f.files.create(foreign, body(b"x")).await.unwrap_err(),
        FileError::Invalid
    );
    // Branding is installation-wide and follows the backend being on.
    let logo = f
        .files
        .create(NewFile::new(Purpose::Branding, None), body(b"png"))
        .await
        .unwrap();
    assert_eq!(logo.expires_at, None);
    assert!(
        f.files
            .create(NewFile::new(Purpose::Branding, Some(f.ws)), body(b"png"))
            .await
            .is_err()
    );
    // A past explicit expiry is invalid; a near one wins over retention.
    let mut past = NewFile::new(Purpose::Export, None);
    past.expires_at = Some(
        gateway_datetime_compat::UtcInstant::now()
            - gateway_datetime_compat::SignedDuration::seconds(1),
    );
    assert_eq!(
        f.files.create(past, body(b"x")).await.unwrap_err(),
        FileError::Invalid
    );
    let mut soon = NewFile::new(Purpose::Export, Some(f.ws));
    let at = gateway_datetime_compat::UtcInstant::now()
        + gateway_datetime_compat::SignedDuration::hours(1);
    soon.expires_at = Some(at);
    let export = f.files.create(soon, body(b"csv")).await.unwrap();
    assert!((export.expires_at.unwrap() - at).whole_seconds().abs() <= 1);
    // A failed upload leaves no live row and no object.
    let failing: ByteStream =
        futures::stream::iter([Ok(Bytes::from_static(b"x")), Err(FileStoreError::Source)]).boxed();
    assert_eq!(
        f.files.create(new.clone(), failing).await.unwrap_err(),
        FileError::Store(FileStoreError::Source)
    );
    let abandoned: i64 = sqlx::query_scalar("SELECT count(*) FROM stored_files WHERE deleted_at IS NOT NULL AND committed_at IS NULL AND filename IS NULL").fetch_one(&f.pool).await.unwrap();
    assert_eq!(abandoned, 1);
    // Too large.
    let mut capped = new.clone();
    capped.max_bytes = Some(2);
    assert_eq!(
        f.files.create(capped, body(b"abc")).await.unwrap_err(),
        FileError::TooLarge
    );
    // Delete: object gone, row kept with names cleared; second delete is a no-op.
    assert!(f.files.delete(file.id, Some(f.ws)).await.unwrap());
    assert!(!f.files.delete(file.id, Some(f.ws)).await.unwrap());
    assert_eq!(
        f.files
            .runtime()
            .store()
            .unwrap()
            .head(&file.key)
            .await
            .unwrap(),
        None
    );
    let (deleted, name): (bool, Option<String>) =
        sqlx::query_as("SELECT deleted_at IS NOT NULL,filename FROM stored_files WHERE id=$1")
            .bind(file.id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert!(deleted && name.is_none());
    assert_eq!(f.files.workspace_stored_bytes(f.ws).await.unwrap(), 3);
    // Turning the toggle off stops new files.
    sqlx::query("UPDATE installation_settings SET file_batch_enabled=false")
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        f.files.create(new, body(b"x")).await.unwrap_err(),
        FileError::Disabled
    );
}

#[dbtest::test]
async fn sweeper_honors_per_purpose_retention_and_records_failures(pool: PgPool) {
    let f = fixture(pool).await;
    enable_batch(&f.pool).await;
    let store = f.files.runtime().store().unwrap();
    let batch = f
        .files
        .create(NewFile::new(Purpose::BatchOutput, Some(f.ws)), body(b"out"))
        .await
        .unwrap();
    let export = f
        .files
        .create(NewFile::new(Purpose::Export, None), body(b"csv"))
        .await
        .unwrap();
    let logo = f
        .files
        .create(NewFile::new(Purpose::Branding, None), body(b"png"))
        .await
        .unwrap();
    let age = |id: Uuid, days: i32| {
        let pool = f.pool.clone();
        async move {
            sqlx::query(
                "UPDATE stored_files SET created_at=now()-make_interval(days=>$2) WHERE id=$1",
            )
            .bind(id)
            .bind(days)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    // Two days old: exports (1 day) expire, batch (7 days) and branding (never) stay.
    for id in [batch.id, export.id, logo.id] {
        age(id, 2).await;
    }
    assert!(
        f.files.get(export.id, None).await.unwrap().is_none(),
        "expired files are unreadable before the sweep"
    );
    let report = sweep_once(&Store::new(f.pool.clone()), f.files.runtime(), 100)
        .await
        .unwrap();
    assert_eq!((report.claimed, report.deleted, report.failed), (1, 1, 0));
    assert_eq!(store.head(&export.key).await.unwrap(), None);
    assert!(store.head(&batch.key).await.unwrap().is_some());
    // Shortening batch retention applies to existing files; branding never expires.
    sqlx::query("UPDATE installation_settings SET file_batch_retention_days=1")
        .execute(&f.pool)
        .await
        .unwrap();
    age(logo.id, 4000).await;
    let report = sweep_once(&Store::new(f.pool.clone()), f.files.runtime(), 100)
        .await
        .unwrap();
    assert_eq!(report.deleted, 1);
    assert!(f.files.get(logo.id, None).await.unwrap().is_some());
    // Abandoned uploads (never committed for a day) are removed.
    let pending = ObjectKey::new(Purpose::UserFile, Scope::Workspace(f.ws)).unwrap();
    sqlx::query("INSERT INTO stored_files(id,object_key,purpose,workspace_id,backend,encryption_key_id,created_at) VALUES($1,$2,'user_file',$3,'memory','memory',now()-interval '2 days')")
        .bind(pending.id()).bind(pending.as_str()).bind(f.ws).execute(&f.pool).await.unwrap();
    // A row recorded under another backend cannot be deleted here: recorded, retried later.
    let elsewhere = ObjectKey::new(Purpose::Export, Scope::Installation).unwrap();
    sqlx::query("INSERT INTO stored_files(id,object_key,purpose,backend,encryption_key_id,size_bytes,sha256,committed_at,expires_at) VALUES($1,$2,'export','s3','memory',1,decode(repeat('00',32),'hex'),now(),now())")
        .bind(elsewhere.id()).bind(elsewhere.as_str()).execute(&f.pool).await.unwrap();
    let db = Store::new(f.pool.clone());
    let report = sweep_once(&db, f.files.runtime(), 100).await.unwrap();
    assert_eq!((report.deleted, report.failed), (1, 1));
    let (attempts, error, deleted): (i32, Option<String>, bool) = sqlx::query_as("SELECT delete_attempts,last_delete_error,deleted_at IS NOT NULL FROM stored_files WHERE id=$1").bind(elsewhere.id()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(
        (attempts, error.as_deref(), deleted),
        (1, Some("backend_mismatch"), false)
    );
    // Claimed rows are leased for 5 minutes: an immediate rerun does not retry.
    assert_eq!(
        sweep_once(&db, f.files.runtime(), 100)
            .await
            .unwrap()
            .claimed,
        0
    );
    // With the store off, nothing is marked deleted.
    sqlx::query("UPDATE stored_files SET last_delete_attempt_at=NULL WHERE deleted_at IS NULL")
        .execute(&f.pool)
        .await
        .unwrap();
    let off = sweep_once(&db, &FileStoreRuntime::off(), 100)
        .await
        .unwrap();
    assert_eq!((off.deleted, off.failed), (0, 1));
}

#[dbtest::test]
async fn verify_compares_metadata_with_the_store(pool: PgPool) {
    let f = fixture(pool).await;
    enable_batch(&f.pool).await;
    let db = Store::new(f.pool.clone());
    let a = f
        .files
        .create(NewFile::new(Purpose::BatchInput, Some(f.ws)), body(b"aaaa"))
        .await
        .unwrap();
    let b = f
        .files
        .create(NewFile::new(Purpose::BatchInput, Some(f.ws)), body(b"bb"))
        .await
        .unwrap();
    let report = verify(&db, f.files.runtime(), 1000).await.unwrap();
    assert!(report.consistent(), "{report:?}");
    assert_eq!((report.checked, report.ok), (2, 2));
    assert_eq!(report.by_key_id.get("memory"), Some(&2));
    // An object removed behind the gateway's back, and a recorded size that lies.
    f.files
        .runtime()
        .store()
        .unwrap()
        .delete(&a.key)
        .await
        .unwrap();
    let wrong = ObjectKey::new(Purpose::BatchInput, Scope::Workspace(f.ws)).unwrap();
    sqlx::query("INSERT INTO stored_files(id,object_key,purpose,workspace_id,backend,encryption_key_id,size_bytes,sha256,committed_at) VALUES($1,$2,'batch_input',$3,'memory','retired',99,decode(repeat('00',32),'hex'),now())")
        .bind(wrong.id()).bind(wrong.as_str()).bind(f.ws).execute(&f.pool).await.unwrap();
    f.files
        .runtime()
        .store()
        .unwrap()
        .put(&wrong, body(b"x"), PutMeta::default())
        .await
        .unwrap();
    let report = verify(&db, f.files.runtime(), 1000).await.unwrap();
    assert!(!report.consistent());
    assert_eq!(report.missing, [a.key.to_string()]);
    assert_eq!(report.size_mismatch, [wrong.to_string()]);
    assert_eq!(report.unknown_key_ids, ["retired"]);
    assert_eq!(report.ok, 1);
    let _ = b;
    assert!(verify(&db, &FileStoreRuntime::off(), 10).await.is_err());
}

/// #75: expired files of a held workspace stay; released, they're swept.
#[dbtest::test]
async fn expiry_skips_files_on_legal_hold(pool: PgPool) {
    let f = fixture(pool).await;
    enable_batch(&f.pool).await;
    let store = f.files.runtime().store().unwrap();
    let held = f
        .files
        .create(NewFile::new(Purpose::BatchOutput, Some(f.ws)), body(b"out"))
        .await
        .unwrap();
    sqlx::query("UPDATE stored_files SET created_at=now()-interval '30 days' WHERE id=$1")
        .bind(held.id)
        .execute(&f.pool)
        .await
        .unwrap();
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.ws)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    let hold = Uuid::new_v4();
    if kind == "personal" {
        sqlx::query("INSERT INTO legal_holds(id,user_id,reference) SELECT $1,owner_user_id,'CASE-9' FROM workspaces WHERE id=$2").bind(hold).bind(f.ws).execute(&f.pool).await.unwrap();
    } else {
        sqlx::query("INSERT INTO legal_holds(id,workspace_id,reference) VALUES($1,$2,'CASE-9')")
            .bind(hold)
            .bind(f.ws)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    let report = sweep_once(&Store::new(f.pool.clone()), f.files.runtime(), 100)
        .await
        .unwrap();
    assert_eq!(report.deleted, 0);
    // An unfinished upload in the held workspace holds no data: still removed.
    let pending = ObjectKey::new(Purpose::UserFile, Scope::Workspace(f.ws)).unwrap();
    sqlx::query("INSERT INTO stored_files(id,object_key,purpose,workspace_id,backend,encryption_key_id,created_at) VALUES($1,$2,'user_file',$3,'memory','memory',now()-interval '2 days')")
        .bind(pending.id()).bind(pending.as_str()).bind(f.ws).execute(&f.pool).await.unwrap();
    let report = sweep_once(&Store::new(f.pool.clone()), f.files.runtime(), 100)
        .await
        .unwrap();
    let gone: bool =
        sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM stored_files WHERE id=$1")
            .bind(pending.id())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert!(
        gone && report.claimed >= 1,
        "unfinished upload swept while held"
    );
    assert!(
        store.head(&held.key).await.unwrap().is_some(),
        "the held file is still kept"
    );
    assert!(store.head(&held.key).await.unwrap().is_some(), "held: kept");
    sqlx::query("UPDATE legal_holds SET released_at=now(),released_by_user_id=(SELECT id FROM users ORDER BY id LIMIT 1) WHERE id=$1")
        .bind(hold)
        .execute(&f.pool)
        .await
        .unwrap();
    let report = sweep_once(&Store::new(f.pool.clone()), f.files.runtime(), 100)
        .await
        .unwrap();
    assert_eq!(report.deleted, 1);
    assert_eq!(store.head(&held.key).await.unwrap(), None);
}

/// #35: `files rekey` moves every live file to the new key so the old one can
/// be removed, leaves files being deleted to the sweeper, resumes after an
/// interrupted run, and a dry run changes nothing.
#[dbtest::test]
async fn rekey_moves_live_files_to_the_new_key(pool: PgPool) {
    use super::{memory::MemoryBackend, rekey::rekey};
    let f = fixture(pool).await;
    enable_batch(&f.pool).await;
    let db = Store::new(f.pool.clone());
    let backend = MemoryBackend::default();
    let b64 = |byte: u8| {
        use base64::Engine as _;
        let key: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37) ^ byte).collect();
        base64::engine::general_purpose::STANDARD.encode(key)
    };
    let runtime = |spec: String| {
        let ring = std::sync::Arc::new(crypto::KeyRing::parse(&spec).unwrap());
        let ids = ring.ids().map(str::to_owned).collect();
        FileStoreRuntime::from_store(
            std::sync::Arc::new(Encrypted::new(backend.clone(), ring)),
            BackendKind::Memory,
            ids,
        )
    };
    let old = FileStorage::new(db.clone(), runtime(format!("old:{}", b64(1))));
    let both = runtime(format!("new:{},old:{}", b64(2), b64(1)));
    let new_only = FileStorage::new(db.clone(), runtime(format!("new:{}", b64(2))));
    let mut files = Vec::new();
    for n in 0..5u8 {
        let file = old
            .create(
                NewFile::new(Purpose::BatchInput, Some(f.ws)),
                body(&[n; 70_000]),
            )
            .await
            .unwrap();
        files.push(file);
    }
    // One file is being deleted: its row is claimed, the object still there.
    sqlx::query(
        "UPDATE stored_files SET last_delete_attempt_at=now(),expires_at=now() WHERE id=$1",
    )
    .bind(files[3].id)
    .execute(&f.pool)
    .await
    .unwrap();
    // File 4 has expired but isn't being deleted (a legal hold keeps it): it
    // still needs the old key, so it is re-wrapped.
    sqlx::query("UPDATE stored_files SET expires_at=now()-interval '1 hour' WHERE id=$1")
        .bind(files[4].id)
        .execute(&f.pool)
        .await
        .unwrap();
    // An interrupted earlier run re-wrapped file 0 but never recorded it.
    assert_eq!(
        both.store()
            .unwrap()
            .rekey(&files[0].key, "new")
            .await
            .unwrap(),
        Rekeyed::Rewrapped
    );

    let dry = rekey(&db, &both, "old", "new", true, 100).await.unwrap();
    assert_eq!(
        (dry.rewrapped, dry.remaining, dry.skipped_deleting),
        (0, 5, 1)
    );
    assert!(rekey(&db, &both, "old", "old", false, 100).await.is_err());
    assert!(rekey(&db, &both, "old", "gone", false, 100).await.is_err());

    let report = rekey(&db, &both, "old", "new", false, 100).await.unwrap();
    assert_eq!((report.rewrapped, report.recorded), (3, 1), "{report:?}");
    assert!(
        !report.complete,
        "the file being deleted still uses the old key"
    );
    assert_eq!(
        (report.remaining, report.skipped_deleting),
        (1, 1),
        "{report:?}"
    );
    assert!(report.failed.is_empty(), "{report:?}");
    for (n, file) in files.iter().take(3).enumerate() {
        let (_, stream) = new_only.open(file.id, Some(f.ws)).await.unwrap();
        assert_eq!(read(stream).await, vec![n as u8; 70_000]);
        let kid: String =
            sqlx::query_scalar("SELECT encryption_key_id FROM stored_files WHERE id=$1")
                .bind(file.id)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(kid, "new");
    }
    // The expired, held file moved too (read straight from the store).
    let (stream, kid) = (
        new_only
            .runtime()
            .store()
            .unwrap()
            .get(&files[4].key)
            .await
            .unwrap(),
        sqlx::query_scalar::<_, String>("SELECT encryption_key_id FROM stored_files WHERE id=$1")
            .bind(files[4].id)
            .fetch_one(&f.pool)
            .await
            .unwrap(),
    );
    assert_eq!(
        (read(stream).await, kid.as_str()),
        (vec![4u8; 70_000], "new")
    );
    // verify counts every file per key, not just the first --limit.
    let before = verify(&db, &both, 1).await.unwrap();
    assert_eq!(before.by_key_id.values().sum::<u64>(), 5);
    assert_eq!(before.active_key_id.as_deref(), Some("new"));
    assert_eq!(
        before.retired_key_ids_in_use,
        ["old"],
        "the file being deleted still needs it"
    );
    let again = rekey(&db, &both, "old", "new", false, 100).await.unwrap();
    assert_eq!(
        (again.rewrapped, again.recorded, again.remaining),
        (0, 0, 1)
    );
    // Once the sweeper has removed it, the old key is free.
    sqlx::query(
        "UPDATE stored_files SET deleted_at=now(),filename=NULL,content_type=NULL WHERE id=$1",
    )
    .bind(files[3].id)
    .execute(&f.pool)
    .await
    .unwrap();
    let done = rekey(&db, &both, "old", "new", false, 100).await.unwrap();
    assert!(done.complete && done.remaining == 0, "{done:?}");
    assert!(
        verify(&db, &both, 100)
            .await
            .unwrap()
            .retired_key_ids_in_use
            .is_empty()
    );
}

struct FaultyDeleteStore {
    inner: std::sync::Arc<dyn FileStore>,
    fail_deletes: std::sync::Arc<std::sync::atomic::AtomicBool>,
    delete_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    delete_done: std::sync::Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl FileStore for FaultyDeleteStore {
    async fn put(
        &self,
        key: &ObjectKey,
        body: ByteStream,
        meta: PutMeta,
    ) -> Result<StoredObject, FileStoreError> {
        self.inner.put(key, body, meta).await
    }
    async fn get(&self, key: &ObjectKey) -> Result<ByteStream, FileStoreError> {
        self.inner.get(key).await
    }
    async fn delete(&self, key: &ObjectKey) -> Result<(), FileStoreError> {
        self.delete_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let result = if self.fail_deletes.load(std::sync::atomic::Ordering::SeqCst) {
            Err(FileStoreError::Unavailable)
        } else {
            self.inner.delete(key).await
        };
        self.delete_done.notify_waiters();
        result
    }
    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectInfo>, FileStoreError> {
        self.inner.head(key).await
    }
    async fn health(&self) -> Result<StoreHealth, FileStoreError> {
        self.inner.health().await
    }
    async fn rekey(&self, key: &ObjectKey, to: &str) -> Result<Rekeyed, FileStoreError> {
        self.inner.rekey(key, to).await
    }
}

fn faulty_runtime() -> (
    FileStoreRuntime,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::sync::Arc<tokio::sync::Notify>,
) {
    let fail_deletes = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let delete_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let delete_done = std::sync::Arc::new(tokio::sync::Notify::new());
    let store = std::sync::Arc::new(FaultyDeleteStore {
        inner: memory_store(),
        fail_deletes: fail_deletes.clone(),
        delete_calls: delete_calls.clone(),
        delete_done: delete_done.clone(),
    });
    (
        FileStoreRuntime::from_store(store, BackendKind::Memory, vec!["memory".into()]),
        fail_deletes,
        delete_calls,
        delete_done,
    )
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct AbandonedRow {
    deleted_is_null: bool,
    uncommitted: bool,
    delete_attempts: i32,
    last_delete_error: Option<String>,
    has_attempt_time: bool,
    expired: bool,
    filename: Option<String>,
    content_type: Option<String>,
}

async fn load_abandoned_row(pool: &PgPool, id: Uuid) -> AbandonedRow {
    sqlx::query_as(
        "SELECT deleted_at IS NULL AS deleted_is_null, committed_at IS NULL AS uncommitted, delete_attempts, last_delete_error, last_delete_attempt_at IS NOT NULL AS has_attempt_time, coalesce(expires_at <= now(), false) AS expired, filename, content_type FROM stored_files WHERE id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[dbtest::test]
async fn discard_delete_failure_leaves_row_sweep_eligible_and_releases_quota(pool: PgPool) {
    use std::sync::atomic::Ordering;

    let f = fixture(pool.clone()).await;
    sqlx::query("UPDATE installation_settings SET file_user_files_enabled=true")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE workspace_type_policies SET storage_bytes=100000 WHERE kind='project'")
        .execute(&pool)
        .await
        .unwrap();
    let (rt, fail_deletes, delete_calls, _) = faulty_runtime();
    let db = Store::new(pool.clone());
    let files = FileStorage::new(db.clone(), rt.clone());
    let store = rt.store().unwrap();

    let mut new = NewFile::new(Purpose::UserFile, Some(f.ws));
    new.created_by_user_id = Some(f.user);
    new.created_by_api_key_id = Some(f.key);
    new.filename = Some("staged.bin".into());
    new.content_type = Some("application/octet-stream".into());
    let staged = files
        .stage(new.clone(), body(&[7u8; 60_000]))
        .await
        .unwrap();
    let (id, object_key): (Uuid, String) =
        sqlx::query_as("SELECT id,object_key FROM stored_files WHERE workspace_id=$1")
            .bind(f.ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    let key = ObjectKey::parse(&object_key).unwrap();
    assert!(store.head(&key).await.unwrap().is_some());
    assert_eq!(
        files.workspace_storage(f.ws).await.unwrap().used_bytes,
        100_000
    );

    // Deleting the staged object fails transiently during discard.
    fail_deletes.store(true, Ordering::SeqCst);
    files.discard(staged).await;
    assert_eq!(delete_calls.load(Ordering::SeqCst), 1);

    // The blob is still in storage, so deleted_at must remain NULL with
    // failure metadata recorded, client metadata cleared, and quota released.
    assert!(store.head(&key).await.unwrap().is_some());
    assert_eq!(
        load_abandoned_row(&pool, id).await,
        AbandonedRow {
            deleted_is_null: true,
            uncommitted: true,
            delete_attempts: 1,
            last_delete_error: Some("unavailable".into()),
            has_attempt_time: true,
            expired: true,
            filename: None,
            content_type: None,
        }
    );
    assert_eq!(files.workspace_storage(f.ws).await.unwrap().used_bytes, 0);
    assert!(files.get(id, Some(f.ws)).await.unwrap().is_none());

    // verify reports the failed delete without misreporting an uncommitted row.
    let report = verify(&db, &rt, 100).await.unwrap();
    assert!(report.consistent(), "{report:?}");
    assert_eq!(report.delete_failures, 1);

    // Quota is genuinely free: a new 60 KB upload succeeds, while a second one
    // is refused by the 100 KB quota.
    let live = files
        .create(new.clone(), body(&[1u8; 60_000]))
        .await
        .unwrap();
    assert_eq!(
        files.create(new, body(&[2u8; 60_000])).await.unwrap_err(),
        FileError::QuotaExceeded
    );
    assert_eq!(
        files.workspace_storage(f.ws).await.unwrap().used_bytes,
        60_000
    );

    // Sweeper respects the 5-minute retry lease immediately after failure.
    assert_eq!(sweep_once(&db, &rt, 100).await.unwrap().claimed, 0);

    // After the lease expires, a still-failing store increments delete_attempts.
    sqlx::query(
        "UPDATE stored_files SET last_delete_attempt_at=now()-interval '6 minutes' WHERE id=$1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let retry_fail = sweep_once(&db, &rt, 100).await.unwrap();
    assert_eq!(
        (retry_fail.claimed, retry_fail.deleted, retry_fail.failed),
        (1, 0, 1)
    );
    assert!(store.head(&key).await.unwrap().is_some());

    // Once storage recovers, the sweeper deletes the blob and sets deleted_at.
    fail_deletes.store(false, Ordering::SeqCst);
    sqlx::query(
        "UPDATE stored_files SET last_delete_attempt_at=now()-interval '6 minutes' WHERE id=$1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let retry_ok = sweep_once(&db, &rt, 100).await.unwrap();
    assert_eq!(
        (retry_ok.claimed, retry_ok.deleted, retry_ok.failed),
        (1, 1, 0)
    );
    assert_eq!(store.head(&key).await.unwrap(), None);
    let (deleted, attempts): (bool, i32) = sqlx::query_as(
        "SELECT deleted_at IS NOT NULL, delete_attempts FROM stored_files WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((deleted, attempts), (true, 2));
    assert_eq!(sweep_once(&db, &rt, 100).await.unwrap().claimed, 0);
    // The committed file is untouched.
    assert!(files.get(live.id, Some(f.ws)).await.unwrap().is_some());
}

#[dbtest::test]
async fn pending_upload_drop_delete_failure_leaves_row_sweep_eligible_even_when_held(pool: PgPool) {
    use std::sync::atomic::Ordering;

    let f = fixture(pool.clone()).await;
    sqlx::query("UPDATE installation_settings SET file_user_files_enabled=true")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE workspace_type_policies SET storage_bytes=100000 WHERE kind='project'")
        .execute(&pool)
        .await
        .unwrap();
    let (rt, fail_deletes, _, delete_done) = faulty_runtime();
    let db = Store::new(pool.clone());
    let files = FileStorage::new(db.clone(), rt.clone());
    let store = rt.store().unwrap();

    let mut new = NewFile::new(Purpose::UserFile, Some(f.ws));
    new.filename = Some("dropped.bin".into());
    new.content_type = Some("text/plain".into());
    let staged = files.stage(new, body(&[9u8; 60_000])).await.unwrap();
    let (id, object_key): (Uuid, String) =
        sqlx::query_as("SELECT id,object_key FROM stored_files WHERE workspace_id=$1")
            .bind(f.ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    let key = ObjectKey::parse(&object_key).unwrap();
    assert!(store.head(&key).await.unwrap().is_some());

    // Dropping the staged handle triggers PendingUpload::drop while deletes fail.
    fail_deletes.store(true, Ordering::SeqCst);
    let notified = delete_done.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    drop(staged);
    tokio::time::timeout(std::time::Duration::from_secs(5), notified)
        .await
        .expect("PendingUpload::drop must invoke store.delete");

    // Wait for the spawned cleanup task to record the failed delete attempt.
    let mut settled = false;
    for _ in 0..100 {
        let state: (bool, i32) = sqlx::query_as(
            "SELECT deleted_at IS NOT NULL, delete_attempts FROM stored_files WHERE id=$1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        if state.0 || state.1 > 0 {
            settled = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        settled,
        "PendingUpload::drop task never updated stored_files"
    );

    assert_eq!(
        load_abandoned_row(&pool, id).await,
        AbandonedRow {
            deleted_is_null: true,
            uncommitted: true,
            delete_attempts: 1,
            last_delete_error: Some("unavailable".into()),
            has_attempt_time: true,
            expired: true,
            filename: None,
            content_type: None,
        }
    );
    assert!(store.head(&key).await.unwrap().is_some());
    assert_eq!(files.workspace_storage(f.ws).await.unwrap().used_bytes, 0);

    // Even if the workspace is under a legal hold, an uncommitted abandoned
    // upload holds no committed data and is still swept once storage recovers.
    sqlx::query("INSERT INTO legal_holds(id,workspace_id,reference) VALUES($1,$2,'CASE-987')")
        .bind(Uuid::new_v4())
        .bind(f.ws)
        .execute(&pool)
        .await
        .unwrap();
    fail_deletes.store(false, Ordering::SeqCst);
    sqlx::query(
        "UPDATE stored_files SET last_delete_attempt_at=now()-interval '6 minutes' WHERE id=$1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let report = sweep_once(&db, &rt, 100).await.unwrap();
    assert_eq!((report.claimed, report.deleted, report.failed), (1, 1, 0));
    assert_eq!(store.head(&key).await.unwrap(), None);
    let deleted: bool =
        sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM stored_files WHERE id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(deleted);
}

#[dbtest::test]
async fn commit_failure_delete_failure_leaves_row_sweep_eligible(pool: PgPool) {
    use std::sync::atomic::Ordering;

    let f = fixture(pool.clone()).await;
    sqlx::query("UPDATE installation_settings SET file_user_files_enabled=true")
        .execute(&pool)
        .await
        .unwrap();
    let (rt, fail_deletes, _, _) = faulty_runtime();
    let db = Store::new(pool.clone());
    let files = FileStorage::new(db.clone(), rt.clone());
    let store = rt.store().unwrap();

    let staged = files
        .stage(NewFile::new(Purpose::UserFile, Some(f.ws)), body(b"hello"))
        .await
        .unwrap();
    let (id, object_key): (Uuid, String) =
        sqlx::query_as("SELECT id,object_key FROM stored_files WHERE workspace_id=$1")
            .bind(f.ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    let key = ObjectKey::parse(&object_key).unwrap();

    // Simulate a sweeper/delete claim beating commit.
    sqlx::query(
        "UPDATE stored_files SET last_delete_attempt_at=now(),expires_at=now() WHERE id=$1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    fail_deletes.store(true, Ordering::SeqCst);
    assert_eq!(
        files.commit(staged, None, None).await.unwrap_err(),
        FileError::Database
    );
    let row: (bool, bool, i32, Option<String>) = sqlx::query_as(
        "SELECT deleted_at IS NULL, committed_at IS NULL, delete_attempts, last_delete_error FROM stored_files WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row, (true, true, 1, Some("unavailable".into())));
    assert!(store.head(&key).await.unwrap().is_some());

    // Storage recovers and the sweeper removes the blob.
    fail_deletes.store(false, Ordering::SeqCst);
    sqlx::query(
        "UPDATE stored_files SET last_delete_attempt_at=now()-interval '6 minutes' WHERE id=$1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let report = sweep_once(&db, &rt, 100).await.unwrap();
    assert_eq!((report.claimed, report.deleted, report.failed), (1, 1, 0));
    assert_eq!(store.head(&key).await.unwrap(), None);
}

#[dbtest::test]
async fn abandon_staged_does_not_delete_committed_object(pool: PgPool) {
    let f = fixture(pool.clone()).await;
    sqlx::query("UPDATE installation_settings SET file_user_files_enabled=true")
        .execute(&pool)
        .await
        .unwrap();
    let (rt, _, _, _) = faulty_runtime();
    let db = Store::new(pool.clone());
    let files = FileStorage::new(db, rt.clone());
    let store = rt.store().unwrap();

    let staged = files
        .stage(NewFile::new(Purpose::UserFile, Some(f.ws)), body(b"hello"))
        .await
        .unwrap();
    let (id, object_key): (Uuid, String) =
        sqlx::query_as("SELECT id,object_key FROM stored_files WHERE workspace_id=$1")
            .bind(f.ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    let key = ObjectKey::parse(&object_key).unwrap();
    assert!(store.head(&key).await.unwrap().is_some());

    // Simulate PostgreSQL having already committed the row when a drop or
    // commit fallback triggers abandon_staged.
    sqlx::query(
        "UPDATE stored_files SET committed_at=clock_timestamp(),size_bytes=5,sha256=$2 WHERE id=$1",
    )
    .bind(id)
    .bind([0u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();

    files.discard(staged).await;

    assert!(
        store.head(&key).await.unwrap().is_some(),
        "abandon_staged must not delete the object of a committed row"
    );
    let row: (bool, bool, i32) = sqlx::query_as(
        "SELECT committed_at IS NOT NULL, deleted_at IS NULL, delete_attempts FROM stored_files WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row, (true, true, 0));
}

#[dbtest::test]
async fn expired_uncommitted_row_cannot_reserve_or_commit(pool: PgPool) {
    let f = fixture(pool.clone()).await;
    sqlx::query("UPDATE installation_settings SET file_user_files_enabled=true")
        .execute(&pool)
        .await
        .unwrap();
    let (rt, _, _, _) = faulty_runtime();
    let db = Store::new(pool.clone());
    let files = FileStorage::new(db, rt.clone());
    let store = rt.store().unwrap();

    // 1. An uncommitted row whose expires_at passed cannot grow its quota
    // reservation during streaming.
    let pool_for_stream = pool.clone();
    let ws = f.ws;
    let expiring_body: ByteStream = Box::pin(futures::stream::once(async move {
        sqlx::query(
            "UPDATE stored_files SET expires_at=now()-interval '1 second' WHERE workspace_id=$1 AND committed_at IS NULL",
        )
        .bind(ws)
        .execute(&pool_for_stream)
        .await
        .unwrap();
        Ok(Bytes::from_static(b"late chunk"))
    }));
    let err = files
        .stage(NewFile::new(Purpose::UserFile, Some(f.ws)), expiring_body)
        .await
        .err()
        .expect("expired pending upload must fail quota reservation");
    assert_eq!(err, FileError::Database);

    // 2. A staged row whose expires_at passed before commit() cannot commit
    // (and is abandoned instead of leaving a committed expired row).
    let staged_expired = files
        .stage(NewFile::new(Purpose::UserFile, Some(f.ws)), body(b"abc"))
        .await
        .unwrap();
    let (id_exp, key_exp): (Uuid, String) = sqlx::query_as(
        "SELECT id,object_key FROM stored_files WHERE workspace_id=$1 AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .bind(f.ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE stored_files SET expires_at=now()-interval '1 second' WHERE id=$1")
        .bind(id_exp)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        files.commit(staged_expired, None, None).await.unwrap_err(),
        FileError::Database
    );
    let committed_exp: bool =
        sqlx::query_scalar("SELECT committed_at IS NOT NULL FROM stored_files WHERE id=$1")
            .bind(id_exp)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!committed_exp, "expired row must never be committed");
    assert_eq!(
        store
            .head(&ObjectKey::parse(&key_exp).unwrap())
            .await
            .unwrap(),
        None
    );

    // 3. A staged row older than the 1-day uncommitted cutoff cannot commit.
    let staged_old = files
        .stage(NewFile::new(Purpose::UserFile, Some(f.ws)), body(b"def"))
        .await
        .unwrap();
    let (id_old, key_old): (Uuid, String) = sqlx::query_as(
        "SELECT id,object_key FROM stored_files WHERE workspace_id=$1 AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .bind(f.ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE stored_files SET created_at=now()-interval '25 hours' WHERE id=$1")
        .bind(id_old)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        files.commit(staged_old, None, None).await.unwrap_err(),
        FileError::Database
    );
    let committed_old: bool =
        sqlx::query_scalar("SELECT committed_at IS NOT NULL FROM stored_files WHERE id=$1")
            .bind(id_old)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !committed_old,
        "stale >1 day uncommitted row must never be committed"
    );
    assert_eq!(
        store
            .head(&ObjectKey::parse(&key_old).unwrap())
            .await
            .unwrap(),
        None
    );
}
