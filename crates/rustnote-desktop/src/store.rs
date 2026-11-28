use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub const OFFLINE: &str = "offline";

#[derive(Clone, Debug)]
pub struct Workspace {
    pub id: String,
    pub label: String,
    pub endpoint: Option<String>,
    pub owner: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Note {
    pub id: String,
    pub workspace_id: String,
    pub title: String,
    pub body: String,
    pub revision: i64,
    pub remote_revision: Option<u64>,
    pub updated_at: i64,
    pub deleted: bool,
    pub conflict_of: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Asset {
    pub id: String,
    pub note_id: String,
    pub path: PathBuf,
    pub mime: String,
}

#[derive(Clone, Debug)]
pub struct OutboxItem {
    pub id: i64,
    pub workspace_id: String,
    pub note_id: String,
    pub kind: String,
    pub mutation_id: String,
    pub title: String,
    pub body: String,
    pub deleted: bool,
    pub base_revision: Option<u64>,
}

pub struct Store {
    connection: Connection,
    asset_root: PathBuf,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> rusqlite::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
        }
        let connection = Connection::open(path)?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "busy_timeout", 5000)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS workspaces (
                id TEXT PRIMARY KEY, label TEXT NOT NULL, endpoint TEXT, owner TEXT
             );
             CREATE TABLE IF NOT EXISTS notes (
                id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL REFERENCES workspaces(id),
                title TEXT NOT NULL, body TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
                remote_revision INTEGER, updated_at INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0,
                conflict_of TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_notes_workspace ON notes(workspace_id, deleted, updated_at DESC);
             CREATE TABLE IF NOT EXISTS assets (
                id TEXT NOT NULL, note_id TEXT NOT NULL REFERENCES notes(id),
                path TEXT NOT NULL, mime TEXT NOT NULL, PRIMARY KEY(note_id,id)
             );
             CREATE TABLE IF NOT EXISTS outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                workspace_id TEXT NOT NULL, note_id TEXT NOT NULL,
                kind TEXT NOT NULL, mutation_id TEXT NOT NULL, title TEXT NOT NULL,
                body TEXT NOT NULL, deleted INTEGER NOT NULL, base_revision INTEGER,
                created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_outbox_workspace ON outbox(workspace_id,id);
             CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);"
        )?;
        connection.execute(
            "INSERT OR IGNORE INTO workspaces(id,label) VALUES(?1,?2)",
            params![OFFLINE, "On this device"],
        )?;
        let asset_root = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("assets");
        fs::create_dir_all(&asset_root)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
        Ok(Self {
            connection,
            asset_root,
        })
    }

    pub fn workspaces(&self) -> rusqlite::Result<Vec<Workspace>> {
        let mut stmt = self.connection.prepare("SELECT id,label,endpoint,owner FROM workspaces ORDER BY CASE WHEN id='offline' THEN 0 ELSE 1 END,label")?;
        let result = stmt
            .query_map([], |r| {
                Ok(Workspace {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    endpoint: r.get(2)?,
                    owner: r.get(3)?,
                })
            })?
            .collect();
        result
    }

    pub fn upsert_workspace(
        &self,
        id: &str,
        label: &str,
        endpoint: &str,
        owner: &str,
    ) -> rusqlite::Result<()> {
        self.connection.execute("INSERT INTO workspaces(id,label,endpoint,owner) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET label=excluded.label,endpoint=excluded.endpoint,owner=excluded.owner", params![id,label,endpoint,owner])?;
        Ok(())
    }

    pub fn list(&self, workspace_id: &str) -> rusqlite::Result<Vec<Note>> {
        let mut stmt = self.connection.prepare("SELECT id,workspace_id,title,body,revision,remote_revision,updated_at,deleted,conflict_of FROM notes WHERE workspace_id=?1 AND deleted=0 ORDER BY updated_at DESC")?;
        let result = stmt.query_map([workspace_id], row_note)?.collect();
        result
    }

    pub fn get(&self, id: &str) -> rusqlite::Result<Option<Note>> {
        self.connection.query_row("SELECT id,workspace_id,title,body,revision,remote_revision,updated_at,deleted,conflict_of FROM notes WHERE id=?1", [id], row_note).optional()
    }

    pub fn create(&self, workspace_id: &str, title: &str) -> rusqlite::Result<Note> {
        let id = Uuid::new_v4().to_string();
        let tx = self.connection.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO notes(id,workspace_id,title,body,updated_at) VALUES(?1,?2,?3,'',?4)",
            params![id, workspace_id, title, now_ms()],
        )?;
        if workspace_id != OFFLINE {
            enqueue_inner(&tx, workspace_id, &id, "upsert")?;
        }
        tx.commit()?;
        self.get(&id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
    }

    pub fn save(&self, id: &str, title: &str, body: &str) -> rusqlite::Result<()> {
        self.save_note(id, title, body, None)?;
        Ok(())
    }

    pub fn save_draft(
        &self,
        id: &str,
        title: &str,
        body: &str,
        expected_revision: i64,
    ) -> rusqlite::Result<bool> {
        self.save_note(id, title, body, Some(expected_revision))
    }

    fn save_note(
        &self,
        id: &str,
        title: &str,
        body: &str,
        expected_revision: Option<i64>,
    ) -> rusqlite::Result<bool> {
        let tx = self.connection.unchecked_transaction()?;
        let (workspace_id, revision, deleted): (String, i64, bool) = tx.query_row(
            "SELECT workspace_id, revision, deleted FROM notes WHERE id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if expected_revision.is_some_and(|expected| expected != revision || deleted) {
            insert_conflict_copy(&tx, id, title, body)?;
            tx.commit()?;
            return Ok(false);
        }
        tx.execute(
            "UPDATE notes SET title=?2,body=?3,revision=revision+1,updated_at=?4 WHERE id=?1",
            params![id, title, body, now_ms()],
        )?;
        if workspace_id != OFFLINE {
            enqueue_inner(&tx, &workspace_id, id, "upsert")?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn delete(&self, id: &str) -> rusqlite::Result<()> {
        let tx = self.connection.unchecked_transaction()?;
        let workspace_id: String =
            tx.query_row("SELECT workspace_id FROM notes WHERE id=?1", [id], |r| {
                r.get(0)
            })?;
        tx.execute(
            "UPDATE notes SET deleted=1,revision=revision+1,updated_at=?2 WHERE id=?1",
            params![id, now_ms()],
        )?;
        if workspace_id != OFFLINE {
            enqueue_inner(&tx, &workspace_id, id, "delete")?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn copy_to(&self, note: &Note, workspace_id: &str) -> rusqlite::Result<Note> {
        let id = Uuid::new_v4().to_string();
        let tx = self.connection.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO notes(id,workspace_id,title,body,updated_at) VALUES(?1,?2,?3,?4,?5)",
            params![id, workspace_id, note.title, note.body, now_ms()],
        )?;
        tx.execute("INSERT INTO assets(id,note_id,path,mime) SELECT id,?2,path,mime FROM assets WHERE note_id=?1",params![note.id,id])?;
        if workspace_id != OFFLINE {
            enqueue_inner(&tx, workspace_id, &id, "upsert")?;
        }
        tx.commit()?;
        self.get(&id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
    }

    pub fn add_image(&self, note_id: &str, bytes: &[u8], mime: &str) -> rusqlite::Result<Asset> {
        let ext = match mime {
            "image/png" => "png",
            "image/jpeg" => "jpg",
            _ => return Err(rusqlite::Error::InvalidParameterName(mime.to_owned())),
        };
        if bytes.len() as u64 > rustnote_core::MAX_IMAGE_BYTES {
            return Err(rusqlite::Error::InvalidParameterName(
                "image too large".into(),
            ));
        }
        let id = format!("{:x}", Sha256::digest(bytes));
        let path = self.asset_root.join(format!("{id}.{ext}"));
        fs::write(&path, bytes).map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
        self.connection.execute(
            "INSERT OR IGNORE INTO assets(id,note_id,path,mime) VALUES(?1,?2,?3,?4)",
            params![id, note_id, path.to_string_lossy(), mime],
        )?;
        Ok(Asset {
            id,
            note_id: note_id.to_owned(),
            path,
            mime: mime.to_owned(),
        })
    }

    pub fn assets(&self, note_id: &str) -> rusqlite::Result<Vec<Asset>> {
        let mut stmt = self
            .connection
            .prepare("SELECT id,note_id,path,mime FROM assets WHERE note_id=?1")?;
        let result = stmt
            .query_map([note_id], |r| {
                Ok(Asset {
                    id: r.get(0)?,
                    note_id: r.get(1)?,
                    path: PathBuf::from(r.get::<_, String>(2)?),
                    mime: r.get(3)?,
                })
            })?
            .collect();
        result
    }

    pub fn enqueue(&self, workspace_id: &str, note_id: &str, kind: &str) -> rusqlite::Result<()> {
        enqueue_inner(&self.connection, workspace_id, note_id, kind)
    }

    pub fn pending(&self, workspace_id: &str) -> rusqlite::Result<Vec<OutboxItem>> {
        let mut stmt=self.connection.prepare("SELECT id,workspace_id,note_id,kind,mutation_id,title,body,deleted,base_revision FROM outbox WHERE workspace_id=?1 ORDER BY id")?;
        let result = stmt
            .query_map([workspace_id], |r| {
                Ok(OutboxItem {
                    id: r.get(0)?,
                    workspace_id: r.get(1)?,
                    note_id: r.get(2)?,
                    kind: r.get(3)?,
                    mutation_id: r.get(4)?,
                    title: r.get(5)?,
                    body: r.get(6)?,
                    deleted: r.get::<_, i64>(7)? != 0,
                    base_revision: r.get(8)?,
                })
            })?
            .collect();
        result
    }

    pub fn ack(&self, id: i64) -> rusqlite::Result<()> {
        self.connection
            .execute("DELETE FROM outbox WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn set_outbox_base(&self, id: i64, revision: u64) -> rusqlite::Result<()> {
        self.connection.execute(
            "UPDATE outbox SET base_revision=?2 WHERE id=?1 AND base_revision IS NULL",
            params![id, revision],
        )?;
        Ok(())
    }

    pub fn clear_pending_note(&self, workspace_id: &str, note_id: &str) -> rusqlite::Result<()> {
        self.connection.execute(
            "DELETE FROM outbox WHERE workspace_id=?1 AND note_id=?2",
            params![workspace_id, note_id],
        )?;
        Ok(())
    }

    pub fn setting(&self, key: &str) -> rusqlite::Result<Option<String>> {
        self.connection
            .query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> rusqlite::Result<()> {
        self.connection.execute("INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![key,value])?;
        Ok(())
    }

    pub fn ack_written(
        &self,
        outbox_id: i64,
        note_id: &str,
        revision: u64,
    ) -> rusqlite::Result<()> {
        let tx = self.connection.unchecked_transaction()?;
        tx.execute(
            "UPDATE notes SET remote_revision=MAX(COALESCE(remote_revision,0),?2) WHERE id=?1",
            params![note_id, revision],
        )?;
        tx.execute("DELETE FROM outbox WHERE id=?1", [outbox_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn apply_remote(
        &self,
        workspace_id: &str,
        remote: &rustnote_core::Note,
    ) -> rusqlite::Result<bool> {
        let tx = self.connection.unchecked_transaction()?;
        if let Some((existing_workspace, revision)) = tx
            .query_row(
                "SELECT workspace_id,remote_revision FROM notes WHERE id=?1",
                [&remote.id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<u64>>(1)?)),
            )
            .optional()?
        {
            if existing_workspace != workspace_id {
                return Err(rusqlite::Error::InvalidParameterName(
                    "Remote note ID belongs to another workspace".into(),
                ));
            }
            if revision.is_some_and(|r| r >= remote.revision) {
                return Ok(false);
            }
        }
        let pending: i64 = tx.query_row(
            "SELECT COUNT(*) FROM outbox WHERE workspace_id=?1 AND note_id=?2",
            params![workspace_id, remote.id],
            |r| r.get(0),
        )?;
        if pending > 0 {
            return Ok(false);
        }
        tx.execute("INSERT INTO notes(id,workspace_id,title,body,revision,remote_revision,updated_at,deleted) VALUES(?1,?2,?3,?4,1,?5,?6,?7)
        ON CONFLICT(id) DO UPDATE SET title=excluded.title,body=excluded.body,revision=notes.revision+1,remote_revision=excluded.remote_revision,updated_at=excluded.updated_at,deleted=excluded.deleted WHERE notes.workspace_id=excluded.workspace_id",
        params![remote.id,workspace_id,remote.title,remote.body,remote.revision,now_ms(),remote.deleted as i64])?;
        tx.commit()?;
        Ok(true)
    }

    pub fn resolve_conflict(
        &self,
        workspace_id: &str,
        remote: &rustnote_core::Note,
    ) -> rusqlite::Result<String> {
        let tx = self.connection.unchecked_transaction()?;
        let local=tx.query_row("SELECT id,workspace_id,title,body,revision,remote_revision,updated_at,deleted,conflict_of FROM notes WHERE id=?1",[&remote.id],row_note)?;
        if local.workspace_id != workspace_id {
            return Err(rusqlite::Error::InvalidParameterName(
                "Remote note ID belongs to another workspace".into(),
            ));
        }
        let copy_id = insert_conflict_copy(&tx, &local.id, &local.title, &local.body)?;
        tx.execute(
            "DELETE FROM outbox WHERE workspace_id=?1 AND note_id=?2",
            params![workspace_id, remote.id],
        )?;
        tx.execute("UPDATE notes SET title=?2,body=?3,revision=revision+1,remote_revision=?4,updated_at=?5,deleted=?6 WHERE id=?1 AND workspace_id=?7",params![remote.id,remote.title,remote.body,remote.revision,now_ms(),remote.deleted as i64,workspace_id])?;
        tx.commit()?;
        Ok(copy_id)
    }
}

fn insert_conflict_copy(
    connection: &Connection,
    original: &str,
    title: &str,
    body: &str,
) -> rusqlite::Result<String> {
    let copy_id = Uuid::new_v4().to_string();
    connection.execute(
        "INSERT INTO notes(id,workspace_id,title,body,updated_at,conflict_of) VALUES(?1,?2,?3,?4,?5,?6)",
        params![copy_id, OFFLINE, title, body, now_ms(), original],
    )?;
    connection.execute(
        "INSERT INTO assets(id,note_id,path,mime) SELECT id,?2,path,mime FROM assets WHERE note_id=?1",
        params![original, copy_id],
    )?;
    Ok(copy_id)
}

fn enqueue_inner(
    connection: &Connection,
    workspace_id: &str,
    note_id: &str,
    kind: &str,
) -> rusqlite::Result<()> {
    let (title, body, deleted): (String, String, i64) = connection.query_row(
        "SELECT title,body,deleted FROM notes WHERE id=?1 AND workspace_id=?2",
        params![note_id, workspace_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    connection.execute("INSERT INTO outbox(workspace_id,note_id,kind,mutation_id,title,body,deleted,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![workspace_id,note_id,kind,Uuid::new_v4().to_string(),title,body,deleted,now_ms()])?;
    Ok(())
}

fn row_note(r: &rusqlite::Row<'_>) -> rusqlite::Result<Note> {
    Ok(Note {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        title: r.get(2)?,
        body: r.get(3)?,
        revision: r.get(4)?,
        remote_revision: r.get(5)?,
        updated_at: r.get(6)?,
        deleted: r.get::<_, i64>(7)? != 0,
        conflict_of: r.get(8)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_note_persists_and_cloud_copy_is_explicit() {
        let path = std::env::temp_dir().join(format!("rustnote-test-{}.db", Uuid::new_v4()));
        let store = Store::open(&path).unwrap();
        let note = store.create(OFFLINE, "Xin chào").unwrap();
        store
            .save(&note.id, "Xin chào", "Nội dung **đậm**")
            .unwrap();
        store
            .upsert_workspace("cloud:abc", "Cloud", "https://example.com", "u1")
            .unwrap();
        let copy = store
            .copy_to(&store.get(&note.id).unwrap().unwrap(), "cloud:abc")
            .unwrap();
        assert_ne!(note.id, copy.id);
        assert_eq!(store.list(OFFLINE).unwrap().len(), 1);
        assert_eq!(store.pending("cloud:abc").unwrap().len(), 1);
        drop(store);
        let reopened = Store::open(&path).unwrap();
        assert_eq!(
            reopened.get(&note.id).unwrap().unwrap().body,
            "Nội dung **đậm**"
        );
    }

    #[test]
    fn remote_changes_cannot_cross_workspaces_and_conflicts_keep_both_versions() {
        let path = std::env::temp_dir().join(format!("rustnote-isolation-{}.db", Uuid::new_v4()));
        let store = Store::open(&path).unwrap();
        store
            .upsert_workspace("cloud:one", "One", "https://one.example", "u1")
            .unwrap();
        store
            .upsert_workspace("cloud:two", "Two", "https://two.example", "u2")
            .unwrap();
        let first = store.create("cloud:one", "Local").unwrap();
        let remote = rustnote_core::Note {
            id: first.id.clone(),
            title: "Remote".into(),
            body: "new".into(),
            attachments: Vec::new(),
            revision: 2,
            deleted: false,
        };
        assert!(store.apply_remote("cloud:two", &remote).is_err());
        assert_eq!(store.get(&first.id).unwrap().unwrap().title, "Local");
        store.save(&first.id, "Local edits", "draft").unwrap();
        let copy_id = store.resolve_conflict("cloud:one", &remote).unwrap();
        assert_eq!(store.get(&copy_id).unwrap().unwrap().body, "draft");
        assert_eq!(store.get(&first.id).unwrap().unwrap().body, "new");
        assert!(store.pending("cloud:one").unwrap().is_empty());
    }

    #[test]
    fn a_remote_pull_preserves_an_open_stale_draft_as_a_local_copy() {
        let temporary = tempfile::tempdir().unwrap();
        let store = Store::open(temporary.path().join("notes.db")).unwrap();
        store
            .upsert_workspace("cloud:one", "Cloud", "https://example.com", "owner")
            .unwrap();
        let note_id = Uuid::new_v4().to_string();
        let mut remote = rustnote_core::Note {
            id: note_id.clone(),
            title: "Title".into(),
            body: "First version".into(),
            attachments: Vec::new(),
            revision: 1,
            deleted: false,
        };
        store.apply_remote("cloud:one", &remote).unwrap();
        let opened = store.get(&note_id).unwrap().unwrap();
        remote.body = "Remote edit".into();
        remote.revision = 2;
        store.apply_remote("cloud:one", &remote).unwrap();
        assert!(!store
            .save_draft(&note_id, "Title", "Local edit", opened.revision)
            .unwrap());
        assert_eq!(store.get(&note_id).unwrap().unwrap().body, "Remote edit");
        assert_eq!(store.list(OFFLINE).unwrap()[0].body, "Local edit");
        assert!(store.pending("cloud:one").unwrap().is_empty());
    }
}
