CREATE TABLE IF NOT EXISTS notes (
  owner_sub TEXT NOT NULL,
  id TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '',
  attachments_json TEXT NOT NULL DEFAULT '[]',
  revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
  deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
  last_mutation_id TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY (owner_sub, id)
);

CREATE TABLE IF NOT EXISTS changes (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_sub TEXT NOT NULL,
  note_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS changes_owner_seq ON changes(owner_sub, seq);

CREATE TRIGGER IF NOT EXISTS notes_insert_change AFTER INSERT ON notes BEGIN
  INSERT INTO changes(owner_sub, note_id, revision) VALUES (NEW.owner_sub, NEW.id, NEW.revision);
END;
CREATE TRIGGER IF NOT EXISTS notes_update_change AFTER UPDATE ON notes BEGIN
  INSERT INTO changes(owner_sub, note_id, revision) VALUES (NEW.owner_sub, NEW.id, NEW.revision);
END;

CREATE TABLE IF NOT EXISTS mutations (
  owner_sub TEXT NOT NULL,
  mutation_id TEXT NOT NULL,
  note_id TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY (owner_sub, mutation_id)
);

CREATE TABLE IF NOT EXISTS image_blobs (
  owner_sub TEXT NOT NULL,
  digest TEXT NOT NULL,
  media_type TEXT NOT NULL CHECK (media_type IN ('image/png', 'image/jpeg')),
  size INTEGER NOT NULL CHECK (size > 0 AND size <= 5242880),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY (owner_sub, digest)
);

CREATE TABLE IF NOT EXISTS shares (
  id TEXT PRIMARY KEY,
  owner_sub TEXT NOT NULL,
  note_id TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('read_only', 'editable')),
  password_salt TEXT,
  password_hash TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  FOREIGN KEY (owner_sub, note_id) REFERENCES notes(owner_sub, id)
);
CREATE INDEX IF NOT EXISTS shares_owner_note ON shares(owner_sub, note_id);

CREATE TABLE IF NOT EXISTS rate_limits (
  scope TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY(scope, window_start)
);
