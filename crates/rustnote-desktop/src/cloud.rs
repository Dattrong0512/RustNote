use crate::store::{Store, OFFLINE};
use rustnote_cloud_client::{managed, Client, Error};
use rustnote_core::{
    attachment_digests, Attachment, Identity, NoteWrite, PasswordChange, ShareInput, ShareLink,
    ShareMode,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    sync::Arc,
    thread,
    time::Duration,
};

pub enum CloudCommand {
    Restore,
    SignIn {
        account: Option<String>,
        attempt: Arc<AtomicBool>,
    },
    ActivateSignIn(Arc<AtomicBool>),
    CancelSignIn,
    LegacySignIn(String),
    SignOut,
    Sync(String),
    ListLinks(String),
    CreateLink {
        note_id: String,
        editable: bool,
        password: PasswordChange,
    },
    UpdateLink {
        note_id: String,
        link_id: String,
        editable: bool,
        password: PasswordChange,
    },
    RevokeLink {
        note_id: String,
        link_id: String,
    },
}

pub enum CloudEvent {
    LoginProgress(Arc<AtomicBool>, managed::LoginProgress),
    SignInReady(Arc<AtomicBool>),
    AccountError(Option<Arc<AtomicBool>>, String),
    Accounts(Arc<AtomicBool>, Vec<managed::Account>),
    SignedIn {
        workspace_id: String,
        label: String,
        open_workspace: bool,
    },
    SignedOut,
    Synced {
        workspace_id: String,
        conflicts: usize,
        skipped: usize,
    },
    Links(String, Vec<ShareLink>),
    Shared(String, ShareLink),
    Updated(String, ShareLink),
    Revoked(String, String),
    Error(String),
}

pub struct CloudWorker {
    tx: Sender<CloudCommand>,
    rx: Receiver<CloudEvent>,
}

struct PendingSignIn {
    attempt: Arc<AtomicBool>,
    client: Client,
    identity: Identity,
    account_id: String,
}

impl CloudWorker {
    pub fn spawn(db_path: PathBuf, ctx: eframe::egui::Context) -> Self {
        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        thread::spawn(move || {
            let tool_dir = db_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("cloud-tools");
            // The login may have been abandoned before an account was chosen.
            managed::logout(&tool_dir);
            let mut store = match Store::open(db_path) {
                Ok(s) => s,
                Err(e) => {
                    let _ = event_tx.send(CloudEvent::Error(e.to_string()));
                    return;
                }
            };
            let mut client: Option<Client> = None;
            let mut pending_sign_in: Option<PendingSignIn> = None;
            let mut active_workspace: Option<String> = None;
            let mut retry_restore = true;
            loop {
                let command = match command_rx.recv_timeout(Duration::from_secs(30)) {
                    Ok(command) => command,
                    Err(RecvTimeoutError::Timeout) => match active_workspace.clone() {
                        Some(id) => CloudCommand::Sync(id),
                        None if retry_restore => CloudCommand::Restore,
                        None => continue,
                    },
                    Err(RecvTimeoutError::Disconnected) => break,
                };
                let event = match command {
                    CloudCommand::Restore => {
                        match (
                            store.setting("cloud_endpoint"),
                            store.setting("cloud_subject"),
                        ) {
                            (Ok(Some(endpoint)), Ok(Some(subject)))
                                if !endpoint.is_empty() && !subject.is_empty() =>
                            {
                                match Client::new(&endpoint).and_then(|mut c| {
                                    let identity = c.restore(&subject)?;
                                    Ok((c, identity))
                                }) {
                                    Ok((c, identity)) => {
                                        let id = workspace_id(c.endpoint(), &identity.subject);
                                        let label = identity.email.clone();
                                        let _ = store.upsert_workspace(
                                            &id,
                                            &label,
                                            c.endpoint(),
                                            &identity.subject,
                                        );
                                        client = Some(c);
                                        active_workspace = Some(id.clone());
                                        Some(CloudEvent::SignedIn {
                                            workspace_id: id,
                                            label,
                                            open_workspace: false,
                                        })
                                    }
                                    Err(Error::Unauthorized) => {
                                        retry_restore = false;
                                        None
                                    }
                                    Err(_) => None,
                                }
                            }
                            _ => {
                                retry_restore = false;
                                None
                            }
                        }
                    }
                    CloudCommand::SignIn { account, attempt } => {
                        if client.is_some() {
                            continue;
                        }
                        let result = if let Some(account_id) = account {
                            managed::connect(&tool_dir, &account_id, &attempt)
                        } else {
                            let preferred = store
                                .setting("cloud_account_id")
                                .ok()
                                .flatten()
                                .filter(|id| !id.is_empty());
                            managed::sign_in(
                                &tool_dir,
                                preferred.as_deref(),
                                &attempt,
                                |progress| {
                                    let _ = event_tx.send(CloudEvent::LoginProgress(
                                        Arc::clone(&attempt),
                                        progress,
                                    ));
                                    ctx.request_repaint();
                                },
                            )
                        };
                        let cancelled = attempt.load(Ordering::Relaxed);
                        match result {
                            Ok(None) => None,
                            Ok(Some(managed::SignIn::ChooseAccount(_))) if cancelled => {
                                managed::logout(&tool_dir);
                                None
                            }
                            Ok(Some(managed::SignIn::ChooseAccount(accounts))) => {
                                Some(CloudEvent::Accounts(attempt, accounts))
                            }
                            Ok(Some(managed::SignIn::Connected { .. })) if cancelled => None,
                            Ok(Some(managed::SignIn::Connected {
                                client: c,
                                identity,
                                account_id,
                            })) => {
                                pending_sign_in = Some(PendingSignIn {
                                    attempt: Arc::clone(&attempt),
                                    client: c,
                                    identity,
                                    account_id,
                                });
                                Some(CloudEvent::SignInReady(attempt))
                            }
                            Err(_) if cancelled => None,
                            Err(e) => Some(CloudEvent::AccountError(Some(attempt), e.to_string())),
                        }
                    }
                    CloudCommand::ActivateSignIn(attempt) => {
                        let Some(PendingSignIn {
                            client: c,
                            identity,
                            account_id,
                            ..
                        }) = pending_sign_in
                            .take_if(|pending| Arc::ptr_eq(&attempt, &pending.attempt))
                        else {
                            continue;
                        };
                        // Activation and dismissal both claim the same pending attempt.
                        if attempt.swap(true, Ordering::Relaxed) {
                            continue;
                        }
                        let id = workspace_id(c.endpoint(), &identity.subject);
                        let label = identity.email.clone();
                        let _ =
                            store.upsert_workspace(&id, &label, c.endpoint(), &identity.subject);
                        let _ = store.set_setting("cloud_endpoint", c.endpoint());
                        let _ = store.set_setting("cloud_subject", &identity.subject);
                        let _ = store.set_setting("cloud_account_id", &account_id);
                        c.remember_session();
                        client = Some(c);
                        active_workspace = Some(id.clone());
                        Some(CloudEvent::SignedIn {
                            workspace_id: id,
                            label,
                            open_workspace: true,
                        })
                    }
                    CloudCommand::LegacySignIn(endpoint) => {
                        match Client::new(&endpoint).and_then(|mut c| {
                            let identity = c.sign_in()?;
                            Ok((c, identity))
                        }) {
                            Ok((c, identity)) => {
                                let id = workspace_id(c.endpoint(), &identity.subject);
                                let label = identity.email.clone();
                                let _ = store.upsert_workspace(
                                    &id,
                                    &label,
                                    c.endpoint(),
                                    &identity.subject,
                                );
                                let _ = store.set_setting("cloud_endpoint", c.endpoint());
                                let _ = store.set_setting("cloud_subject", &identity.subject);
                                let _ = store.set_setting("cloud_account_id", "");
                                client = Some(c);
                                active_workspace = Some(id.clone());
                                Some(CloudEvent::SignedIn {
                                    workspace_id: id,
                                    label,
                                    open_workspace: true,
                                })
                            }
                            Err(e) => Some(CloudEvent::AccountError(None, e.to_string())),
                        }
                    }
                    CloudCommand::CancelSignIn => {
                        pending_sign_in = None;
                        managed::logout(&tool_dir);
                        None
                    }
                    CloudCommand::SignOut => {
                        managed::logout(&tool_dir);
                        if let Some(mut c) = client.take() {
                            c.sign_out();
                        } else if let (Ok(Some(endpoint)), Ok(Some(subject))) = (
                            store.setting("cloud_endpoint"),
                            store.setting("cloud_subject"),
                        ) {
                            if let Ok(c) = Client::new(&endpoint) {
                                c.forget_credentials(&subject);
                            }
                        }
                        active_workspace = None;
                        retry_restore = false;
                        let _ = store.set_setting("cloud_endpoint", "");
                        let _ = store.set_setting("cloud_subject", "");
                        let _ = store.set_setting("cloud_account_id", "");
                        Some(CloudEvent::SignedOut)
                    }
                    CloudCommand::Sync(workspace_id) => match (&mut client, &active_workspace) {
                        (Some(c), Some(active)) if active == &workspace_id => {
                            match sync(&mut store, c, &workspace_id) {
                                Ok((conflicts, skipped)) => Some(CloudEvent::Synced {
                                    workspace_id,
                                    conflicts,
                                    skipped,
                                }),
                                Err(e) => Some(CloudEvent::Error(e)),
                            }
                        }
                        _ => None,
                    },
                    CloudCommand::ListLinks(note_id) => Some(
                        share_client(&store, &mut client, active_workspace.as_deref(), &note_id)
                            .and_then(|client| client.links(&note_id))
                            .map_or_else(
                                |error| CloudEvent::Error(error.to_string()),
                                |links| CloudEvent::Links(note_id, links),
                            ),
                    ),
                    CloudCommand::CreateLink {
                        note_id,
                        editable,
                        password,
                    } => {
                        let input = ShareInput {
                            mode: if editable {
                                ShareMode::Editable
                            } else {
                                ShareMode::ReadOnly
                            },
                            password,
                        };
                        Some(
                            share_client(
                                &store,
                                &mut client,
                                active_workspace.as_deref(),
                                &note_id,
                            )
                            .and_then(|client| client.create_link(&note_id, &input))
                            .map_or_else(
                                |error| CloudEvent::Error(error.to_string()),
                                |link| CloudEvent::Shared(note_id, link),
                            ),
                        )
                    }
                    CloudCommand::UpdateLink {
                        note_id,
                        link_id,
                        editable,
                        password,
                    } => {
                        let input = ShareInput {
                            mode: if editable {
                                ShareMode::Editable
                            } else {
                                ShareMode::ReadOnly
                            },
                            password,
                        };
                        Some(
                            share_client(
                                &store,
                                &mut client,
                                active_workspace.as_deref(),
                                &note_id,
                            )
                            .and_then(|client| client.update_link(&note_id, &link_id, &input))
                            .map_or_else(
                                |error| CloudEvent::Error(error.to_string()),
                                |link| CloudEvent::Updated(note_id, link),
                            ),
                        )
                    }
                    CloudCommand::RevokeLink { note_id, link_id } => Some(
                        share_client(&store, &mut client, active_workspace.as_deref(), &note_id)
                            .and_then(|client| client.revoke_link(&note_id, &link_id))
                            .map_or_else(
                                |error| CloudEvent::Error(error.to_string()),
                                |()| CloudEvent::Revoked(note_id, link_id),
                            ),
                    ),
                };
                if let Some(event) = event {
                    let _ = event_tx.send(event);
                    ctx.request_repaint();
                }
            }
        });
        Self {
            tx: command_tx,
            rx: event_rx,
        }
    }
    pub fn send(&self, command: CloudCommand) {
        let _ = self.tx.send(command);
    }
    pub fn try_recv(&self) -> Option<CloudEvent> {
        self.rx.try_recv().ok()
    }
}

fn workspace_id(endpoint: &str, subject: &str) -> String {
    format!(
        "cloud:{:x}",
        Sha256::digest(format!("{endpoint}\0{subject}"))
    )[..22]
        .to_owned()
}

fn share_client<'a>(
    store: &Store,
    client: &'a mut Option<Client>,
    active_workspace: Option<&str>,
    note_id: &str,
) -> Result<&'a mut Client, Error> {
    let note = store
        .get(note_id)
        .map_err(|error| Error::Other(error.to_string()))?
        .filter(|note| !note.deleted)
        .ok_or(Error::NotFound)?;
    if active_workspace != Some(note.workspace_id.as_str()) {
        return Err(Error::Other(
            "Sign in to this note's cloud workspace to manage links".into(),
        ));
    }
    client.as_mut().ok_or(Error::Unauthorized)
}

fn sync(
    store: &mut Store,
    client: &mut Client,
    workspace_id: &str,
) -> Result<(usize, usize), String> {
    if workspace_id == OFFLINE {
        return Ok((0, 0));
    }
    let mut conflicts = 0;
    let mut conflicted = HashSet::new();
    let mut failed = HashSet::new();
    let mut skipped = 0;
    for item in store.pending(workspace_id).map_err(|e| e.to_string())? {
        if conflicted.contains(&item.note_id) || failed.contains(&item.note_id) {
            continue;
        }
        let attempt = (|| -> Result<(), String> {
            let note = store
                .get(&item.note_id)
                .map_err(|e| e.to_string())?
                .ok_or("Pending note missing")?;
            let base = if let Some(base) = item.base_revision {
                base
            } else {
                let revision = note.remote_revision.unwrap_or(0);
                store
                    .set_outbox_base(item.id, revision)
                    .map_err(|e| e.to_string())?;
                revision
            };
            let assets = store.assets(&item.note_id).map_err(|e| e.to_string())?;
            let referenced = attachment_digests(&item.body);
            let mut attachments = Vec::new();
            for digest in referenced {
                let asset = assets
                    .iter()
                    .find(|a| a.id == digest)
                    .ok_or_else(|| format!("Missing image: {digest}"))?;
                let bytes = fs::read(&asset.path).map_err(|e| e.to_string())?;
                let attachment = Attachment {
                    digest: asset.id.clone(),
                    media_type: asset.mime.clone(),
                    size: bytes.len() as u64,
                };
                client
                    .upload_image(&item.note_id, &attachment, &bytes)
                    .map_err(|e| e.to_string())?;
                attachments.push(attachment);
            }
            let write = NoteWrite {
                mutation_id: item.mutation_id.clone(),
                base_revision: base,
                title: item.title.clone(),
                body: item.body.clone(),
                attachments,
                deleted: item.deleted,
            };
            match client.write_note(&item.note_id, &write) {
                Ok(remote) => {
                    store
                        .ack_written(item.id, &item.note_id, remote.revision)
                        .map_err(|e| e.to_string())?;
                }
                Err(Error::Conflict(remote)) => {
                    store
                        .resolve_conflict(workspace_id, &remote)
                        .map_err(|e| e.to_string())?;
                    download_images(store, client, &remote)?;
                    conflicted.insert(item.note_id.clone());
                    conflicts += 1;
                }
                Err(e) => return Err(e.to_string()),
            }
            Ok(())
        })();
        if let Err(message) = attempt {
            if message.contains("Could not reach")
                || message.contains("Sign in")
                || message.contains("Too many requests")
            {
                return Err(message);
            }
            skipped += 1;
            failed.insert(item.note_id.clone());
        }
    }
    let cursor_key = format!("cursor:{workspace_id}");
    let mut cursor = store
        .setting(&cursor_key)
        .map_err(|e| e.to_string())?
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    loop {
        let page = client.notes(cursor).map_err(|e| e.to_string())?;
        for remote in &page.notes {
            if store
                .pending(workspace_id)
                .map_err(|e| e.to_string())?
                .iter()
                .any(|p| p.note_id == remote.id)
            {
                continue;
            }
            let applied = store
                .apply_remote(workspace_id, remote)
                .map_err(|e| e.to_string())?;
            if applied
                || store
                    .get(&remote.id)
                    .map_err(|e| e.to_string())?
                    .is_some_and(|n| {
                        n.workspace_id == workspace_id && n.remote_revision == Some(remote.revision)
                    })
            {
                download_images(store, client, remote).map_err(|e| e.to_string())?;
            }
        }
        if page.next_cursor == cursor {
            break;
        }
        cursor = page.next_cursor;
        store
            .set_setting(&cursor_key, &cursor.to_string())
            .map_err(|e| e.to_string())?;
        if !page.has_more {
            break;
        }
    }
    Ok((conflicts, skipped))
}

fn download_images(
    store: &Store,
    client: &mut Client,
    note: &rustnote_core::Note,
) -> Result<(), String> {
    if note.deleted {
        return Ok(());
    }
    let existing = store.assets(&note.id).map_err(|e| e.to_string())?;
    for attachment in &note.attachments {
        if existing.iter().any(|a| a.id == attachment.digest) {
            continue;
        }
        let bytes = client
            .download_image(&note.id, attachment)
            .map_err(|e| e.to_string())?;
        store
            .add_image(&note.id, &bytes, &attachment.media_type)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
