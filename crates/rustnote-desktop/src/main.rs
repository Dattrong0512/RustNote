#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cloud;
mod export;
mod store;
mod style;

use cloud::{CloudCommand, CloudEvent, CloudWorker};
use eframe::egui;
use eframe::egui::{
    text::{CCursor, CCursorRange},
    Id,
};
use egui_commonmark::{CommonMarkCache, CommonMarkViewer};
use rustnote_cloud_client::managed::{Account, LoginProgress};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use store::{Note, Store, Workspace, OFFLINE};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Language {
    English,
    Vietnamese,
}
impl Language {
    fn from_setting(value: Option<String>) -> Self {
        if value.as_deref() == Some("vi") {
            Self::Vietnamese
        } else {
            Self::English
        }
    }
    fn code(self) -> &'static str {
        if self == Self::Vietnamese {
            "vi"
        } else {
            "en"
        }
    }
    fn text(self, en: &'static str, vi: &'static str) -> &'static str {
        if self == Self::Vietnamese {
            vi
        } else {
            en
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Theme {
    Dark,
    Light,
}
impl Theme {
    fn from_setting(value: Option<String>) -> Self {
        if value.as_deref() == Some("dark") {
            Self::Dark
        } else {
            Self::Light
        }
    }
    fn code(self) -> &'static str {
        if self == Self::Dark {
            "dark"
        } else {
            "light"
        }
    }
}

struct App {
    store: Store,
    cloud: CloudWorker,
    workspaces: Vec<Workspace>,
    workspace: String,
    notes: Vec<Note>,
    selected: Option<String>,
    cloud_workspace: Option<String>,
    title: String,
    body: String,
    dirty: bool,
    editor_revision: i64,
    last_edit: Instant,
    language: Language,
    theme: Theme,
    preview: bool,
    cache: CommonMarkCache,
    message: String,
    endpoint_input: String,
    cloud_accounts: Vec<Account>,
    cloud_login: Option<PendingCloudLogin>,
    cloud_busy: bool,
    show_account: bool,
    show_shares: bool,
    share_password: String,
    share_password_action: u8,
    share_editable: bool,
    share_links: Vec<rustnote_core::ShareLink>,
    pending_image: Option<(u32, u32, Vec<u8>)>,
}

struct PendingCloudLogin {
    cancelled: Arc<AtomicBool>,
    progress: Option<LoginProgress>,
}

impl Drop for App {
    fn drop(&mut self) {
        if let Some(login) = &self.cloud_login {
            login.cancelled.store(true, Ordering::Relaxed);
        }
    }
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, db_path: PathBuf) -> Result<Self, String> {
        let store = Store::open(&db_path).map_err(|e| e.to_string())?;
        let language =
            Language::from_setting(store.setting("language").map_err(|e| e.to_string())?);
        let theme = Theme::from_setting(store.setting("theme").map_err(|e| e.to_string())?);
        setup_fonts(&cc.egui_ctx);
        egui_extras::install_image_loaders(&cc.egui_ctx);
        let cloud = CloudWorker::spawn(db_path.clone(), cc.egui_ctx.clone());
        let endpoint_input = store
            .setting("cloud_endpoint")
            .ok()
            .flatten()
            .unwrap_or_default();
        let last_workspace = store
            .setting("last_workspace")
            .ok()
            .flatten()
            .unwrap_or_else(|| OFFLINE.into());
        let mut app = Self {
            workspaces: Vec::new(),
            workspace: last_workspace,
            notes: Vec::new(),
            selected: None,
            cloud_workspace: None,
            title: String::new(),
            body: String::new(),
            dirty: false,
            editor_revision: 0,
            last_edit: Instant::now(),
            language,
            theme,
            preview: false,
            cache: CommonMarkCache::default(),
            message: String::new(),
            endpoint_input,
            cloud_accounts: Vec::new(),
            cloud_login: None,
            cloud_busy: false,
            show_account: false,
            show_shares: false,
            share_password: String::new(),
            share_password_action: 0,
            share_editable: false,
            share_links: Vec::new(),
            pending_image: None,
            store,
            cloud,
        };
        app.refresh_workspaces();
        if !app.workspaces.iter().any(|ws| ws.id == app.workspace) {
            app.workspace = OFFLINE.into();
        }
        app.refresh_notes();
        app.cloud.send(CloudCommand::Restore);
        Ok(app)
    }

    fn t(&self, en: &'static str, vi: &'static str) -> &'static str {
        self.language.text(en, vi)
    }
    fn status(&mut self, text: impl Into<String>) {
        self.message = text.into();
    }
    fn refresh_workspaces(&mut self) {
        match self.store.workspaces() {
            Ok(v) => self.workspaces = v,
            Err(e) => self.status(e.to_string()),
        }
    }
    fn refresh_notes(&mut self) {
        match self.store.list(&self.workspace) {
            Ok(v) => self.notes = v,
            Err(e) => self.status(e.to_string()),
        }
    }
    fn selected_note(&self) -> Option<&Note> {
        self.notes
            .iter()
            .find(|n| Some(&n.id) == self.selected.as_ref())
    }
    fn save(&mut self) {
        if !self.dirty {
            return;
        }
        if let Some(id) = self.selected.clone() {
            if let Err(message) = rustnote_core::validate_note_text(&self.title, &self.body) {
                self.status(message);
                return;
            }
            match self
                .store
                .save_draft(&id, &self.title, &self.body, self.editor_revision)
            {
                Ok(saved) => {
                    self.dirty = false;
                    self.refresh_notes();
                    if let Ok(Some(note)) = self.store.get(&id) {
                        self.editor_revision = note.revision;
                        if !saved {
                            self.title = note.title;
                            self.body = note.body;
                            self.status(self.t(
                                "Your draft was saved as a conflict copy on this device",
                                "Bản nháp đã được lưu thành bản sao xung đột trên thiết bị",
                            ));
                        }
                    }
                    if self.workspace != OFFLINE {
                        self.cloud.send(CloudCommand::Sync(self.workspace.clone()));
                    }
                }
                Err(e) => self.status(e.to_string()),
            }
        }
    }
    fn select(&mut self, id: String) {
        self.save();
        if self.dirty {
            return;
        }
        self.show_shares = false;
        self.share_links.clear();
        if let Ok(Some(note)) = self.store.get(&id) {
            self.preview = false;
            self.title = note.title;
            self.body = note.body;
            self.selected = Some(id);
            self.editor_revision = note.revision;
            self.dirty = false;
            self.cache = CommonMarkCache::default();
        }
    }
    fn create(&mut self) {
        self.save();
        if self.dirty {
            return;
        }
        let title = self.t("Untitled note", "Ghi chú mới");
        match self.store.create(&self.workspace, title) {
            Ok(note) => {
                let id = note.id;
                self.refresh_notes();
                self.select(id);
            }
            Err(e) => self.status(e.to_string()),
        }
    }
    fn delete(&mut self, id: &str) {
        let selected = self.selected.as_deref() == Some(id);
        if selected {
            self.save();
            if self.dirty {
                return;
            }
        }
        match self.store.delete(id) {
            Ok(()) => {
                if selected {
                    self.selected = None;
                    self.title.clear();
                    self.body.clear();
                    self.preview = false;
                    self.show_shares = false;
                    self.share_links.clear();
                }
                self.refresh_notes();
                if self.workspace != OFFLINE {
                    self.cloud.send(CloudCommand::Sync(self.workspace.clone()));
                }
            }
            Err(e) => self.status(e.to_string()),
        }
    }
    fn choose_workspace(&mut self, id: String) {
        if self.workspace == id {
            return;
        }
        self.save();
        if self.dirty {
            return;
        }
        self.workspace = id;
        self.preview = false;
        let _ = self.store.set_setting("last_workspace", &self.workspace);
        self.selected = None;
        self.title.clear();
        self.body.clear();
        self.refresh_notes();
    }
    fn paste_image(
        &mut self,
        image: (u32, u32, Vec<u8>),
        range: Option<CCursorRange>,
        ctx: &egui::Context,
        editor_id: Id,
    ) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let result = (|| -> Result<(String, usize), String> {
            let (width, height, rgba) = image;
            let pixels =
                image::RgbaImage::from_raw(width, height, rgba).ok_or("Invalid clipboard image")?;
            let mut out = std::io::Cursor::new(Vec::new());
            image::DynamicImage::ImageRgba8(pixels)
                .write_to(&mut out, image::ImageFormat::Png)
                .map_err(|e| e.to_string())?;
            let bytes = out.into_inner();
            if bytes.len() as u64 > rustnote_core::MAX_IMAGE_BYTES {
                return Err(self.t("Image exceeds 5 MB", "Ảnh vượt quá 5 MB").into());
            }
            let digest = format!("{:x}", Sha256::digest(&bytes));
            let existing = rustnote_core::attachment_digests(&self.body);
            if !existing.contains(&digest) && existing.len() >= rustnote_core::MAX_ATTACHMENTS {
                return Err(self.t("Too many images", "Quá nhiều ảnh").into());
            }
            let snippet = format!(
                "\n![{}](attachment:{})\n",
                self.t("Pasted image", "Ảnh đã dán"),
                digest
            );
            let (start, end) = range
                .map(|r| {
                    let r = r.as_sorted_char_range();
                    (r.start.into(), r.end.into())
                })
                .unwrap_or_else(|| {
                    let n = self.body.chars().count();
                    (n, n)
                });
            let start_byte = char_byte_index(&self.body, start);
            let end_byte = char_byte_index(&self.body, end);
            if self.body.len() - end_byte + start_byte + snippet.len()
                > rustnote_core::MAX_BODY_BYTES
            {
                return Err(self
                    .t(
                        "Note exceeds size limit",
                        "Ghi chú vượt quá giới hạn dung lượng",
                    )
                    .into());
            }
            self.store
                .add_image(&id, &bytes, "image/png")
                .map_err(|e| e.to_string())?;
            self.body.replace_range(start_byte..end_byte, &snippet);
            Ok((snippet.clone(), start + snippet.chars().count()))
        })();
        match result {
            Ok((_snippet, cursor)) => {
                self.dirty = true;
                self.last_edit = Instant::now();
                if let Some(mut state) = egui::TextEdit::load_state(ctx, editor_id) {
                    state
                        .cursor
                        .set_char_range(Some(CCursorRange::one(CCursor::new(cursor))));
                    state.store(ctx, editor_id);
                }
                ctx.request_repaint();
            }
            Err(e) => self.status(e),
        }
    }
    fn export(&mut self, format: export::Format) {
        self.save();
        if self.dirty {
            return;
        }
        let Some(note) = self.selected_note().cloned() else {
            return;
        };
        let (ext, label) = match format {
            export::Format::Markdown => ("md", "Markdown"),
            export::Format::Text => ("txt", "Text"),
            export::Format::Html => ("html", "HTML"),
        };
        let filename = safe_filename(&note.title, ext);
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(&filename)
            .add_filter(label, &[ext])
            .save_file()
        else {
            return;
        };
        match self
            .store
            .assets(&note.id)
            .map_err(|e| e.to_string())
            .and_then(|assets| export::export(&note, &assets, &path, format))
        {
            Ok(()) => self.status(self.t("Exported", "Đã xuất")),
            Err(e) => self.status(e),
        }
    }
    fn copy_to(&mut self, target: &str) {
        self.save();
        if self.dirty {
            return;
        }
        let Some(note) = self.selected_note().cloned() else {
            return;
        };
        match self.store.copy_to(&note, target) {
            Ok(copy) => {
                self.status(self.t("Copied note", "Đã sao chép ghi chú"));
                self.choose_workspace(target.to_owned());
                self.select(copy.id);
                if target != OFFLINE {
                    self.cloud.send(CloudCommand::Sync(target.to_owned()));
                }
            }
            Err(e) => self.status(e.to_string()),
        }
    }
    fn handle_cloud_events(&mut self) {
        while let Some(event) = self.cloud.try_recv() {
            match event {
                CloudEvent::LoginProgress(attempt, progress) => {
                    if let Some(login) = &mut self.cloud_login {
                        if Arc::ptr_eq(&attempt, &login.cancelled) {
                            login.progress = Some(progress);
                        }
                    }
                }
                CloudEvent::SignInReady(attempt)
                    if self.show_account
                        && self
                            .cloud_login
                            .as_ref()
                            .is_some_and(|login| Arc::ptr_eq(&attempt, &login.cancelled)) =>
                {
                    self.cloud.send(CloudCommand::ActivateSignIn(attempt));
                }
                CloudEvent::AccountError(attempt, message) => {
                    if attempt.as_ref().is_none_or(|flag| {
                        self.cloud_login
                            .as_ref()
                            .is_some_and(|login| Arc::ptr_eq(flag, &login.cancelled))
                    }) {
                        self.cloud_login = None;
                        self.cloud_busy = false;
                        self.status(message);
                    }
                }
                CloudEvent::Accounts(attempt, accounts)
                    if self
                        .cloud_login
                        .as_ref()
                        .is_some_and(|login| Arc::ptr_eq(&attempt, &login.cancelled)) =>
                {
                    self.cloud_login = None;
                    self.cloud_busy = false;
                    if self.show_account {
                        self.cloud_accounts = accounts;
                        self.status(
                            self.t("Choose a Cloudflare account", "Chọn tài khoản Cloudflare"),
                        );
                    } else {
                        self.cloud.send(CloudCommand::CancelSignIn);
                    }
                }
                CloudEvent::SignedIn {
                    workspace_id,
                    label,
                    open_workspace,
                } => {
                    self.cloud_login = None;
                    self.cloud_busy = false;
                    self.cloud_accounts.clear();
                    self.cloud_workspace = Some(workspace_id.clone());
                    self.refresh_workspaces();
                    self.status(format!("{}: {label}", self.t("Connected", "Đã kết nối")));
                    if open_workspace && self.show_account {
                        self.choose_workspace(workspace_id.clone());
                        self.show_account = false;
                    }
                    self.cloud.send(CloudCommand::Sync(workspace_id));
                }
                CloudEvent::SignedOut => {
                    self.cloud_login = None;
                    self.cloud_busy = false;
                    self.cloud_accounts.clear();
                    self.cloud_workspace = None;
                    self.choose_workspace(OFFLINE.into());
                    self.refresh_workspaces();
                    self.status(self.t("Signed out", "Đã đăng xuất"));
                    self.show_account = false;
                }
                CloudEvent::Synced {
                    workspace_id,
                    conflicts,
                    skipped,
                } => {
                    if self.workspace == workspace_id {
                        self.refresh_notes();
                        if !self.dirty {
                            if let Some(id) = self.selected.clone() {
                                if let Ok(Some(note)) = self.store.get(&id) {
                                    if note.deleted {
                                        self.selected = None;
                                        self.show_shares = false;
                                        self.share_links.clear();
                                    } else {
                                        self.title = note.title;
                                        self.body = note.body;
                                        self.editor_revision = note.revision;
                                    }
                                }
                            }
                        }
                    }
                    if skipped > 0 {
                        self.status(format!(
                            "{}: {skipped}",
                            self.t("Notes need attention", "Ghi chú cần kiểm tra")
                        ));
                    } else if conflicts > 0 {
                        self.status(format!(
                            "{}: {conflicts}",
                            self.t(
                                "Conflict copies saved offline",
                                "Bản sao xung đột đã lưu trên máy"
                            )
                        ));
                    } else {
                        self.status(self.t("Sync complete", "Đã đồng bộ"));
                    }
                }
                CloudEvent::Links(id, links) if self.selected.as_ref() == Some(&id) => {
                    self.share_links = links;
                    self.show_shares = true;
                }
                CloudEvent::Shared(id, link) if self.selected.as_ref() == Some(&id) => {
                    self.share_links.push(link);
                    self.share_password.clear();
                    self.status(self.t("Share link created", "Đã tạo liên kết chia sẻ"));
                }
                CloudEvent::Updated(id, link) if self.selected.as_ref() == Some(&id) => {
                    if let Some(slot) = self.share_links.iter_mut().find(|l| l.id == link.id) {
                        *slot = link;
                    }
                    self.share_password.clear();
                    self.status(self.t("Share link updated", "Đã cập nhật liên kết"));
                }
                CloudEvent::Revoked(id, link_id) if self.selected.as_ref() == Some(&id) => {
                    self.share_links.retain(|l| l.id != link_id);
                    self.status(self.t("Share link revoked", "Đã thu hồi liên kết"));
                }
                CloudEvent::Error(message) => {
                    self.status(message);
                }
                _ => {}
            }
        }
    }
    fn preview_body(&self, ctx: &egui::Context) -> String {
        let mut body = self.body.clone();
        if let Some(id) = self.selected.as_ref() {
            if let Ok(assets) = self.store.assets(id) {
                for asset in assets {
                    if let Some(uri) = register_attachment(ctx, &asset) {
                        body = body.replace(&format!("attachment:{}", asset.id), &uri);
                    }
                }
            }
        }
        body
    }
}

impl eframe::App for App {
    fn raw_input_hook(&mut self, ctx: &egui::Context, input: &mut egui::RawInput) {
        if self.preview
            || self.selected.is_none()
            || ctx.memory(|m| m.focused()) != Some(Id::new("note_body"))
        {
            return;
        }
        let has_paste = input
            .events
            .iter()
            .any(|event| matches!(event, egui::Event::Paste(_)));
        if !has_paste {
            return;
        }
        if let Ok(mut clipboard) = arboard::Clipboard::new() {
            if let Ok(image) = clipboard.get_image() {
                let width = image.width as u32;
                let height = image.height as u32;
                if width == 0 || height == 0 || width as u64 * height as u64 > 50_000_000 {
                    return;
                }
                self.pending_image = Some((width, height, image.bytes.into_owned()));
                input
                    .events
                    .retain(|event| !matches!(event, egui::Event::Paste(_)));
            }
        }
    }
    fn ui(&mut self, root_ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root_ui.ctx().clone();
        self.handle_cloud_events();
        let dark = self.theme == Theme::Dark;
        style::apply(&ctx, dark);
        if self.dirty && ctx.input(|input| input.viewport().close_requested()) {
            self.save();
            if self.dirty {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
        }
        if self.dirty && self.last_edit.elapsed() > Duration::from_millis(650) {
            self.save();
        }
        if self.dirty {
            let remaining = Duration::from_millis(650).saturating_sub(self.last_edit.elapsed());
            ctx.request_repaint_after(if remaining.is_zero() {
                Duration::from_secs(2)
            } else {
                remaining
            });
        }
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::S)) {
            self.save();
        }
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::N)) {
            self.create();
        }

        egui::Panel::top("toolbar")
            .frame(style::toolbar(dark))
            .show(root_ui, |ui| {
                ui.horizontal(|ui| {
                    ui.menu_button("···", |ui| {
                        if ui.button(self.t("Save", "Lưu")).clicked() {
                            self.save();
                            ui.close();
                        }
                        ui.menu_button(self.t("Export", "Xuất"), |ui| {
                            if ui.button("Markdown (.md)").clicked() {
                                self.export(export::Format::Markdown);
                                ui.close();
                            }
                            if ui.button("Text (.txt)").clicked() {
                                self.export(export::Format::Text);
                                ui.close();
                            }
                            if ui.button("HTML (.html)").clicked() {
                                self.export(export::Format::Html);
                                ui.close();
                            }
                        });
                        if self.workspace != OFFLINE
                            && self.selected.is_some()
                            && ui.button(self.t("Share", "Chia sẻ")).clicked()
                        {
                            if let Some(id) = self.selected.clone() {
                                self.cloud.send(CloudCommand::ListLinks(id));
                            }
                            ui.close();
                        }
                        if ui
                            .button(self.t("Cloud account", "Tài khoản đám mây"))
                            .clicked()
                        {
                            self.show_account = true;
                            if self.cloud_workspace.is_none()
                                && !self.cloud_busy
                                && self.cloud_accounts.is_empty()
                            {
                                self.start_cloud_login(None);
                            }
                            ui.close();
                        }
                        if self.workspace != OFFLINE
                            && ui.button(self.t("Sync now", "Đồng bộ ngay")).clicked()
                        {
                            self.save();
                            if !self.dirty {
                                self.cloud.send(CloudCommand::Sync(self.workspace.clone()));
                            }
                            ui.close();
                        }
                        ui.separator();
                        if ui
                            .button(if dark {
                                self.t("Light theme", "Giao diện sáng")
                            } else {
                                self.t("Dark theme", "Giao diện tối")
                            })
                            .clicked()
                        {
                            self.theme = if dark { Theme::Light } else { Theme::Dark };
                            let _ = self.store.set_setting("theme", self.theme.code());
                            ui.close();
                        }
                    });
                    ui.label(
                        egui::RichText::new("RustNote")
                            .size(19.0)
                            .strong()
                            .color(style::accent(dark)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let language_before = self.language;
                        egui::ComboBox::from_id_salt("header_language")
                            .width(94.0)
                            .selected_text(self.t("English", "Tiếng Việt"))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.language,
                                    Language::English,
                                    "English",
                                );
                                ui.selectable_value(
                                    &mut self.language,
                                    Language::Vietnamese,
                                    "Tiếng Việt",
                                );
                            })
                            .response
                            .on_hover_text(self.t("Language", "Ngôn ngữ"));
                        if self.language != language_before {
                            let _ = self.store.set_setting("language", self.language.code());
                        }
                        if ui
                            .button(if self.preview {
                                self.t("Edit", "Soạn thảo")
                            } else {
                                self.t("Preview", "Xem trước")
                            })
                            .clicked()
                        {
                            self.preview = !self.preview;
                        }
                    });
                });
            });
        egui::Panel::left("sidebar")
            .min_size(190.0)
            .default_size(235.0)
            .frame(style::sidebar(dark))
            .show(root_ui, |ui| {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(self.t("WORKSPACES", "KHÔNG GIAN"))
                        .small()
                        .strong()
                        .color(style::accent(dark)),
                );
                ui.add_space(8.0);
                let workspaces = self.workspaces.clone();
                for ws in workspaces {
                    let label = if ws.id == OFFLINE {
                        self.t("On this device", "Trên thiết bị").to_owned()
                    } else {
                        ws.label
                    };
                    if ui
                        .selectable_label(self.workspace == ws.id, label)
                        .clicked()
                    {
                        self.choose_workspace(ws.id);
                    }
                }
                ui.add_space(22.0);
                ui.horizontal(|ui| {
                    ui.heading(self.t("Notes", "Ghi chú"));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button("+")
                            .on_hover_text(self.t("New note", "Ghi chú mới"))
                            .clicked()
                        {
                            self.create();
                        }
                    });
                });
                ui.add_space(10.0);
                let mut select = None;
                let mut delete = None;
                let untitled = self.t("Untitled note", "Ghi chú mới");
                let delete_text = self.t("Delete note", "Xóa ghi chú");
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for note in &self.notes {
                            let title = if note.title.trim().is_empty() {
                                untitled
                            } else {
                                &note.title
                            };
                            let label = if note.conflict_of.is_some() {
                                format!("⚠ {title}")
                            } else {
                                title.to_owned()
                            };
                            ui.horizontal(|ui| {
                                let width = (ui.available_width() - 33.0).max(20.0);
                                let row = egui::Button::selectable(
                                    self.selected.as_deref() == Some(&note.id),
                                    label,
                                )
                                .truncate()
                                .min_size(egui::vec2(width, 30.0));
                                if ui.add(row).on_hover_text(title).clicked() {
                                    select = Some(note.id.clone());
                                }
                                let remove = egui::Button::new("×")
                                    .frame(false)
                                    .min_size(egui::vec2(24.0, 28.0));
                                if ui.add(remove).on_hover_text(delete_text).clicked() {
                                    delete = Some(note.id.clone());
                                }
                            });
                        }
                    });
                if let Some(id) = delete {
                    self.delete(&id);
                } else if let Some(id) = select {
                    self.select(id);
                }
            });
        egui::Panel::bottom("status").show(root_ui, |ui| {
            ui.horizontal(|ui| {
                if self.dirty {
                    ui.label(self.t("Unsaved…", "Chưa lưu…"));
                } else {
                    ui.label(self.t("Saved locally", "Đã lưu trên máy"));
                }
                if !self.message.is_empty() {
                    ui.separator();
                    ui.label(&self.message);
                }
            });
        });
        egui::CentralPanel::default()
            .frame(style::editor(dark))
            .show(root_ui, |ui| {
                if self.selected.is_none() {
                    ui.vertical_centered(|ui| {
                        ui.add_space(80.0);
                        ui.heading(self.t(
                            "Your notes live on this device",
                            "Ghi chú của bạn nằm trên thiết bị này",
                        ));
                        ui.label(self.t(
                            "Create a note to begin. Sign in only if you want cloud sync.",
                            "Tạo ghi chú để bắt đầu. Chỉ đăng nhập khi bạn muốn đồng bộ đám mây.",
                        ));
                        if ui.button(self.t("Create note", "Tạo ghi chú")).clicked() {
                            self.create();
                        }
                    });
                    return;
                }
                let width = ui.available_width().min(860.0);
                ui.add_space(26.0);
                let title_response = ui.add_sized(
                    [width, 42.0],
                    egui::TextEdit::singleline(&mut self.title)
                        .desired_width(f32::INFINITY)
                        .font(egui::FontId::proportional(28.0))
                        .frame(egui::Frame::new()),
                );
                if title_response.changed() {
                    self.dirty = true;
                    self.last_edit = Instant::now();
                }
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(16.0);
                if self.preview {
                    let body = self.preview_body(&ctx);
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.set_max_width(width);
                        CommonMarkViewer::new().show(ui, &mut self.cache, &body);
                    });
                } else {
                    let editor_id = Id::new("note_body");
                    let hint = if cfg!(target_os = "macos") {
                        self.t(
                            "Start writing… Paste an image with ⌘V",
                            "Bắt đầu viết… Dán ảnh bằng ⌘V",
                        )
                    } else {
                        self.t(
                            "Start writing… Paste an image with Ctrl+V",
                            "Bắt đầu viết… Dán ảnh bằng Ctrl+V",
                        )
                    };
                    let references = rustnote_core::attachment_digests(&self.body);
                    let visible_assets = self
                        .selected
                        .as_ref()
                        .and_then(|id| self.store.assets(id).ok())
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|asset| references.contains(&asset.id))
                        .collect::<Vec<_>>();
                    let editor_height = if !visible_assets.is_empty() {
                        ui.available_height().max(260.0) - 150.0
                    } else {
                        ui.available_height().max(260.0) - 10.0
                    };
                    let response = ui.add_sized(
                        [width, editor_height],
                        egui::TextEdit::multiline(&mut self.body)
                            .id(editor_id)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::proportional(16.0))
                            .hint_text(hint)
                            .frame(egui::Frame::new()),
                    );
                    if response.changed() {
                        self.dirty = true;
                        self.last_edit = Instant::now();
                    }
                    if let Some(image) = self.pending_image.take() {
                        let range = egui::TextEdit::load_state(&ctx, editor_id)
                            .and_then(|s| s.cursor.char_range());
                        self.paste_image(image, range, &ctx, editor_id);
                    }
                    if !visible_assets.is_empty() {
                        ui.add_space(14.0);
                        ui.label(
                            egui::RichText::new(self.t("Images in this note", "Ảnh trong ghi chú"))
                                .small()
                                .color(style::accent(dark)),
                        );
                        egui::ScrollArea::horizontal().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                for asset in visible_assets {
                                    if let Some(uri) = register_attachment(&ctx, &asset) {
                                        ui.add(
                                            egui::Image::new(uri)
                                                .max_size(egui::vec2(120.0, 100.0)),
                                        );
                                    }
                                }
                            });
                        });
                    }
                }
            });
        self.account_window(&ctx);
        self.share_window(&ctx);
        ctx.output_mut(|output| {
            output.commands.retain(|command| match command {
                egui::OutputCommand::OpenUrl(request) => rustnote_core::is_safe_link(&request.url),
                _ => true,
            });
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save();
    }
}

fn char_byte_index(text: &str, chars: usize) -> usize {
    text.char_indices()
        .nth(chars)
        .map(|(index, _)| index)
        .unwrap_or(text.len())
}

fn register_attachment(ctx: &egui::Context, asset: &store::Asset) -> Option<String> {
    let extension = if asset.mime == "image/jpeg" {
        "jpg"
    } else {
        "png"
    };
    let uri = format!("bytes://{}.{}", asset.id, extension);
    if ctx.try_load_bytes(&uri).is_err() {
        ctx.include_bytes(uri.clone(), fs::read(&asset.path).ok()?);
    }
    Some(uri)
}

impl App {
    fn start_cloud_login(&mut self, account: Option<String>) {
        let cancelled = Arc::new(AtomicBool::new(false));
        let progress = account.as_ref().map(|_| LoginProgress::Authorized);
        self.cloud.send(CloudCommand::SignIn {
            account,
            attempt: Arc::clone(&cancelled),
        });
        self.cloud_login = Some(PendingCloudLogin {
            cancelled,
            progress,
        });
        self.cloud_busy = true;
    }

    fn cancel_cloud_login(&mut self) {
        if self
            .cloud_login
            .as_ref()
            .is_some_and(|login| !login.cancelled.swap(true, Ordering::Relaxed))
        {
            self.cloud_login = None;
            self.cloud.send(CloudCommand::CancelSignIn);
            self.cloud_busy = false;
        }
    }

    fn waiting_for_cloud_consent(&self) -> bool {
        self.cloud_login
            .as_ref()
            .is_some_and(|login| !matches!(login.progress, Some(LoginProgress::Authorized)))
    }

    fn account_window(&mut self, ctx: &egui::Context) {
        if !self.show_account {
            return;
        }
        let mut open = self.show_account;
        egui::Window::new(self.t("Cloud account", "Tài khoản đám mây"))
            .open(&mut open)
            .anchor(egui::Align2::LEFT_TOP, egui::vec2(16.0, 62.0))
            .default_width(410.0)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                if let Some(workspace) = self.cloud_workspace.as_ref() {
                    if let Some(label) = self
                        .workspaces
                        .iter()
                        .find(|w| &w.id == workspace)
                        .map(|w| w.label.clone())
                    {
                        ui.label(label);
                    }
                }
                let progress = self
                    .cloud_login
                    .as_ref()
                    .and_then(|login| login.progress.as_ref());
                if let Some(LoginProgress::Url(url)) = progress {
                    ui.label(self.t("Cloudflare sign-in URL", "URL đăng nhập Cloudflare"));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(self.t("Open in browser", "Mở trình duyệt"))
                            .clicked()
                        {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(url.clone()));
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut url.as_str())
                                .desired_width(ui.available_width())
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                } else if self.cloud_busy {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(if self.waiting_for_cloud_consent() {
                            self.t("Preparing the sign-in URL…", "Đang chuẩn bị URL đăng nhập…")
                        } else {
                            self.t("Connecting to Cloudflare…", "Đang kết nối Cloudflare…")
                        });
                    });
                } else if !self.cloud_accounts.is_empty() {
                    ui.label(self.t("Choose a Cloudflare account", "Chọn tài khoản Cloudflare"));
                    let mut chosen = None;
                    for account in &self.cloud_accounts {
                        if ui.button(&account.name).clicked() {
                            chosen = Some(account.id.clone());
                        }
                    }
                    if let Some(account_id) = chosen {
                        self.cloud_accounts.clear();
                        self.start_cloud_login(Some(account_id));
                        self.status(
                            self.t("Setting up cloud sync…", "Đang thiết lập đồng bộ đám mây…"),
                        );
                    }
                } else if self.cloud_workspace.is_none()
                    && ui
                        .button(self.t("Get a sign-in link", "Lấy liên kết đăng nhập"))
                        .clicked()
                {
                    self.start_cloud_login(None);
                }
                if self.cloud_workspace.is_some()
                    && ui
                        .add_enabled(
                            !self.cloud_busy,
                            egui::Button::new(self.t("Sign out", "Đăng xuất")),
                        )
                        .clicked()
                {
                    self.cloud_busy = true;
                    self.cloud.send(CloudCommand::SignOut);
                }
                if let Some(workspace) = self.cloud_workspace.clone() {
                    if self.workspace == OFFLINE
                        && self.selected.is_some()
                        && ui
                            .button(self.t("Sync this local note", "Đồng bộ ghi chú này"))
                            .clicked()
                    {
                        self.copy_to(&workspace);
                    }
                }
                if self.cloud_workspace.is_none()
                    && (!self.cloud_busy || self.waiting_for_cloud_consent())
                    && self.cloud_accounts.is_empty()
                {
                    ui.collapsing(self.t("Advanced", "Nâng cao"), |ui| {
                        ui.label(self.t("Existing Worker URL", "Địa chỉ Worker hiện có"));
                        ui.text_edit_singleline(&mut self.endpoint_input);
                        let valid = !self.endpoint_input.trim().is_empty();
                        if ui
                            .add_enabled(
                                valid,
                                egui::Button::new(
                                    self.t("Connect existing Worker", "Kết nối Worker hiện có"),
                                ),
                            )
                            .clicked()
                        {
                            self.cancel_cloud_login();
                            self.cloud_busy = true;
                            self.cloud.send(CloudCommand::LegacySignIn(
                                self.endpoint_input.trim().to_owned(),
                            ));
                            self.status(self.t("Opening browser…", "Đang mở trình duyệt…"));
                        }
                    });
                }
            });
        if !open && !self.cloud_accounts.is_empty() {
            self.cloud_accounts.clear();
            self.cloud.send(CloudCommand::CancelSignIn);
            self.status(self.t("Cloud sign-in canceled", "Đã hủy đăng nhập Cloudflare"));
        }
        if !open {
            self.cancel_cloud_login();
        }
        self.show_account = open;
    }
    fn share_window(&mut self, ctx: &egui::Context) {
        if !self.show_shares {
            return;
        }
        let mut open = self.show_shares;
        egui::Window::new(self.t("Share links", "Liên kết chia sẻ"))
            .open(&mut open)
            .show(ctx, |ui| {
                let editing_label = self.t("Allow editing", "Cho phép chỉnh sửa");
                ui.checkbox(&mut self.share_editable, editing_label);
                let keep = self.t("Keep existing", "Giữ hiện tại");
                let clear = self.t("No password", "Không có mật khẩu");
                let set = self.t("Set password", "Đặt mật khẩu");
                egui::ComboBox::from_label(self.t("Password", "Mật khẩu"))
                    .selected_text(match self.share_password_action {
                        0 => keep,
                        1 => clear,
                        _ => set,
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.share_password_action, 0, keep);
                        ui.selectable_value(&mut self.share_password_action, 1, clear);
                        ui.selectable_value(&mut self.share_password_action, 2, set);
                    });
                if self.share_password_action == 2 {
                    ui.label(self.t("At least 8 characters", "Ít nhất 8 ký tự"));
                    ui.add(egui::TextEdit::singleline(&mut self.share_password).password(true));
                }
                if ui.button(self.t("Create link", "Tạo liên kết")).clicked() {
                    if let Some(id) = self.selected.clone() {
                        let password = if self.share_password_action == 2 {
                            rustnote_core::PasswordChange::Set(self.share_password.clone())
                        } else {
                            rustnote_core::PasswordChange::Clear
                        };
                        self.cloud.send(CloudCommand::CreateLink {
                            note_id: id,
                            editable: self.share_editable,
                            password,
                        });
                    }
                }
                ui.separator();
                for link in self.share_links.clone() {
                    ui.horizontal(|ui| {
                        ui.hyperlink_to(&link.url, &link.url);
                        if ui.button(self.t("Copy", "Sao chép")).clicked() {
                            ui.ctx().copy_text(link.url.clone());
                        }
                        if ui.button(self.t("Update", "Cập nhật")).clicked() {
                            if let Some(id) = self.selected.clone() {
                                let password = match self.share_password_action {
                                    1 => rustnote_core::PasswordChange::Clear,
                                    2 => rustnote_core::PasswordChange::Set(
                                        self.share_password.clone(),
                                    ),
                                    _ => rustnote_core::PasswordChange::Keep,
                                };
                                self.cloud.send(CloudCommand::UpdateLink {
                                    note_id: id,
                                    link_id: link.id.clone(),
                                    editable: self.share_editable,
                                    password,
                                });
                            }
                        }
                        if ui.button(self.t("Revoke", "Thu hồi")).clicked() {
                            if let Some(id) = self.selected.clone() {
                                self.cloud.send(CloudCommand::RevokeLink {
                                    note_id: id,
                                    link_id: link.id,
                                });
                            }
                        }
                    });
                }
            });
        self.show_shares = open;
    }
}

fn safe_filename(title: &str, ext: &str) -> String {
    let s: String = title
        .chars()
        .filter(|c| !"<>:\"/\\|?*".contains(*c) && !c.is_control())
        .take(80)
        .collect();
    let s = s.trim().trim_end_matches('.').trim();
    format!("{}.{}", if s.is_empty() { "note" } else { s }, ext)
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "noto_sans".into(),
        egui::FontData::from_static(include_bytes!("../fonts/NotoSans-Regular.ttf")).into(),
    );
    fonts
        .families
        .entry(egui::FontFamily::Proportional)
        .or_default()
        .insert(0, "noto_sans".into());
    fonts
        .families
        .entry(egui::FontFamily::Monospace)
        .or_default()
        .push("noto_sans".into());
    #[cfg(windows)]
    {
        if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
            fonts
                .font_data
                .insert("segoe_ui".into(), egui::FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "segoe_ui".into());
        }
    }
    ctx.set_fonts(fonts);
}

fn main() -> eframe::Result {
    let arg = std::env::args().nth(1);
    if arg.as_deref() == Some("--version") {
        println!("rustnote {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if arg.as_deref() == Some("--smoke") {
        let directory =
            std::env::temp_dir().join(format!("rustnote-smoke-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&directory).expect("create smoke directory");
        let path = directory.join("notes.db");
        let store = Store::open(&path).expect("open smoke database");
        let note = store
            .create(OFFLINE, "Smoke test")
            .expect("create smoke note");
        store
            .save(&note.id, "Smoke test", "# Ready")
            .expect("save smoke note");
        assert_eq!(
            store
                .get(&note.id)
                .expect("read smoke note")
                .expect("smoke note exists")
                .body,
            "# Ready"
        );
        drop(store);
        let _ = fs::remove_dir_all(&directory);
        println!("RustNote smoke passed");
        return Ok(());
    }
    let data_dir = std::env::var_os("RUSTNOTE_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            directories::ProjectDirs::from("dev", "RustNote", "RustNote")
                .map(|p| p.data_local_dir().to_path_buf())
        })
        .unwrap_or_else(|| Path::new(".").join("rustnote-data"));
    let db_path = data_dir.join("notes.db");
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("RustNote")
        .with_inner_size([1100.0, 700.0])
        .with_min_inner_size([700.0, 460.0]);
    let bytes = include_bytes!("../../../assets/rustnote.png");
    if let Ok(image) = image::load_from_memory(bytes) {
        let rgba = image.to_rgba8();
        let (width, height) = rgba.dimensions();
        viewport = viewport.with_icon(egui::IconData {
            rgba: rgba.into_raw(),
            width,
            height,
        });
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "RustNote",
        options,
        Box::new(move |cc| {
            let app = App::new(cc, db_path.clone())
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            Ok(Box::new(app))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filename_filters_windows_reserved_chars() {
        assert_eq!(safe_filename("A/B: C?", "md"), "AB C.md");
    }
}
