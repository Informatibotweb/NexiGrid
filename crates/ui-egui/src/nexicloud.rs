//! "☁ Salva su NexiCloud": save the current workbook as an encrypted `.xlsx` in the
//! existing Nexiquar Drive (NexiDrive), replicating the Drive app/site protocol:
//! the Telegram pinned index, Nexiquar account verification, the wrapped master key /
//! crypto meta (PBKDF2-HMAC-SHA256 over `password + "\0" + userId`, verifier), the
//! `nexqenc-v1` AES-256-GCM file format with `maxPrivacy = true` (no company RSA wrap),
//! `sendDocument`, then the item is merged into a freshly re-read index which is
//! rewritten with the folders/files compatibility view and pinned again.
//!
//! The username/password dialog is masked and the password is never saved: it lives
//! only in the dialog until submit, then only in the worker that performs the save.
//! Desktop runs the save on a thread; the web build uses `fetch` and yields between
//! PBKDF2 chunks, so the UI never blocks on the network or the key derivation.

mod config;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, mpsc};

use serde_json::{Map, Value as Json, json};
use sha2::{Digest, Sha256};

use crate::SheetApp;
use crate::theme::{self, Tokens};

pub const BUTTON_LABEL: &str = "☁ Salva su NexiCloud";
const XLSX_MIME: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const MAX_UPLOAD: u64 = 50 * 1_048_576;
const MAX_DOWNLOAD: u64 = 20 * 1_048_576;
const KDF_ITERATIONS: u32 = 310_000;
const ENC_FORMAT: &str = "nexqenc-v1";
const KEY_VERIFIER_MESSAGE: &[u8] = b"nexiquar-user-key-verifier-v1";
const MAGIC: &[u8; 8] = b"NEXQENC1";
const LEGACY_OWNER: &str = "nn lo so";

// ---------------------------------------------------------------- UI state

#[derive(Clone, Debug, PartialEq)]
enum Status {
    Idle,
    Busy,
    Success(String),
    Error(String),
}

/// The NexiCloud save dialog and its in-flight save. Per window (see `window_ui.rs`);
/// nothing here is persisted — in particular not the password.
#[derive(Default)]
pub struct State {
    open: bool,
    username: String,
    password: String,
    file_name: String,
    /// The `.xlsx` snapshot taken when the button was clicked.
    bytes: Vec<u8>,
    status: Status,
    progress: Arc<Mutex<String>>,
    result: Option<mpsc::Receiver<Result<String, String>>>,
    focus_username: bool,
}

impl Default for Status {
    fn default() -> Self {
        Status::Idle
    }
}

impl State {
    fn busy(&self) -> bool {
        self.status == Status::Busy
    }
}

/// Opens the dialog with a fresh `.xlsx` snapshot of the current workbook. A save
/// already running is shown as-is instead of starting a second one.
pub fn open(app: &mut SheetApp) {
    if app.nexicloud.busy() {
        app.nexicloud.open = true;
        return;
    }
    if !app.commit_edit(0, 0, false, false) {
        return;
    }
    app.store_view_state();
    let saved = app.session.run("file.saveBytes", json!({"format": "xlsx"}));
    let (name, bytes) = match saved {
        Ok(r) => {
            let name = r.get("name").and_then(Json::as_str).unwrap_or("Book.xlsx").to_string();
            let bytes = r.get("base64").and_then(Json::as_str).and_then(gridcraft_engine::io::base64_decode);
            (name, bytes)
        }
        Err(e) => {
            app.message = Some(("NexiCloud".into(), crate::clean_error(&e)));
            return;
        }
    };
    let Some(bytes) = bytes else {
        app.message = Some(("NexiCloud".into(), "Impossibile preparare il file .xlsx da salvare.".into()));
        return;
    };
    let st = &mut app.nexicloud;
    st.file_name = if name.to_lowercase().ends_with(".xlsx") { name } else { format!("{name}.xlsx") };
    st.bytes = bytes;
    st.password.clear();
    st.status = if st.bytes.len() as u64 > MAX_UPLOAD {
        Status::Error(format!("{} supera il limite di 50 MB di NexiDrive.", st.file_name))
    } else {
        Status::Idle
    };
    st.focus_username = st.username.is_empty();
    st.open = true;
}

/// Picks up a finished save (also when the dialog was closed meanwhile): success is a
/// toast, an error reopens the dialog with the reason so it can be retried.
pub fn poll(app: &mut SheetApp, ctx: &egui::Context) {
    let Some(rx) = &app.nexicloud.result else { return };
    match rx.try_recv() {
        Ok(Ok(name)) => {
            app.nexicloud.result = None;
            app.nexicloud.status = Status::Success(format!("Salvato su NexiCloud: {name}"));
            app.toast = Some((format!("☁ Salvato su NexiCloud: {name}"), crate::now_ms()));
            ctx.request_repaint();
        }
        Ok(Err(e)) => {
            app.nexicloud.result = None;
            app.nexicloud.status = Status::Error(e);
            app.nexicloud.open = true;
            ctx.request_repaint();
        }
        Err(mpsc::TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(200)),
        Err(mpsc::TryRecvError::Disconnected) => {
            app.nexicloud.result = None;
            if app.nexicloud.busy() {
                app.nexicloud.status = Status::Error("Salvataggio interrotto. Riprova.".into());
            }
        }
    }
}

fn wipe(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    bytes.fill(0);
}

/// Starts the save off the UI thread (desktop) / as a local future (web).
fn submit(app: &mut SheetApp, ctx: &egui::Context) {
    let st = &mut app.nexicloud;
    let username = st.username.trim().to_string();
    if username.is_empty() || st.password.is_empty() {
        st.status = Status::Error("Inserisci ID utente e password Nexiquar.".into());
        return;
    }
    if st.bytes.is_empty() {
        st.status = Status::Error("Nessun foglio da salvare: chiudi e riprova dal pulsante.".into());
        return;
    }
    let mut password = String::new();
    std::mem::swap(&mut password, &mut st.password);
    let req = SaveRequest {
        username,
        password,
        file_name: st.file_name.clone(),
        bytes: std::mem::take(&mut st.bytes),
        now: now_iso(),
        item_id: nid(),
        server_name: server_name(),
    };
    st.status = Status::Busy;
    set_progress(&st.progress, "Verifica account Nexiquar…");
    let progress = st.progress.clone();
    let (tx, rx) = mpsc::channel();
    st.result = Some(rx);
    let ctx = ctx.clone();
    spawn_save(req, progress, move |result| {
        let _ = tx.send(result.map(|out| out.file_name));
        ctx.request_repaint();
    });
}

#[cfg(not(target_arch = "wasm32"))]
fn spawn_save(req: SaveRequest, progress: Arc<Mutex<String>>, done: impl FnOnce(Result<SaveOutcome, String>) + Send + 'static) {
    let spawned = std::thread::Builder::new().name("nexigrid-nexicloud".into()).spawn(move || {
        let result = block_on(save_to_nexicloud(&NativeTransport::new(), req, Some(progress)));
        done(result);
    });
    if spawned.is_err() {
        // The thread could not start: report through the same channel shape is no
        // longer possible (the closure moved), so this only logs; `poll` then sees
        // the disconnected receiver and shows the interrupted-save error.
        log::warn!("NexiCloud save thread could not start");
    }
}

#[cfg(target_arch = "wasm32")]
fn spawn_save(req: SaveRequest, progress: Arc<Mutex<String>>, done: impl FnOnce(Result<SaveOutcome, String>) + 'static) {
    wasm_bindgen_futures::spawn_local(async move {
        let result = save_to_nexicloud(&WebTransport, req, Some(progress)).await;
        done(result);
    });
}

/// Polls a future whose only pending points are immediate yields (the native
/// transport blocks on its worker thread instead of returning pending).
#[cfg(not(target_arch = "wasm32"))]
fn block_on<F: Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Wake};
    struct Noop;
    impl Wake for Noop {
        fn wake(self: Arc<Self>) {}
    }
    let waker = Arc::new(Noop).into();
    let mut cx = Context::from_waker(&waker);
    let mut future = Box::pin(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

/// Draws the dialog (masked password, progress, success/error) over the sheet or the
/// File backstage, whichever is showing.
pub fn show(app: &mut SheetApp, ctx: &egui::Context) {
    if !app.nexicloud.open {
        return;
    }
    let t = Tokens::get(ctx);
    let mut open = true;
    let mut submit_clicked = false;
    let mut close_clicked = false;
    egui::Window::new(BUTTON_LABEL)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(380.0)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            let st = &mut app.nexicloud;
            ui.label(egui::RichText::new(format!("File: {}", st.file_name)).font(theme::ui_bold(13.5)).color(t.text));
            ui.label(
                egui::RichText::new("Verrà salvato cifrato nel tuo NexiDrive. La password non viene salvata.")
                    .font(theme::ui_font(12.5))
                    .color(t.text_dim),
            );
            ui.add_space(10.0);
            let busy = st.busy();
            ui.add_enabled_ui(!busy, |ui| {
                let label = ui.label("ID utente Nexiquar");
                let resp =
                    ui.add(egui::TextEdit::singleline(&mut st.username).desired_width(340.0).hint_text("ID utente o email")).labelled_by(label.id);
                if st.focus_username {
                    resp.request_focus();
                    st.focus_username = false;
                }
                ui.add_space(6.0);
                let label = ui.label("Password Nexiquar");
                let resp = ui.add(egui::TextEdit::singleline(&mut st.password).password(true).desired_width(340.0)).labelled_by(label.id);
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit_clicked = true;
                }
            });
            ui.add_space(10.0);
            match &st.status {
                Status::Idle => {}
                Status::Busy => {
                    let text = st.progress.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(egui::RichText::new(text).color(t.text));
                    });
                    ui.add_space(6.0);
                }
                Status::Success(text) => {
                    ui.label(egui::RichText::new(format!("✓ {text}")).color(t.accent));
                    ui.add_space(6.0);
                }
                Status::Error(text) => {
                    ui.label(egui::RichText::new(format!("⚠ {text}")).color(egui::Color32::from_rgb(0xC4, 0x2B, 0x1C)));
                    ui.add_space(6.0);
                }
            }
            ui.horizontal(|ui| {
                let done = matches!(st.status, Status::Success(_));
                if !done && ui.add_enabled(!busy, egui::Button::new(BUTTON_LABEL)).clicked() {
                    submit_clicked = true;
                }
                if ui.button(if busy || done { "Chiudi" } else { "Annulla" }).clicked() {
                    close_clicked = true;
                }
            });
        });
    if submit_clicked {
        submit(app, ctx);
    }
    if close_clicked || !open {
        let st = &mut app.nexicloud;
        st.open = false;
        wipe(&mut st.password);
        if !st.busy() {
            st.bytes.clear();
            st.bytes.shrink_to_fit();
        }
    }
}

fn set_progress(progress: &Arc<Mutex<String>>, text: &str) {
    *progress.lock().unwrap_or_else(PoisonError::into_inner) = text.to_string();
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn base36(mut n: u64) -> String {
    if n == 0 {
        return "0".into();
    }
    let mut out = Vec::new();
    while n > 0 {
        out.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(n % 36) as usize]);
        n /= 36;
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

fn random_suffix() -> String {
    let mut b = [0u8; 4];
    if random_bytes(&mut b).is_ok() {
        base36(u64::from(u32::from_be_bytes(b)) % 2_176_782_336)
    } else {
        base36((crate::now_ms() as u64) % 2_176_782_336)
    }
}

fn nid() -> String {
    format!("i{}{}", base36(crate::now_ms() as u64), random_suffix())
}

fn server_name() -> String {
    format!("nexqenc_{}_{}.nexqenc", base36(crate::now_ms() as u64), random_suffix())
}

// ---------------------------------------------------------------- crypto

fn random_bytes(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        getrandom::fill(buf).map_err(|_| "Generatore casuale non disponibile.".to_string())
    }
    #[cfg(target_arch = "wasm32")]
    {
        let window = web_sys::window().ok_or("Finestra del browser non disponibile.")?;
        let crypto = window.crypto().map_err(|_| "WebCrypto non disponibile.".to_string())?;
        crypto.get_random_values_with_u8_array(buf).map(|_| ()).map_err(|_| "WebCrypto non disponibile.".to_string())
    }
}

fn b64(data: &[u8]) -> String {
    gridcraft_engine::io::base64_encode(data)
}

fn unb64(s: &str) -> Result<Vec<u8>, String> {
    gridcraft_engine::io::base64_decode(s).ok_or_else(|| "Metadati di cifratura non validi.".to_string())
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Yields to the browser event loop (web) or the executor loop (native worker), so a
/// long PBKDF2 run never freezes the UI.
async fn yield_now() {
    #[cfg(not(target_arch = "wasm32"))]
    {
        struct YieldOnce(bool);
        impl Future for YieldOnce {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
                if self.0 {
                    std::task::Poll::Ready(())
                } else {
                    self.0 = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            }
        }
        YieldOnce(false).await;
    }
    #[cfg(target_arch = "wasm32")]
    {
        sleep_ms(0).await;
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn sleep_ms(ms: u64) {
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

#[cfg(target_arch = "wasm32")]
async fn sleep_ms(ms: u64) {
    let Some(window) = web_sys::window() else { return };
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms.min(i32::MAX as u64) as i32);
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

/// WebCrypto-compatible PBKDF2-HMAC-SHA256: material is `password + "\0" + userId`
/// as UTF-8 bytes, 32-byte output, chunked with yields.
async fn derive_raw_key(password: &str, user_id: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
    if iterations == 0 || iterations > 5_000_000 || salt.is_empty() || salt.len() > 1024 {
        return Err("Metadati di cifratura non validi.".into());
    }
    let material = format!("{password}\0{user_id}");
    let mut u = hmac_sha256(material.as_bytes(), &[salt, &1u32.to_be_bytes()]);
    let mut t = u;
    for i in 2..=iterations {
        u = hmac_sha256(material.as_bytes(), &[&u]);
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
        if i % 4000 == 0 {
            yield_now().await;
        }
    }
    Ok(t)
}

fn verifier(raw_key: &[u8; 32]) -> String {
    b64(&hmac_sha256(raw_key, &[KEY_VERIFIER_MESSAGE]))
}

fn aes_gcm_encrypt(key: &[u8], iv: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::KeyInit;
    use aes_gcm::aead::Aead;
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| "Chiave di cifratura non valida.".to_string())?;
    if iv.len() != 12 {
        return Err("Metadati di cifratura non validi.".into());
    }
    let nonce = aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::try_from(iv).map_err(|_| "Metadati di cifratura non validi.".to_string())?;
    cipher.encrypt(&nonce, plain).map_err(|_| "Cifratura non riuscita.".to_string())
}

fn aes_gcm_decrypt(key: &[u8], iv: &[u8], cipher_text: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::KeyInit;
    use aes_gcm::aead::Aead;
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| "Chiave di cifratura non valida.".to_string())?;
    if iv.len() != 12 {
        return Err("Metadati di cifratura non validi.".into());
    }
    let nonce = aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::try_from(iv).map_err(|_| "Metadati di cifratura non validi.".to_string())?;
    cipher.decrypt(&nonce, cipher_text).map_err(|_| "Password Nexiquar non corretta.".to_string())
}

/// The `nexqenc-v1` container with `maxPrivacy = true`: a random file key encrypts the
/// workbook, the master key wraps the file key, and no company RSA wrap is included.
fn encrypt_nexqenc(plain: &[u8], master_raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut file_key = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut user_iv = [0u8; 12];
    random_bytes(&mut file_key)?;
    random_bytes(&mut nonce)?;
    random_bytes(&mut user_iv)?;
    let encrypted = aes_gcm_encrypt(&file_key, &nonce, plain)?;
    let user_wrapped = aes_gcm_encrypt(master_raw, &user_iv, &file_key)?;
    let header = json!({
        "v": 1.0,
        "format": ENC_FORMAT,
        "nonce": b64(&nonce),
        "userIv": b64(&user_iv),
        "userWrappedKey": b64(&user_wrapped),
        "companyWrappedKey": Json::Null,
    });
    let header_bytes = serde_json::to_vec(&header).map_err(|_| "Cifratura non riuscita.".to_string())?;
    let mut out = Vec::with_capacity(MAGIC.len() + 4 + header_bytes.len() + encrypted.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&encrypted);
    Ok(out)
}

#[cfg(test)]
fn decrypt_nexqenc(bytes: &[u8], master_raw: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 12 || &bytes[..8] != MAGIC {
        return Err("File cifrato non valido.".into());
    }
    let hl = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let start = 12usize.checked_add(hl).filter(|s| *s <= bytes.len()).ok_or("Header cifrato non valido.")?;
    let header: Json = serde_json::from_slice(&bytes[12..start]).map_err(|_| "Header cifrato non valido.".to_string())?;
    let file_key = aes_gcm_decrypt(
        master_raw,
        &unb64(header.get("userIv").and_then(Json::as_str).unwrap_or_default())?,
        &unb64(header.get("userWrappedKey").and_then(Json::as_str).unwrap_or_default())?,
    )?;
    aes_gcm_decrypt(&file_key, &unb64(header.get("nonce").and_then(Json::as_str).unwrap_or_default())?, &bytes[start..])
}

// ---------------------------------------------------------------- index shape

fn obj(v: Option<&Json>) -> Map<String, Json> {
    v.and_then(Json::as_object).cloned().unwrap_or_default()
}

fn str_of(v: Option<&Json>) -> Option<&str> {
    v.and_then(Json::as_str)
}

fn lng(v: Option<&Json>) -> i64 {
    v.and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64))).unwrap_or(0)
}

fn bool_of(v: Option<&Json>) -> bool {
    v.and_then(Json::as_bool).unwrap_or(false)
}

fn arr(v: Option<&Json>) -> Vec<Json> {
    v.and_then(Json::as_array).cloned().unwrap_or_default()
}

/// One index item in the current shape, filling the legacy aliases the site and the
/// Drive app also write (port of `DriveClient.normalizeItem`).
fn normalize_item(it: &Map<String, Json>, now: &str, next_id: &mut dyn FnMut() -> String) -> Map<String, Json> {
    let mut out = it.clone();
    let folder = str_of(it.get("tipo")) == Some("cartella")
        || (it.get("file").is_none_or(Json::is_null) && it.get("fileId").is_none_or(Json::is_null) && it.get("messageId").is_none_or(Json::is_null));
    let parent_id = it.get("genitore").or_else(|| it.get("parentId")).or_else(|| it.get("folderId")).cloned().unwrap_or(Json::Null);
    let orig =
        it.get("genitore_originale").or_else(|| it.get("originalParentId")).or_else(|| it.get("originalFolderId")).cloned().unwrap_or(Json::Null);
    let parent = |v: Json| match v {
        Json::Null => Json::Null,
        Json::String(s) if s == "root" => Json::Null,
        Json::String(s) => Json::String(s),
        other => Json::String(other.to_string()),
    };
    out.insert("id".into(), json!(str_of(it.get("id")).map(str::to_string).unwrap_or_else(next_id)));
    out.insert("tipo".into(), json!(if folder { "cartella" } else { "file" }));
    out.insert("nome".into(), json!(str_of(it.get("nome")).or_else(|| str_of(it.get("name"))).unwrap_or(if folder { "Cartella" } else { "file" })));
    out.insert("genitore".into(), parent(parent_id));
    out.insert("owner".into(), json!(str_of(it.get("owner")).unwrap_or(LEGACY_OWNER)));
    out.insert("preferito".into(), json!(bool_of(it.get("preferito")) || bool_of(it.get("starred"))));
    let trashed = if it.contains_key("cestinato") { bool_of(it.get("cestinato")) } else { bool_of(it.get("trashed")) };
    out.insert("cestinato".into(), json!(trashed));
    out.insert("cestinato_il".into(), it.get("cestinato_il").filter(|v| !v.is_null()).or_else(|| it.get("trashedAt")).cloned().unwrap_or(Json::Null));
    out.insert("genitore_originale".into(), parent(orig));
    let creato =
        str_of(it.get("creato_il")).or_else(|| str_of(it.get("createdAt"))).or_else(|| str_of(it.get("upload_at"))).unwrap_or(now).to_string();
    out.insert("creato_il".into(), json!(creato));
    out.insert("upload_at".into(), json!(str_of(it.get("upload_at")).or_else(|| str_of(it.get("createdAt"))).unwrap_or(&creato)));
    if !folder {
        let file = it.get("file").filter(|v| !v.is_null()).or_else(|| it.get("fileId")).cloned().unwrap_or(Json::Null);
        out.insert("file".into(), file.clone());
        out.insert("fileId".into(), file);
        out.insert("messageId".into(), it.get("messageId").cloned().unwrap_or(Json::Null));
        out.insert("size".into(), json!(lng(it.get("size")) as f64));
        out.insert("mime".into(), json!(str_of(it.get("mime")).unwrap_or("application/octet-stream")));
        let enc = if it.contains_key("encrypted") { bool_of(it.get("encrypted")) } else { bool_of(it.get("enc")) };
        out.insert("encrypted".into(), json!(enc));
        out.insert("enc".into(), json!(enc));
        out.insert("encFormat".into(), json!(str_of(it.get("encFormat")).unwrap_or(ENC_FORMAT)));
        out.insert("maxPrivacy".into(), json!(bool_of(it.get("maxPrivacy"))));
        let encrypted_size = if lng(it.get("encryptedSize")) > 0 { lng(it.get("encryptedSize")) } else { lng(it.get("size")) };
        out.insert("encryptedSize".into(), json!(encrypted_size as f64));
    }
    out
}

fn normalize_index(raw: &Map<String, Json>, now: &str, next_id: &mut dyn FnMut() -> String) -> Map<String, Json> {
    let mut out = raw.clone();
    let mut items = Vec::new();
    if raw.get("items").is_some_and(Json::is_array) {
        for o in arr(raw.get("items")) {
            if !o.is_null() {
                items.push(Json::Object(normalize_item(&obj(Some(&o)), now, next_id)));
            }
        }
    } else {
        for (key, tipo) in [("folders", "cartella"), ("files", "file")] {
            for o in arr(raw.get(key)) {
                let mut f = obj(Some(&o));
                f.insert("tipo".into(), json!(tipo));
                items.push(Json::Object(normalize_item(&f, now, next_id)));
            }
        }
    }
    out.insert("items".into(), Json::Array(items));
    if !out.get("accounts").is_some_and(Json::is_array) {
        out.insert("accounts".into(), json!([]));
    }
    out
}

/// Keeps the `folders`/`files` compatibility view beside `items`, as the site does
/// (port of `DriveClient.syncCompat`).
fn sync_compat(copia: &mut Map<String, Json>, now: &str, next_id: &mut dyn FnMut() -> String) {
    let mut folders = Vec::new();
    let mut files = Vec::new();
    let mut items = Vec::new();
    for o in arr(copia.get("items")) {
        if o.is_null() {
            continue;
        }
        let it = normalize_item(&obj(Some(&o)), now, next_id);
        if str_of(it.get("tipo")) == Some("cartella") {
            folders.push(json!({
                "id": it.get("id").cloned().unwrap_or(Json::Null),
                "name": it.get("nome").cloned().unwrap_or(Json::Null),
                "owner": it.get("owner").cloned().unwrap_or(Json::Null),
                "parentId": it.get("genitore").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!("root")),
                "createdAt": it.get("creato_il").cloned().unwrap_or(Json::Null),
                "trashed": it.get("cestinato").cloned().unwrap_or(Json::Null),
                "trashedAt": it.get("cestinato_il").cloned().unwrap_or(Json::Null),
                "originalParentId": it.get("genitore_originale").cloned().unwrap_or(Json::Null),
                "starred": it.get("preferito").cloned().unwrap_or(Json::Null),
            }));
        } else {
            files.push(json!({
                "id": it.get("id").cloned().unwrap_or(Json::Null),
                "name": it.get("nome").cloned().unwrap_or(Json::Null),
                "owner": it.get("owner").cloned().unwrap_or(Json::Null),
                "size": it.get("size").cloned().unwrap_or(Json::Null),
                "mime": it.get("mime").cloned().unwrap_or(Json::Null),
                "fileId": it.get("file").cloned().unwrap_or(Json::Null),
                "messageId": it.get("messageId").cloned().unwrap_or(Json::Null),
                "folderId": it.get("genitore").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!("root")),
                "createdAt": it.get("upload_at").cloned().unwrap_or(Json::Null),
                "trashed": it.get("cestinato").cloned().unwrap_or(Json::Null),
                "trashedAt": it.get("cestinato_il").cloned().unwrap_or(Json::Null),
                "originalFolderId": it.get("genitore_originale").cloned().unwrap_or(Json::Null),
                "starred": it.get("preferito").cloned().unwrap_or(Json::Null),
                "enc": it.get("encrypted").and_then(Json::as_bool) != Some(false),
                "encFormat": it.get("encFormat").cloned().unwrap_or(Json::Null),
                "maxPrivacy": it.get("maxPrivacy").cloned().unwrap_or(Json::Null),
                "encryptedSize": it.get("encryptedSize").cloned().unwrap_or(Json::Null),
            }));
        }
        items.push(Json::Object(it));
    }
    copia.insert("items".into(), Json::Array(items));
    copia.insert("app".into(), json!("Nexiquar Cloud Drive"));
    copia.insert("version".into(), json!(2.0));
    copia.insert("updatedAt".into(), json!(now));
    copia.insert("folders".into(), Json::Array(folders));
    copia.insert("files".into(), Json::Array(files));
}

// ---------------------------------------------------------------- transport

#[cfg(not(target_arch = "wasm32"))]
type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// A Telegram Bot API failure. Messages never carry the request URL (it embeds the
/// backend configuration), only Telegram's own description or a plain reason.
struct TgError {
    message: String,
    retryable: bool,
    retry_after_ms: u64,
}

impl TgError {
    fn plain(message: impl Into<String>) -> TgError {
        TgError { message: message.into(), retryable: false, retry_after_ms: 0 }
    }
    fn retry(message: impl Into<String>, retry_after_ms: u64) -> TgError {
        TgError { message: message.into(), retryable: true, retry_after_ms }
    }
}

/// The two Telegram operations the protocol needs; native HTTPS, browser `fetch`,
/// or a fake in tests.
trait Transport {
    /// POSTs `body` to a Bot API method and returns the parsed `{"ok":…}` envelope.
    fn call<'a>(&'a self, method: &'a str, body: Vec<u8>, content_type: String) -> Fut<'a, Result<Json, TgError>>;
    /// GETs a Telegram file URL (at most `max_bytes`).
    fn download<'a>(&'a self, url: String, max_bytes: u64) -> Fut<'a, Result<Vec<u8>, TgError>>;
}

/// `call` with the Drive app's retries: network failures, 429 (honouring
/// `retry_after`) and 5xx are retried a few times.
async fn tg_call<T: Transport>(transport: &T, method: &str, body: Vec<u8>, content_type: &str) -> Result<Json, String> {
    let mut retries = 3;
    loop {
        match transport.call(method, body.clone(), content_type.to_string()).await {
            Ok(envelope) => {
                if envelope.get("ok").and_then(Json::as_bool) == Some(true) && envelope.get("result").is_some() {
                    return Ok(envelope.get("result").cloned().unwrap_or(Json::Null));
                }
                let code = lng(envelope.get("error_code"));
                let desc = str_of(envelope.get("description")).unwrap_or("Telegram ha rifiutato la richiesta.").to_string();
                if (code == 429 || code >= 500) && retries > 0 {
                    retries -= 1;
                    let retry_after = lng(obj(envelope.get("parameters")).get("retry_after"));
                    let wait = if code == 429 { (retry_after * 1000).clamp(1000, 60_000) as u64 } else { 800 };
                    sleep_ms(wait).await;
                    continue;
                }
                return Err(desc);
            }
            Err(e) if e.retryable && retries > 0 => {
                retries -= 1;
                sleep_ms(if e.retry_after_ms > 0 { e.retry_after_ms } else { 600 }).await;
            }
            Err(e) => return Err(e.message),
        }
    }
}

fn form_body(params: &[(&str, &str)]) -> Vec<u8> {
    fn encode(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => out.push(b as char),
                b' ' => out.push('+'),
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }
    params.iter().map(|(k, v)| format!("{}={}", encode(k), encode(v))).collect::<Vec<_>>().join("&").into_bytes()
}

async fn tg_method<T: Transport>(transport: &T, method: &str, params: &[(&str, &str)]) -> Result<Json, String> {
    tg_call(transport, method, form_body(params), "application/x-www-form-urlencoded").await
}

/// `sendDocument` with the Drive app's multipart shape; returns the message object.
async fn tg_upload_document<T: Transport>(transport: &T, bytes: &[u8], filename: &str, caption: &str) -> Result<Map<String, Json>, String> {
    let boundary = format!("----NexiquarDrive{}", crate::now_ms() as u64);
    let mut body = Vec::with_capacity(bytes.len() + 512);
    let part = |body: &mut Vec<u8>, name: &str, filename: Option<&str>, data: &[u8]| {
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"").as_bytes());
        if let Some(filename) = filename {
            body.extend_from_slice(format!("; filename=\"{}\"", filename.replace('"', "")).as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        if filename.is_some() {
            body.extend_from_slice(b"Content-Type: application/octet-stream\r\n");
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    };
    part(&mut body, "chat_id", None, config::CHAT_ID.as_bytes());
    part(&mut body, "caption", None, caption.as_bytes());
    part(&mut body, "document", Some(filename), bytes);
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let result = tg_call(transport, "sendDocument", body, &format!("multipart/form-data; boundary={boundary}")).await?;
    Ok(obj(Some(&result)))
}

async fn tg_download_file<T: Transport>(transport: &T, file_id: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let info = tg_method(transport, "getFile", &[("file_id", file_id)]).await?;
    let path = str_of(info.get("file_path")).ok_or("Percorso file Telegram non disponibile.")?;
    let mut url = config::FILE_BASE.to_string();
    for (i, segment) in path.trim_start_matches('/').split('/').enumerate() {
        if i > 0 {
            url.push('/');
        }
        url.push_str(&String::from_utf8(form_body(&[("", segment)]).split_off(1)).unwrap_or_default().replace('+', "%20"));
    }
    transport.download(url, max_bytes).await.map_err(|e| e.message)
}

// ---------------------------------------------------------------- protocol

struct SaveRequest {
    username: String,
    password: String,
    file_name: String,
    bytes: Vec<u8>,
    now: String,
    item_id: String,
    server_name: String,
}

#[derive(Debug)]
struct SaveOutcome {
    file_name: String,
}

struct LoadedIndex {
    index: Map<String, Json>,
    pinned_message_id: i64,
}

async fn load_index<T: Transport>(transport: &T, now: &str) -> Result<LoadedIndex, String> {
    let chat = tg_method(transport, "getChat", &[("chat_id", config::CHAT_ID)]).await?;
    let msg = obj(chat.get("pinned_message"));
    let doc = obj(msg.get("document"));
    let Some(file_id) = str_of(doc.get("file_id")) else {
        return Ok(LoadedIndex { index: normalize_index(&Map::new(), now, &mut nid), pinned_message_id: 0 });
    };
    let bytes = tg_download_file(transport, file_id, MAX_DOWNLOAD).await?;
    let parsed: Json = serde_json::from_slice(&bytes).map_err(|_| "Indice NexiDrive non valido.".to_string())?;
    Ok(LoadedIndex { index: normalize_index(&obj(Some(&parsed)), now, &mut nid), pinned_message_id: lng(msg.get("message_id")) })
}

/// Rewrites the index document and pins it, deleting the previously pinned one
/// (port of `DriveClient.writeIndex`).
async fn write_index<T: Transport>(transport: &T, index: &Map<String, Json>, pinned_message_id: i64, now: &str) -> Result<LoadedIndex, String> {
    let mut copia = index.clone();
    sync_compat(&mut copia, now, &mut nid);
    copia.remove("_telegram");
    let bytes = serde_json::to_vec(&Json::Object(copia.clone())).map_err(|_| "Indice NexiDrive non valido.".to_string())?;
    let msg = tg_upload_document(transport, &bytes, config::INDEX_FILE, "Nexiquar Cloud Drive - indice").await?;
    let new_message_id = lng(msg.get("message_id"));
    tg_method(transport, "pinChatMessage", &[("chat_id", config::CHAT_ID), ("message_id", &new_message_id.to_string())])
        .await
        .map_err(|e| format!("Permesso \"Fissa messaggi\" mancante per il bot: {e}"))?;
    if pinned_message_id > 0 && pinned_message_id != new_message_id {
        let _ = tg_method(transport, "deleteMessage", &[("chat_id", config::CHAT_ID), ("message_id", &pinned_message_id.to_string())]).await;
    }
    Ok(LoadedIndex { index: copia, pinned_message_id: new_message_id })
}

fn normalize_user_id(raw: &str) -> String {
    if raw.trim().eq_ignore_ascii_case("nexiquar@gmail.com") { LEGACY_OWNER.to_string() } else { raw.trim().to_string() }
}

fn find_account<'a>(accounts: &'a [Json], user_id: &str, raw: &str) -> Option<&'a Map<String, Json>> {
    let raw_lower = raw.trim().to_lowercase();
    accounts.iter().filter_map(Json::as_object).find(|a| {
        str_of(a.get("username")) == Some(user_id)
            || str_of(a.get("username")) == Some(raw_lower.as_str())
            || str_of(a.get("email")).is_some_and(|email| email.to_lowercase() == raw_lower)
    })
}

fn verify_password(account: &Map<String, Json>, password: &str) -> bool {
    let pw = obj(account.get("password"));
    let Some(hash) = str_of(pw.get("hash")) else { return false };
    let calc = match str_of(pw.get("salt")) {
        Some(salt) => sha256_hex(&format!("{salt}:{password}:{salt}")),
        None => sha256_hex(password),
    };
    constant_time_eq(&calc, hash)
}

fn iterations_of(meta: &Map<String, Json>) -> u32 {
    let it = lng(obj(meta.get("kdf")).get("iterations"));
    if it > 0 { it as u32 } else { KDF_ITERATIONS }
}

/// Derives the master key from the account/index crypto meta, trying the historical
/// user-id candidates the site and Drive app try (port of `preparaChiave`).
async fn master_from_meta(meta: &Map<String, Json>, password: &str, user_id: &str, candidates: &[Option<String>]) -> Result<[u8; 32], String> {
    let salt = unb64(str_of(meta.get("userSalt")).unwrap_or_default())?;
    let expected = str_of(meta.get("verifier")).unwrap_or_default().to_string();
    let mut ids: Vec<String> = vec![user_id.to_string()];
    for id in [LEGACY_OWNER, "nexiquar@gmail.com", "Nexiquar", "nexiquar", "admin", "Administrator"] {
        if !ids.iter().any(|x| x == id) {
            ids.push(id.to_string());
        }
    }
    for id in candidates.iter().flatten() {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    for id in &ids {
        let raw = derive_raw_key(password, id, &salt, iterations_of(meta)).await?;
        if constant_time_eq(&verifier(&raw), &expected) {
            return Ok(raw);
        }
    }
    Err("ID utente o password non corretti per questo cloud.".into())
}

/// Verifies the account against the loaded index and returns
/// `(username, master key, index possibly updated with fresh crypto meta)`.
async fn verify_account(index: &mut Map<String, Json>, raw: &str, password: &str, now: &str) -> Result<(String, Vec<u8>, bool), String> {
    let user_id = normalize_user_id(raw);
    let accounts = arr(index.get("accounts"));
    let account = find_account(&accounts, &user_id, raw).cloned().ok_or("ID utente non riconosciuto.")?;
    if !verify_password(&account, password) {
        return Err("Password Nexiquar non corretta.".into());
    }
    let username = str_of(account.get("username")).unwrap_or(&user_id).to_string();
    let key_user_id = str_of(account.get("keyUserId")).unwrap_or(&user_id).to_string();
    let idx_crypto = obj(index.get("crypto"));
    let mut index_dirty = false;
    let master: Vec<u8> = if account.get("wrappedMasterKey").is_some_and(|v| !v.is_null()) {
        let salt_b64 = str_of(account.get("kdfSalt")).or_else(|| str_of(idx_crypto.get("userSalt"))).unwrap_or_default();
        let user_raw = derive_raw_key(password, &key_user_id, &unb64(salt_b64)?, iterations_of(&idx_crypto)).await?;
        if !constant_time_eq(&verifier(&user_raw), str_of(account.get("keyVerifier")).unwrap_or_default()) {
            return Err("Password Nexiquar non corretta.".into());
        }
        aes_gcm_decrypt(
            &user_raw,
            &unb64(str_of(account.get("wrapIv")).unwrap_or_default())?,
            &unb64(str_of(account.get("wrappedMasterKey")).unwrap_or_default())?,
        )?
    } else {
        let acc_crypto = obj(account.get("crypto"));
        let meta = if acc_crypto.get("userSalt").is_some_and(|v| !v.is_null()) { acc_crypto } else { idx_crypto.clone() };
        if meta.get("userSalt").is_none_or(Json::is_null) || meta.get("verifier").is_none_or(Json::is_null) {
            // First encrypted save for this account: create the crypto meta exactly
            // like the Drive app and persist it with the index write below.
            let mut salt = [0u8; 16];
            random_bytes(&mut salt)?;
            let raw_key = derive_raw_key(password, &key_user_id, &salt, KDF_ITERATIONS).await?;
            let meta = json!({
                "v": 1.0,
                "userSalt": b64(&salt),
                "verifier": verifier(&raw_key),
                "kdf": {"name": "PBKDF2", "hash": "SHA-256", "iterations": KDF_ITERATIONS as f64},
                "companyPublicKey": config::COMPANY_PUBLIC_KEY_SPKI,
            });
            let mut accounts = accounts.clone();
            for a in accounts.iter_mut().filter_map(Json::as_object_mut) {
                if str_of(a.get("username")) == Some(username.as_str()) {
                    if a.get("crypto").is_none_or(Json::is_null) {
                        a.insert("crypto".into(), meta.clone());
                    }
                    a.insert("kdfSalt".into(), meta.get("userSalt").cloned().unwrap_or(Json::Null));
                    a.insert("keyVerifier".into(), meta.get("verifier").cloned().unwrap_or(Json::Null));
                    if a.get("keyUserId").is_none_or(Json::is_null) {
                        a.insert("keyUserId".into(), json!(user_id));
                    }
                }
            }
            index.insert("accounts".into(), Json::Array(accounts));
            if index.get("crypto").is_none_or(Json::is_null) {
                index.insert("crypto".into(), meta);
            }
            index_dirty = true;
            raw_key.to_vec()
        } else {
            let candidates = vec![Some(raw.trim().to_string()), Some(raw.trim().to_lowercase()), str_of(account.get("username")).map(str::to_string)];
            master_from_meta(&meta, password, &key_user_id, &candidates).await?.to_vec()
        }
    };
    // Last-access bookkeeping, persisted only when the index is rewritten anyway
    // (the Drive app behaves the same).
    let mut accounts = arr(index.get("accounts"));
    for a in accounts.iter_mut().filter_map(Json::as_object_mut) {
        if str_of(a.get("username")) == Some(username.as_str()) {
            a.insert("ultimo_accesso".into(), json!(now));
            let accessi = lng(a.get("accessi")) + 1;
            a.insert("accessi".into(), json!(accessi as f64));
        }
    }
    index.insert("accounts".into(), Json::Array(accounts));
    if index_dirty {
        index.insert("accountsSchema".into(), json!("nexiquar-account/v1"));
        index.insert("accountsUpdatedAt".into(), json!(now));
    }
    Ok((username, master, index_dirty))
}

/// The whole save: verify, encrypt, upload, then merge the item into a freshly
/// re-read index and rewrite/pin it.
async fn save_to_nexicloud<T: Transport>(transport: &T, req: SaveRequest, progress: Option<Arc<Mutex<String>>>) -> Result<SaveOutcome, String> {
    let report = |text: &str| {
        if let Some(progress) = &progress {
            set_progress(progress, text);
        }
    };
    if req.bytes.len() as u64 > MAX_UPLOAD {
        return Err(format!("{}: massimo 50 MB.", req.file_name));
    }
    let raw = req.username.trim().to_string();
    if raw.is_empty() || req.password.is_empty() {
        return Err("Inserisci ID utente e password Nexiquar.".into());
    }
    report("Verifica account Nexiquar…");
    let mut loaded = load_index(transport, &req.now).await?;
    let (username, master, index_dirty) = verify_account(&mut loaded.index, &raw, &req.password, &req.now).await?;
    if index_dirty {
        write_index(transport, &loaded.index, loaded.pinned_message_id, &req.now).await?;
    }
    report("Cifratura del foglio…");
    yield_now().await;
    let encrypted = encrypt_nexqenc(&req.bytes, &master)?;
    report("Caricamento su NexiCloud…");
    let msg = tg_upload_document(transport, &encrypted, &req.server_name, "Nexiquar Cloud Drive").await?;
    let item = json!({
        "id": req.item_id,
        "tipo": "file",
        "nome": req.file_name,
        "file": str_of(obj(msg.get("document")).get("file_id")),
        "messageId": lng(msg.get("message_id")) as f64,
        "genitore": Json::Null,
        "owner": username,
        "size": req.bytes.len() as f64,
        "mime": XLSX_MIME,
        "caricato_da": username,
        "upload_at": req.now,
        "encrypted": true,
        "enc": true,
        "encFormat": ENC_FORMAT,
        "maxPrivacy": true,
        "encryptedSize": encrypted.len() as f64,
        "preferito": false,
        "cestinato": false,
        "cestinato_il": Json::Null,
        "genitore_originale": Json::Null,
    });
    report("Aggiornamento indice NexiDrive…");
    // Merge: re-read the index right before writing, so items added meanwhile by
    // the site or another app are kept.
    let mut fresh = load_index(transport, &req.now).await?;
    let mut items = arr(fresh.index.get("items"));
    items.push(Json::Object(normalize_item(&obj(Some(&item)), &req.now, &mut nid)));
    fresh.index.insert("items".into(), Json::Array(items));
    write_index(transport, &fresh.index, fresh.pinned_message_id, &req.now).await?;
    Ok(SaveOutcome { file_name: req.file_name })
}

// ---------------------------------------------------------------- native transport

#[cfg(not(target_arch = "wasm32"))]
struct NativeTransport {
    agent: ureq::Agent,
}

#[cfg(not(target_arch = "wasm32"))]
impl NativeTransport {
    fn new() -> NativeTransport {
        // The ring provider rustls is built with here; installing twice is harmless.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(std::time::Duration::from_secs(20)))
            .timeout_recv_response(Some(std::time::Duration::from_secs(180)))
            .http_status_as_error(false)
            .build()
            .new_agent();
        NativeTransport { agent }
    }

    fn post(&self, url: &str, body: &[u8], content_type: &str) -> Result<(u16, Vec<u8>), TgError> {
        let mut response = self
            .agent
            .post(url)
            .header("Content-Type", content_type)
            .send(body)
            .map_err(|_| TgError::retry("Telegram non raggiungibile: controlla la connessione e riprova.", 0))?;
        let status = response.status().as_u16();
        let bytes = response
            .body_mut()
            .with_config()
            .limit(64 * 1_048_576)
            .read_to_vec()
            .map_err(|_| TgError::retry("Telegram non raggiungibile: controlla la connessione e riprova.", 0))?;
        Ok((status, bytes))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Transport for NativeTransport {
    fn call<'a>(&'a self, method: &'a str, body: Vec<u8>, content_type: String) -> Fut<'a, Result<Json, TgError>> {
        Box::pin(async move {
            let url = format!("{}{method}", config::API_BASE);
            let (status, bytes) = self.post(&url, &body, &content_type)?;
            match serde_json::from_slice::<Json>(&bytes) {
                Ok(envelope) => Ok(envelope),
                Err(_) if status == 429 || status >= 500 => Err(TgError::retry(format!("HTTP {status}"), 0)),
                Err(_) => Err(TgError::plain(format!("HTTP {status}"))),
            }
        })
    }

    fn download<'a>(&'a self, url: String, max_bytes: u64) -> Fut<'a, Result<Vec<u8>, TgError>> {
        Box::pin(async move {
            let mut response =
                self.agent.get(&url).call().map_err(|_| TgError::plain("Download non riuscito: controlla la connessione e riprova."))?;
            let status = response.status().as_u16();
            if status >= 400 {
                return Err(TgError::plain(format!("Download non riuscito (HTTP {status})")));
            }
            let bytes = response
                .body_mut()
                .with_config()
                .limit(max_bytes + 1)
                .read_to_vec()
                .map_err(|_| TgError::plain(format!("Il file supera {} MB", max_bytes / 1_048_576)))?;
            if bytes.len() as u64 > max_bytes {
                return Err(TgError::plain(format!("Il file supera {} MB", max_bytes / 1_048_576)));
            }
            Ok(bytes)
        })
    }
}

// ---------------------------------------------------------------- web transport

#[cfg(target_arch = "wasm32")]
struct WebTransport;

#[cfg(target_arch = "wasm32")]
impl WebTransport {
    async fn fetch(url: &str, body: Option<Vec<u8>>, content_type: Option<&str>) -> Result<(u16, Vec<u8>), TgError> {
        use wasm_bindgen::JsCast;
        let window = web_sys::window().ok_or_else(|| TgError::plain("Finestra del browser non disponibile."))?;
        let init = web_sys::RequestInit::new();
        init.set_method(if body.is_some() { "POST" } else { "GET" });
        if let Some(content_type) = content_type {
            let headers = web_sys::Headers::new().map_err(|_| TgError::plain("Richiesta non riuscita."))?;
            headers.set("Content-Type", content_type).map_err(|_| TgError::plain("Richiesta non riuscita."))?;
            init.set_headers(&headers);
        }
        if let Some(body) = &body {
            let array = js_sys::Uint8Array::from(body.as_slice());
            init.set_body(&array);
        }
        let request = web_sys::Request::new_with_str_and_init(url, &init).map_err(|_| TgError::plain("Richiesta non riuscita."))?;
        let response: web_sys::Response = wasm_bindgen_futures::JsFuture::from(window.fetch_with_request(&request))
            .await
            .map_err(|_| TgError::retry("Telegram non raggiungibile dal browser: controlla la connessione e riprova.", 0))?
            .dyn_into()
            .map_err(|_| TgError::plain("Risposta non valida."))?;
        let status = response.status();
        let buffer = wasm_bindgen_futures::JsFuture::from(response.array_buffer().map_err(|_| TgError::plain("Risposta non valida."))?)
            .await
            .map_err(|_| TgError::plain("Risposta non valida."))?;
        Ok((status, js_sys::Uint8Array::new(&buffer).to_vec()))
    }
}

#[cfg(target_arch = "wasm32")]
impl Transport for WebTransport {
    fn call<'a>(&'a self, method: &'a str, body: Vec<u8>, content_type: String) -> Fut<'a, Result<Json, TgError>> {
        Box::pin(async move {
            let url = format!("{}{method}", config::API_BASE);
            let (status, bytes) = Self::fetch(&url, Some(body), Some(&content_type)).await?;
            match serde_json::from_slice::<Json>(&bytes) {
                Ok(envelope) => Ok(envelope),
                Err(_) if status == 429 || status >= 500 => Err(TgError::retry(format!("HTTP {status}"), 0)),
                Err(_) => Err(TgError::plain(format!("HTTP {status}"))),
            }
        })
    }

    fn download<'a>(&'a self, url: String, max_bytes: u64) -> Fut<'a, Result<Vec<u8>, TgError>> {
        Box::pin(async move {
            let (status, bytes) = Self::fetch(&url, None, None).await?;
            if status >= 400 {
                return Err(TgError::plain(format!("Download non riuscito (HTTP {status})")));
            }
            if bytes.len() as u64 > max_bytes {
                return Err(TgError::plain(format!("Il file supera {} MB", max_bytes / 1_048_576)));
            }
            Ok(bytes)
        })
    }
}

// ---------------------------------------------------------------- tests

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeState {
        files: HashMap<String, Vec<u8>>,
        message_files: HashMap<i64, String>,
        pinned_file: String,
        pinned_msg: i64,
        next_msg: i64,
        next_file: i64,
        calls: Vec<String>,
        uploaded: Vec<(String, Vec<u8>)>,
        /// Index bytes another client pins right after our first index download.
        swap_after_download: Option<Vec<u8>>,
    }

    struct FakeTransport(Arc<Mutex<FakeState>>);

    impl FakeTransport {
        fn with_index(index: &Json) -> FakeTransport {
            let mut state = FakeState { pinned_file: "index0".into(), pinned_msg: 10, next_msg: 100, next_file: 1, ..Default::default() };
            state.files.insert("index0".into(), serde_json::to_vec(index).unwrap());
            state.message_files.insert(10, "index0".into());
            FakeTransport(Arc::new(Mutex::new(state)))
        }
        fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.0.lock().unwrap()
        }
        fn pinned_index(&self) -> Json {
            let state = self.state();
            serde_json::from_slice(&state.files[&state.pinned_file]).unwrap()
        }
    }

    fn form_value(body: &[u8], key: &str) -> String {
        let text = String::from_utf8_lossy(body);
        text.split('&').find_map(|pair| pair.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v.to_string())).unwrap_or_default()
    }

    impl Transport for FakeTransport {
        fn call<'a>(&'a self, method: &'a str, body: Vec<u8>, _content_type: String) -> Fut<'a, Result<Json, TgError>> {
            Box::pin(async move {
                let mut state = self.state();
                state.calls.push(method.to_string());
                let result = match method {
                    "getChat" => json!({"pinned_message": {"message_id": state.pinned_msg,
                        "document": {"file_id": state.pinned_file}}}),
                    "getFile" => json!({"file_path": format!("docs/{}", form_value(&body, "file_id"))}),
                    "sendDocument" => {
                        let text = String::from_utf8_lossy(&body).to_string();
                        let filename = text.split("filename=\"").nth(1).and_then(|rest| rest.split('"').next()).unwrap_or("file").to_string();
                        let start = body.windows(4).rposition(|w| w == b"\r\n\r\n").unwrap() + 4;
                        let end = body.windows(4).rposition(|w| w == b"\r\n--").unwrap();
                        let content = body[start..end].to_vec();
                        state.next_file += 1;
                        state.next_msg += 1;
                        let file_id = format!("file{}", state.next_file);
                        let message_id = state.next_msg;
                        state.files.insert(file_id.clone(), content.clone());
                        state.message_files.insert(message_id, file_id.clone());
                        state.uploaded.push((filename, content));
                        json!({"message_id": message_id, "document": {"file_id": file_id}})
                    }
                    "pinChatMessage" => {
                        let message_id: i64 = form_value(&body, "message_id").parse().unwrap_or(0);
                        state.pinned_msg = message_id;
                        if let Some(file) = state.message_files.get(&message_id).cloned() {
                            state.pinned_file = file;
                        }
                        json!(true)
                    }
                    "deleteMessage" => json!(true),
                    other => return Err(TgError::plain(format!("unknown method {other}"))),
                };
                Ok(json!({"ok": true, "result": result}))
            })
        }

        fn download<'a>(&'a self, url: String, _max_bytes: u64) -> Fut<'a, Result<Vec<u8>, TgError>> {
            Box::pin(async move {
                let mut state = self.state();
                let file_id = url.rsplit('/').next().unwrap_or_default().to_string();
                let bytes = state.files.get(&file_id).cloned().ok_or_else(|| TgError::plain("not found"))?;
                if let Some(concurrent) = state.swap_after_download.take() {
                    let pinned = state.pinned_file.clone();
                    state.files.insert(pinned, concurrent);
                }
                Ok(bytes)
            })
        }
    }

    fn request(password: &str) -> SaveRequest {
        SaveRequest {
            username: "mattia".into(),
            password: password.into(),
            file_name: "Bilancio.xlsx".into(),
            bytes: b"PK\x03\x04 fake xlsx bytes".to_vec(),
            now: "2026-12-22T16:00:00.000Z".into(),
            item_id: "item-new".into(),
            server_name: "nexqenc_test.nexqenc".into(),
        }
    }

    fn salt() -> Vec<u8> {
        (0u8..16).collect()
    }

    /// An account whose master key is wrapped by the password-derived user key.
    fn wrapped_index() -> (Json, [u8; 32]) {
        let master = [7u8; 32];
        let user_raw = block_on(derive_raw_key("segreta", "mattia", &salt(), 1000)).unwrap();
        let wrapped = aes_gcm_encrypt(&user_raw, &[1u8; 12], &master).unwrap();
        let index = json!({
            "accounts": [{
                "id": 1.0, "username": "mattia", "nome": "Mattia", "email": "",
                "password": {"alg": "sha256", "hash": sha256_hex("segreta")},
                "keyUserId": "mattia", "kdfSalt": b64(&salt()),
                "keyVerifier": verifier(&user_raw),
                "wrapIv": b64(&[1u8; 12]), "wrappedMasterKey": b64(&wrapped),
            }],
            "crypto": {"v": 1.0, "userSalt": b64(&salt()),
                "kdf": {"name": "PBKDF2", "hash": "SHA-256", "iterations": 1000.0}},
            "items": [],
        });
        (index, master)
    }

    #[test]
    fn pbkdf2_matches_webcrypto_material() {
        // PBKDF2-HMAC-SHA256("password\0utente", 00..0f, 1000) computed independently.
        let raw = block_on(derive_raw_key("password", "utente", &salt(), 1000)).unwrap();
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "4be31b97da8e21c3705c8a1f069ec6422ab4bf2d3acf96b8f336a8829c4dcc09");
    }

    #[test]
    fn nexqenc_round_trips_with_max_privacy() {
        let master = [9u8; 32];
        let encrypted = encrypt_nexqenc(b"hello xlsx", &master).unwrap();
        assert_eq!(&encrypted[..8], MAGIC);
        let hl = u32::from_be_bytes([encrypted[8], encrypted[9], encrypted[10], encrypted[11]]) as usize;
        let header: Json = serde_json::from_slice(&encrypted[12..12 + hl]).unwrap();
        assert_eq!(header["format"], ENC_FORMAT);
        assert!(header["companyWrappedKey"].is_null(), "maxPrivacy: no company wrap");
        assert_eq!(decrypt_nexqenc(&encrypted, &master).unwrap(), b"hello xlsx");
        assert!(decrypt_nexqenc(&encrypted, &[8u8; 32]).is_err());
    }

    #[test]
    fn save_merges_into_fresh_index_and_pins_it() {
        let (index, master) = wrapped_index();
        let fake = FakeTransport::with_index(&index);
        // Another client adds an item (and a folder) after our login read; the merge
        // re-read must keep both beside ours.
        let mut concurrent = index.clone();
        concurrent["items"] = json!([
            {"id": "folder1", "tipo": "cartella", "nome": "Documenti", "genitore": null, "owner": "mattia"},
            {"id": "other", "tipo": "file", "nome": "Altro.xlsx", "file": "fileX", "messageId": 55.0,
             "genitore": "folder1", "owner": "mattia", "size": 10.0, "mime": XLSX_MIME,
             "encrypted": true, "enc": true, "encFormat": ENC_FORMAT, "maxPrivacy": true, "encryptedSize": 99.0},
        ]);
        fake.state().swap_after_download = Some(serde_json::to_vec(&concurrent).unwrap());

        let out = block_on(save_to_nexicloud(&fake, request("segreta"), None)).unwrap();
        assert_eq!(out.file_name, "Bilancio.xlsx");

        let pinned = fake.pinned_index();
        let items = pinned["items"].as_array().unwrap();
        let names: Vec<&str> = items.iter().filter_map(|i| i["nome"].as_str()).collect();
        assert!(names.contains(&"Altro.xlsx"), "concurrent item kept: {names:?}");
        assert!(names.contains(&"Bilancio.xlsx"), "our item added: {names:?}");
        assert_eq!(pinned["app"], "Nexiquar Cloud Drive");
        assert_eq!(pinned["version"], 2.0);
        let files = pinned["files"].as_array().unwrap();
        let ours = files.iter().find(|f| f["name"] == "Bilancio.xlsx").unwrap();
        assert_eq!(ours["enc"], true);
        assert_eq!(ours["maxPrivacy"], true);
        assert_eq!(ours["folderId"], "root");
        assert_eq!(pinned["folders"].as_array().unwrap().len(), 1);
        assert_eq!(pinned["accounts"].as_array().unwrap().len(), 1, "accounts preserved");

        // The uploaded document decrypts with the master key back to the workbook.
        let state = fake.state();
        let (server_name, encrypted) = state.uploaded.iter().find(|(name, _)| name.ends_with(".nexqenc")).unwrap();
        assert_eq!(server_name, "nexqenc_test.nexqenc");
        assert_eq!(decrypt_nexqenc(encrypted, &master).unwrap(), request("segreta").bytes);
        assert!(state.calls.contains(&"pinChatMessage".to_string()));
        assert!(state.calls.contains(&"deleteMessage".to_string()), "old pinned index deleted");
        assert_ne!(state.pinned_msg, 10);
    }

    #[test]
    fn save_with_crypto_meta_account() {
        let raw = block_on(derive_raw_key("segreta", "mattia", &salt(), 1000)).unwrap();
        let index = json!({
            "accounts": [{
                "id": 1.0, "username": "mattia", "nome": "Mattia", "email": "m@example.it",
                "password": {"alg": "sha256", "salt": "s1", "hash": sha256_hex("s1:segreta:s1")},
                "crypto": {"v": 1.0, "userSalt": b64(&salt()), "verifier": verifier(&raw),
                    "kdf": {"name": "PBKDF2", "hash": "SHA-256", "iterations": 1000.0}},
            }],
            "items": [],
        });
        let fake = FakeTransport::with_index(&index);
        block_on(save_to_nexicloud(&fake, request("segreta"), None)).unwrap();
        let state = fake.state();
        let (_, encrypted) = state.uploaded.iter().find(|(name, _)| name.ends_with(".nexqenc")).unwrap();
        assert_eq!(decrypt_nexqenc(encrypted, &raw).unwrap(), request("segreta").bytes);
    }

    #[test]
    fn wrong_password_and_unknown_user_upload_nothing() {
        let (index, _) = wrapped_index();
        let fake = FakeTransport::with_index(&index);
        let err = block_on(save_to_nexicloud(&fake, request("sbagliata"), None)).unwrap_err();
        assert!(err.contains("Password"), "{err}");
        assert!(fake.state().uploaded.is_empty());

        let mut req = request("segreta");
        req.username = "sconosciuto".into();
        let err = block_on(save_to_nexicloud(&fake, req, None)).unwrap_err();
        assert!(err.contains("non riconosciuto"), "{err}");
        assert!(fake.state().uploaded.is_empty());
    }
}
