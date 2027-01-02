//! GPUI 0.3 desktop shell (feature `gpui-ui`).
//!
//! `MainWindow` is the native GPUI projection of the JDownloader 2 desktop
//! layout: menu bar, 32x32 toolbar, tab bar, dense tables with JDownloader
//! default LAF tokens, bottom action bars, 22 px status bar, dialogs, bubbles
//! and the password lock screen. All mutations go through `UiCommand`.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use gpui::{
    div, prelude::*, px, rgba, size, uniform_list, AnyElement, Context, Div, FocusHandle,
    FontWeight, KeyDownEvent, MouseButton, MouseDownEvent, Render, SharedString, Stateful,
    TitlebarOptions, UniformListScrollHandle, Window, WindowBounds, WindowOptions,
};
use rd_core::units::{format_bytes, format_speed};
use rd_core::{Priority, ServiceError};
use rd_crawler::extract_urls;
use rd_host::cli::apply_config;
use rd_i18n::I18n;
use serde_json::Value;

use crate::bridge::{AppBackend, CaptchaAction, UiBridge, UiCommand};
use crate::i18n_keys;
use crate::icons;
use crate::search::{
    PopupDirection, SearchCategory, SearchField, SearchHistory, SearchKey, SearchOutcome,
};
use crate::shortcuts::{
    delete_confirm_dismissed, dispatch_action, FocusTarget, KeyChord, LocalAction, Modifiers,
    Platform, SelectionStep, ShortcutAction, ShortcutTable,
};
use crate::state::{AppState, EngineState, Tab, ROW_HEIGHT};
use crate::table::{Column, NodeId, SelectMode, SortDirection, TableProjection};
use crate::theme::UiTheme;
use crate::views::advanced_settings::{display_value, AdvancedSettingsModel};
use crate::views::dialogs::{
    captcha_dialog_from_state, captcha_kind_label_key, dialog_key_outcome, mask_secret,
    persist_dialog_value, persisted_dialog_value, AddContainerDialog, AddLinksDialog,
    AskPasswordDialog, AskPasswordKind, CaptchaDialog, CaptchaDialogKind, CaptchaWizard,
    CaptchaWizardStep, ConfirmDeleteDialog, ContainerPasswordDialog, DialogKey, DialogOutcome,
    FileExistsChoice, FileExistsDialog, FolderChooserDialog, LinkFilterRuleEditor,
    MergePackageDialog, NewPackageDialog, PackagizerRuleEditor, RuleAction, RuleActionKind,
    RuleCondition, RuleConditionField, RuleMatchType, CAPTCHA_DEFAULT_ACTION, CAPTCHA_SOLVERS,
    DIALOG_STATE_KEY,
};
use crate::views::downloads::{
    downloads_bottom_bar, downloads_context_menu, downloads_empty_state, format_cell,
    link_status_icon, load_downloads_table_state, package_status_icon, persist_downloads_state,
    priority_label_key, progress_cell, quick_filter_presets, row_visual, status_preset_filter,
    validate_rename, ActionState, BottomAction, ColumnDef, ColumnState, ContextMenuSection,
    DeleteFilter, DownloadsEmptyState, DownloadsMenuAction, MenuContext, MenuEntry,
    PersistedTableState, ProgressCell, RenameTarget, StatusBarModel, StatusIconModel,
    ToolbarAction, ToolbarModel, DOWNLOADS_TABLE_STATE_KEY, DOWNLOAD_COLUMNS, GUI_NAMESPACE,
};
use crate::views::linkgrabber::{
    apply_quick_view_selection, auto_confirm_countdown_text, crawling_text, is_quick_filter_active,
    linkgrabber_context_menu, linkgrabber_empty_state, resolve_new_links_attention,
    sidebar_visible, toggle_highlighted_quick_filter, toggle_quick_filter_value,
    LinkGrabberActions, LinkGrabberBottomAction, LinkGrabberEmptyState, LinkGrabberMenuAction,
    LinkGrabberMenuItem, NewLinksAction, QuickFilterCache, QuickFilterCounts, QuickFilterGroup,
    LINKGRABBER_COLUMNS, SIDEBAR_MIN_WIDTH,
};
use crate::views::myjd::{MyJdConnectForm, MyJdViewModel};
use crate::views::os_integration::{
    Bubble, BubbleKind, BubbleStack, CloseModel, CloseResolution, ForwardedAction, ForwardedQueue,
    OnCloseAction, PasswordProtection, TrayAction, TrayModel,
};
use crate::views::settings::{
    field_def, section_empty_state, EditorKind, SettingsError, SettingsFieldDef, SettingsFieldKind,
    SettingsModel, SETTINGS_SECTIONS,
};
use crate::views::shell::{
    window_title_from_state, MenuBarModel, MenuItem, MenuItemKind, Rect, WindowGeometry,
};

const DISPLAY_MESSAGE: &str =
    "rdownloader: no display server found (DISPLAY/WAYLAND_DISPLAY unset); running headless until Ctrl-C so CLI add-links still work; use rd-daemon for a dedicated headless host";
const LAUNCH_FALLBACK_MESSAGE: &str =
    "rdownloader: GPUI window could not be opened; keeping the host running headless until Ctrl-C";

const TAB_HEIGHT: f32 = 28.0;
const TOOLBAR_BUTTON: f32 = 32.0;
const TOOLBAR_ICON: f32 = 24.0;
const BOTTOM_BAR_HEIGHT: f32 = 24.0;
const MENU_BAR_HEIGHT: f32 = 22.0;
const HEADER_HEIGHT: f32 = 24.0;
const STATUS_BAR_FIXED: f32 = 22.0;
const TOOLBAR_SEPARATOR_WIDTH: f32 = 2.0;
const TOOLBAR_SEPARATOR_GAP: f32 = 10.0;
const STATUS_SPINNER_GLYPH: &str = "◐";

/// Test-only counter used by the pure helper tests.
#[cfg(test)]
const STATUS_BAR_HEIGHT_EXPECTED: f32 = 22.0;

static FORWARDED_QUEUE: LazyLock<Mutex<ForwardedQueue>> =
    LazyLock::new(|| Mutex::new(ForwardedQueue::new()));

fn forwarded_queue() -> &'static Mutex<ForwardedQueue> {
    &FORWARDED_QUEUE
}

fn push_forwarded_action(action: ForwardedAction) {
    forwarded_queue()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(action);
}

/// Entry point for the `gpui-ui` binary (uses `std::env::args`).
pub fn run() -> i32 {
    run_desktop(None, false)
}

fn display_available() -> bool {
    if cfg!(any(target_os = "linux", target_os = "freebsd")) {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    } else {
        true
    }
}

type ForwardItem = (Vec<String>, std::sync::mpsc::SyncSender<Result<(), String>>);

async fn run_actions(
    host: &rd_host::HostHandle,
    cli: &rd_host::Cli,
) -> Result<(), rd_host::CliError> {
    for action in &cli.actions {
        match action {
            rd_host::CliAction::AddLinks(values) => {
                for value in values {
                    let result = if value.contains("://") || value.starts_with("magnet:") {
                        host.add_links_text(value.clone(), rd_core::LinkOrigin::StartParameter)
                            .await
                            .map(|_| ())
                    } else {
                        host.add_files(&[PathBuf::from(value)], rd_core::LinkOrigin::StartParameter)
                            .await
                            .map(|_| ())
                    };
                    result.map_err(|err| rd_host::CliError::Usage(err.to_string()))?;
                }
            }
            rd_host::CliAction::AddContainers(paths) => {
                host.add_files(paths, rd_core::LinkOrigin::AddContainerAction)
                    .await
                    .map_err(|err| rd_host::CliError::Usage(err.to_string()))?;
            }
            rd_host::CliAction::AddPasswords(passwords) => {
                host.add_extraction_passwords(passwords)
                    .map_err(|err| rd_host::CliError::Usage(err.to_string()))?;
            }
            rd_host::CliAction::Focus | rd_host::CliAction::Minimize => {}
            rd_host::CliAction::Reconnect => {
                host.request_reconnect()
                    .map_err(|err| rd_host::CliError::Usage(err.to_string()))?;
            }
            rd_host::CliAction::Config(assignment) => {
                let config = host.config_service();
                apply_config(&config, std::slice::from_ref(assignment))?;
            }
        }
    }
    Ok(())
}

async fn wait_for_shutdown_signal(host: &rd_host::Host) {
    let shutdown_requested = host.shutdown_requested();
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            if let Err(err) = result {
                eprintln!("rdownloader: ctrl-c handler failed: {err}");
            }
        }
        _ = shutdown_requested.cancelled() => {}
    }
}

/// Runs the desktop shell or the headless fallback and returns the exit code.
pub fn run_desktop(home: Option<PathBuf>, headless: bool) -> i32 {
    let mut headless = headless;
    let mut raw_args: Vec<String> = std::env::args().collect();
    if let Some(index) = raw_args.iter().position(|arg| arg == "--headless") {
        raw_args.remove(index);
        headless = true;
    }
    let command = match rd_host::parse_from(raw_args.clone()) {
        Ok(command) => command,
        Err(err) => {
            eprintln!("{}", err.render());
            return err.exit_code();
        }
    };
    let cli = match command {
        rd_host::CliCommand::Help(text) | rd_host::CliCommand::Version(text) => {
            print!("{text}");
            return 0;
        }
        rd_host::CliCommand::Run(cli) => cli,
    };

    let paths = match rd_host::resolve_home(cli.home.as_deref().or(home.as_deref())) {
        Ok(paths) => paths,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    let home_path = paths.home().to_path_buf();

    if !cli.new_instance {
        if let Some(result) = rd_host::try_forward(&home_path, &raw_args) {
            if result.ok {
                println!("forwarded to running instance");
                return 0;
            }
            eprintln!("forward rejected: {:?}", result.message);
        }
    }

    let (forward_tx, mut forward_rx) = tokio::sync::mpsc::unbounded_channel::<ForwardItem>();
    let guard = if cli.new_instance {
        None
    } else {
        let tx = forward_tx.clone();
        let callback = Arc::new(move |args: Vec<String>| -> Result<(), String> {
            let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
            tx.send((args, reply_tx))
                .map_err(|_| "host is not accepting commands".to_string())?;
            reply_rx
                .recv_timeout(rd_host::FORWARD_TIMEOUT)
                .map_err(|_| "host did not answer in time".to_string())?
        });
        match rd_host::InstanceGuard::acquire(&home_path, callback) {
            Ok(guard) => Some(guard),
            Err(rd_host::InstanceError::LockHeld(_)) => {
                if let Some(result) = rd_host::try_forward(&home_path, &raw_args) {
                    if result.ok {
                        println!("forwarded to running instance");
                        return 0;
                    }
                }
                eprintln!("another instance already holds {}", home_path.display());
                return 1;
            }
            Err(err) => {
                eprintln!("single-instance guard failed: {err}");
                return 1;
            }
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(rd_core::runtime::default_workers())
        .thread_name("rd-worker")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("failed to start runtime: {err}");
            return 1;
        }
    };

    let use_headless = headless || !display_available();
    let host = match runtime.block_on(rd_host::RuntimeBuilder::new().home(&home_path).build()) {
        Ok(host) => host,
        Err(err) => {
            eprintln!("host start failed: {err}");
            return 1;
        }
    };
    let handle = host.handle();

    {
        let forward_handle = handle.clone();
        let forward_runtime = runtime.handle().clone();
        runtime.spawn(async move {
            while let Some((args, reply)) = forward_rx.recv().await {
                let window_action = ForwardedAction::from_args(args.iter().map(String::as_str));
                if let Some(action) = window_action {
                    push_forwarded_action(action);
                }
                let outcome = match rd_host::parse_from(args) {
                    Ok(rd_host::CliCommand::Run(forward_cli)) => {
                        run_actions(&forward_handle, &forward_cli).await
                    }
                    Ok(_) => Ok(()),
                    Err(err) => Err(err),
                };
                let ok = outcome.is_ok();
                let _ = reply.send(outcome.map_err(|err| err.render()));
                if ok {
                    let background = forward_handle.clone();
                    forward_runtime.spawn(async move {
                        background.wait_crawl_settle(Duration::from_secs(2)).await;
                        let _ = background.flush().await;
                    });
                }
            }
        });
    }

    let mut exit_code = 0;
    if let Err(err) = runtime.block_on(run_actions(&handle, &cli)) {
        eprintln!("{}", err.render());
        exit_code = err.exit_code();
    }
    let has_crawl_actions = cli.actions.iter().any(|action| {
        matches!(
            action,
            rd_host::CliAction::AddLinks(_) | rd_host::CliAction::AddContainers(_)
        )
    });
    if has_crawl_actions {
        runtime.block_on(handle.wait_crawl_settle(Duration::from_secs(2)));
    }
    let _ = runtime.block_on(handle.flush());

    if use_headless {
        println!("{DISPLAY_MESSAGE}");
        runtime.block_on(wait_for_shutdown_signal(&host));
    } else {
        let backend: Arc<dyn AppBackend> =
            crate::host_backend::HostBackend::new(handle.clone(), runtime.handle().clone());
        let window_opened = Arc::new(AtomicBool::new(false));
        let opened_flag = window_opened.clone();
        let launch = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            gpui_platform::application()
                .with_assets(icons::BundledAssets)
                .run(|cx: &mut gpui::App| {
                    cx.on_window_closed(|cx, _| {
                        if cx.windows().is_empty() {
                            cx.quit();
                        }
                    })
                    .detach();
                    let window_task = open_window_for_backend(backend, cx);
                    cx.spawn(async move |cx| match window_task.await {
                        Ok(handle) => {
                            opened_flag.store(true, Ordering::SeqCst);
                            loop {
                                cx.background_executor()
                                    .timer(Duration::from_millis(250))
                                    .await;
                                if handle
                                    .update(cx, |view, window, cx| {
                                        view.poll_forwarded(window);
                                        view.refresh(cx);
                                        view.poll_clipboard(cx)
                                    })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("rdownloader: failed to open main window: {err}");
                            cx.update(|cx| cx.quit());
                        }
                    })
                    .detach();
                    cx.activate(true);
                });
        }));
        let launched = launch.is_ok() && window_opened.load(Ordering::SeqCst);
        if !launched {
            eprintln!("{LAUNCH_FALLBACK_MESSAGE}");
            runtime.block_on(wait_for_shutdown_signal(&host));
        }
    }

    let report = runtime.block_on(host.shutdown());
    drop(guard);
    runtime.shutdown_timeout(Duration::from_millis(500));
    if !report.clean {
        for error in &report.errors {
            eprintln!("rdownloader: shutdown error: {error}");
        }
        if exit_code == 0 {
            exit_code = 1;
        }
    }
    exit_code
}

/// Opens the main window on a running GPUI application.
pub fn open_window_for_backend(
    backend: Arc<dyn AppBackend>,
    cx: &mut gpui::App,
) -> gpui::Task<gpui::Result<gpui::WindowHandle<MainWindow>>> {
    let state = backend.snapshot();
    let stored = WindowGeometry::from_state(&state);
    let work = cx
        .primary_display()
        .map(|display| {
            let bounds = display.visible_bounds();
            Rect {
                x: f32::from(bounds.origin.x).round() as i32,
                y: f32::from(bounds.origin.y).round() as i32,
                width: f32::from(bounds.size.width).round() as i32,
                height: f32::from(bounds.size.height).round() as i32,
            }
        })
        .unwrap_or(Rect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        });
    let geometry = stored.clamp_to_work_area(work);
    let bounds = gpui::Bounds::new(
        gpui::point(px(geometry.x as f32), px(geometry.y as f32)),
        size(px(geometry.width as f32), px(geometry.height as f32)),
    );
    let window_bounds = if geometry.maximized {
        WindowBounds::Maximized(bounds)
    } else {
        WindowBounds::Windowed(bounds)
    };
    cx.open_window(
        WindowOptions {
            window_bounds: Some(window_bounds),
            titlebar: Some(TitlebarOptions {
                title: Some("RDownloader".into()),
                ..Default::default()
            }),
            focus: true,
            ..Default::default()
        },
        |_, cx| cx.new(|cx| MainWindow::new(backend, cx)),
    )
}

fn to_gpui_color(c: rd_theme::Rgba) -> gpui::Rgba {
    rgba(((c.r as u32) << 24) | ((c.g as u32) << 16) | ((c.b as u32) << 8) | c.a as u32)
}

const PASSWORD_SALT_LEN: usize = 16;
const PASSWORD_HASH_LEN: usize = 32;
const PASSWORD_HASH_PREFIX: &str = "argon2id$";
const LEGACY_SHA256_PREFIX: &str = "sha256:";

fn argon2_hash(password: &str, salt: &[u8]) -> [u8; PASSWORD_HASH_LEN] {
    let mut out = [0u8; PASSWORD_HASH_LEN];
    argon2::Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .expect("argon2 default parameters accept 16-byte salt and 32-byte output");
    out
}

fn password_hash(password: &str) -> String {
    use rand::RngCore;
    let mut salt = [0u8; PASSWORD_SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    let hash = argon2_hash(password, &salt);
    format!(
        "{PASSWORD_HASH_PREFIX}{}${}",
        hex::encode(salt),
        hex::encode(hash)
    )
}

fn is_password_hash(value: &str) -> bool {
    value.starts_with(PASSWORD_HASH_PREFIX) || value.starts_with(LEGACY_SHA256_PREFIX)
}

fn verify_password(candidate: &str, stored: &str) -> bool {
    if let Some(expected_hex) = stored.strip_prefix(LEGACY_SHA256_PREFIX) {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(candidate.as_bytes());
        let computed = hex::encode(hasher.finalize());
        return rd_security::constant_time_eq(computed.as_bytes(), expected_hex.as_bytes());
    }
    let Some(rest) = stored.strip_prefix(PASSWORD_HASH_PREFIX) else {
        return false;
    };
    let Some((salt_hex, expected_hex)) = rest.split_once('$') else {
        return false;
    };
    let (Ok(salt), Ok(expected)) = (hex::decode(salt_hex), hex::decode(expected_hex)) else {
        return false;
    };
    if salt.len() != PASSWORD_SALT_LEN || expected.len() != PASSWORD_HASH_LEN {
        return false;
    }
    let computed = argon2_hash(candidate, &salt);
    rd_security::constant_time_eq(&computed, &expected)
}

/// Hashes raw `gui.password_protection_hash` input so plaintext never reaches config.
fn prepare_config_value(namespace: &str, key: &str, value: Value) -> Value {
    if namespace == "gui" && key == "password_protection_hash" {
        if let Some(raw) = value.as_str() {
            if !raw.is_empty() && !is_password_hash(raw) {
                return Value::String(password_hash(raw));
            }
        }
    }
    value
}

struct TooltipText {
    text: SharedString,
    bg: gpui::Rgba,
    fg: gpui::Rgba,
}

impl Render for TooltipText {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_1()
            .py(px(2.0))
            .rounded_sm()
            .bg(self.bg)
            .text_color(self.fg)
            .text_xs()
            .child(self.text.clone())
    }
}

fn with_tooltip(
    el: Stateful<Div>,
    text: SharedString,
    bg: gpui::Rgba,
    fg: gpui::Rgba,
) -> Stateful<Div> {
    el.tooltip(move |_window, cx| {
        let text = text.clone();
        cx.new(|_| TooltipText { text, bg, fg }).into()
    })
}

fn modal_overlay(tokens: &rd_theme::ThemeTokens, card: Div) -> Div {
    div()
        .absolute()
        .top(px(0.0))
        .left(px(0.0))
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(to_gpui_color(tokens.fg).alpha(0.4))
        .child(card)
}

fn dialog_card(tokens: &rd_theme::ThemeTokens, width: f32) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .w(px(width))
        .bg(to_gpui_color(tokens.surface))
        .border_1()
        .border_color(to_gpui_color(tokens.border))
        .rounded_md()
        .text_color(to_gpui_color(tokens.fg))
        .text_xs()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum InputTarget {
    #[default]
    None,
    AddLinksText,
    AddLinksDestination,
    AddLinksPackage,
    AddLinksArchivePassword,
    AddLinksDownloadPassword,
    AddLinksComment,
    CommentPrompt,
    AddContainerInput,
    AddContainerPassword,
    ContainerPassword,
    FolderChooserPath,
    FolderChooserNewName,
    NewPackageName,
    MergeNewName,
    AskPasswordUsername,
    AskPasswordPassword,
    AskPasswordLink,
    SearchDownloads,
    SearchLinkgrabber,
    MyJdEmail,
    MyJdPassword,
    MyJdDevice,
    CaptchaAnswer,
    Rename,
    SettingsField,
    AdvancedSearch,
    RuleName,
    RuleCondition,
    RuleAction,
    UnlockPassword,
}

#[derive(Clone, Copy, Debug)]
struct ContextMenuState {
    node: NodeId,
    x: f32,
    y: f32,
}

#[derive(Clone, Debug)]
struct RenameState {
    node: NodeId,
    target: RenameTarget,
    text: String,
    error: Option<&'static str>,
}

#[derive(Clone, Debug)]
struct SettingsEditorState {
    namespace: &'static str,
    key: &'static str,
    draft: String,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FolderPurpose {
    AddLinksDestination,
    Settings(&'static str, &'static str),
    ContextDownloadFolder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FolderRequestKind {
    Browse,
    Submit,
}

struct FolderChooserState {
    dialog: FolderChooserDialog,
    purpose: FolderPurpose,
    request_id: u64,
    pending_path: String,
    pending_submit: bool,
}

struct RuleEditorState {
    packagizer: Option<PackagizerRuleEditor>,
    linkfilter: Option<LinkFilterRuleEditor>,
    error: Option<&'static str>,
    condition_index: Option<usize>,
    action_index: Option<usize>,
}

struct CaptchaWizardState {
    wizard: CaptchaWizard,
    error: Option<&'static str>,
}

#[derive(Clone)]
struct ClosePromptState {
    dont_ask_again: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WindowAction {
    Minimize,
    Activate,
}

struct CommentPromptState {
    nodes: Vec<NodeId>,
    text: String,
}

struct RowRenderSpec<'a> {
    projection: &'a TableProjection,
    columns: &'a ColumnState,
    defs: &'a [ColumnDef],
    node: NodeId,
    ix: usize,
    linkgrabber: bool,
}

pub struct MainWindow {
    bridge: UiBridge,
    state: Arc<AppState>,
    theme: UiTheme,
    i18n: I18n,
    tab: Tab,
    shortcuts: ShortcutTable,
    downloads: TableProjection,
    linkgrabber: TableProjection,
    downloads_columns: ColumnState,
    linkgrabber_columns: ColumnState,
    toolbar: ToolbarModel,
    status: StatusBarModel,
    downloads_search: SearchField,
    linkgrabber_search: SearchField,
    last_search_history: Value,
    add_links: AddLinksDialog,
    add_links_error: Vec<&'static str>,
    add_container: Option<AddContainerDialog>,
    add_container_error: Option<&'static str>,
    container_password: Option<ContainerPasswordDialog>,
    container_password_error: Option<&'static str>,
    folder_chooser: Option<FolderChooserState>,
    folder_error: Option<&'static str>,
    folder_request_seq: u64,
    new_package: Option<NewPackageDialog>,
    new_package_error: Option<&'static str>,
    merge_dialog: Option<MergePackageDialog>,
    merge_error: Option<&'static str>,
    ask_password: Option<AskPasswordDialog>,
    ask_password_error: Option<&'static str>,
    file_exists: Option<FileExistsDialog>,
    confirm_delete: Option<ConfirmDeleteDialog>,
    rule_editor: Option<RuleEditorState>,
    captcha_wizard: Option<CaptchaWizardState>,
    close_prompt: Option<ClosePromptState>,
    close_notice: Option<&'static str>,
    close_handler_registered: bool,
    pending_window_action: Option<WindowAction>,
    about_open: bool,
    quick_filter_open: bool,
    comment_prompt: Option<CommentPromptState>,
    last_engine: EngineState,
    myjd_draft: MyJdConnectForm,
    captcha: Option<CaptchaDialog>,
    captcha_origin: Rc<Cell<(f32, f32)>>,
    context_menu: Option<ContextMenuState>,
    menu_open: Option<&'static str>,
    menu_submenu: Option<String>,
    column_chooser_open: bool,
    status_overflow_open: bool,
    tray_menu_open: bool,
    search_category_open: bool,
    input_target: InputTarget,
    rename: Option<RenameState>,
    settings_editor: Option<SettingsEditorState>,
    settings_errors: BTreeMap<(String, String), String>,
    advanced: AdvancedSettingsModel,
    advanced_query_text: String,
    rule_name_focus: bool,
    focus: FocusHandle,
    downloads_scroll: UniformListScrollHandle,
    linkgrabber_scroll: UniformListScrollHandle,
    selected_section: usize,
    show_overview: bool,
    show_properties: bool,
    show_sidebar: bool,
    lg_quick_cache: QuickFilterCache,
    lg_highlight: Option<(QuickFilterGroup, String)>,
    last_lg_count: usize,
    last_reconnect: bool,
    last_update_available: bool,
    last_captcha_count: usize,
    bubbles: BubbleStack,
    password: PasswordProtection,
    unlock_draft: String,
    unlock_error: Option<&'static str>,
    close_model: CloseModel,
    tray_model: TrayModel,
    clipboard_armed: bool,
    clipboard_last: Option<String>,
    last_geometry: Option<WindowGeometry>,
    error_banner: Option<String>,
}

impl MainWindow {
    fn new(backend: Arc<dyn AppBackend>, cx: &mut Context<Self>) -> Self {
        let bridge = UiBridge::new(backend);
        let state = bridge.snapshot();
        let i18n = i18n_keys::i18n();
        let theme = UiTheme::from_state(&state);
        let downloads_state = load_downloads_table_state(&state);
        let mut downloads = TableProjection::build(Arc::new(
            crate::table::TableSnapshot::from_downloads(&state),
        ));
        downloads.set_sort(downloads_state.sort);
        let lg_value = state
            .config_value(GUI_NAMESPACE, "linkgrabber_table_state")
            .map(|value| PersistedTableState::from_value(value, LINKGRABBER_COLUMNS))
            .unwrap_or_else(|| PersistedTableState::default_for(LINKGRABBER_COLUMNS));
        let mut linkgrabber = TableProjection::build(Arc::new(
            crate::table::TableSnapshot::from_linkgrabber(&state),
        ));
        linkgrabber.set_sort(lg_value.sort);
        let toolbar = ToolbarModel::derive(&state);
        let status = StatusBarModel::derive(&state);
        let myjd_draft = MyJdConnectForm::new(String::new());
        let history_max = state
            .config_value(GUI_NAMESPACE, "search_history_max_length")
            .and_then(Value::as_u64)
            .unwrap_or(25) as usize;
        let history_value = state
            .config_value(GUI_NAMESPACE, "search_history")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        let history = SearchHistory::from_value(&history_value, history_max);
        let mut downloads_search = SearchField::new(PopupDirection::Up);
        downloads_search.set_history_capacity(history_max);
        downloads_search.set_history(history);
        let mut linkgrabber_search = SearchField::new(PopupDirection::Up);
        linkgrabber_search.set_history_capacity(history_max);
        linkgrabber_search.set_history(SearchHistory::from_value(&history_value, history_max));
        let mut lg_quick_cache = QuickFilterCache::new();
        lg_quick_cache.refresh(&state, linkgrabber.quick_filter());
        let bubbles = BubbleStack::from_state(&state);
        let password = PasswordProtection::from_state(&state);
        let selected_section = state
            .config_value(GUI_NAMESPACE, "settings_section")
            .and_then(Value::as_str)
            .and_then(|id| SETTINGS_SECTIONS.iter().position(|s| s.id == id))
            .unwrap_or(0);
        let initial_input_target = if password.is_locked() {
            InputTarget::UnlockPassword
        } else if SETTINGS_SECTIONS
            .get(selected_section)
            .is_some_and(|section| section.id == "advanced")
        {
            InputTarget::AdvancedSearch
        } else {
            InputTarget::None
        };
        let advanced = AdvancedSettingsModel::from_state(&state);
        let show_overview = state
            .config_value(GUI_NAMESPACE, "downloads_overview_visible")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let show_properties = state
            .config_value(GUI_NAMESPACE, "properties_visible")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let initial_sidebar = sidebar_visible(&state);
        let context_menu = None;
        Self {
            bridge,
            last_lg_count: state.linkgrabber.len(),
            last_reconnect: state.status.reconnect_active,
            last_update_available: state.status.update_available,
            last_captcha_count: state.captcha.len(),
            state: state.clone(),
            theme,
            i18n,
            tab: Tab::Downloads,
            shortcuts: ShortcutTable::host_default(),
            downloads,
            linkgrabber,
            downloads_columns: downloads_state.columns,
            linkgrabber_columns: lg_value.columns,
            toolbar,
            status,
            downloads_search,
            linkgrabber_search,
            last_search_history: history_value,
            add_links: AddLinksDialog::new(),
            add_links_error: Vec::new(),
            add_container: None,
            add_container_error: None,
            container_password: None,
            container_password_error: None,
            folder_chooser: None,
            folder_error: None,
            folder_request_seq: 0,
            new_package: None,
            new_package_error: None,
            merge_dialog: None,
            merge_error: None,
            ask_password: None,
            ask_password_error: None,
            file_exists: None,
            confirm_delete: None,
            rule_editor: None,
            captcha_wizard: None,
            close_prompt: None,
            close_notice: None,
            close_handler_registered: false,
            pending_window_action: None,
            about_open: false,
            quick_filter_open: false,
            comment_prompt: None,
            last_engine: state.status.engine,
            myjd_draft,
            captcha: None,
            captcha_origin: Rc::new(Cell::new((0.0, 0.0))),
            context_menu,
            menu_open: None,
            menu_submenu: None,
            column_chooser_open: false,
            status_overflow_open: false,
            tray_menu_open: false,
            search_category_open: false,
            input_target: initial_input_target,
            rename: None,
            settings_editor: None,
            settings_errors: BTreeMap::new(),
            advanced,
            advanced_query_text: String::new(),
            rule_name_focus: false,
            focus: cx.focus_handle(),
            downloads_scroll: UniformListScrollHandle::new(),
            linkgrabber_scroll: UniformListScrollHandle::new(),
            selected_section,
            show_overview,
            show_properties,
            show_sidebar: initial_sidebar,
            lg_quick_cache,
            lg_highlight: None,
            bubbles,
            password,
            unlock_draft: String::new(),
            unlock_error: None,
            close_model: CloseModel::from_state(&state),
            tray_model: TrayModel::derive(&state),
            clipboard_armed: false,
            clipboard_last: None,
            last_geometry: None,
            error_banner: None,
        }
    }

    fn poll_clipboard(&mut self, cx: &mut Context<Self>) {
        let active = self.state.status.clipboard_monitor;
        let text = if active {
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .map(|text| text.to_string())
        } else {
            None
        };
        if let Some(text) = clipboard_monitor_step(
            &mut self.clipboard_armed,
            &mut self.clipboard_last,
            active,
            text.as_deref(),
        ) {
            self.send(UiCommand::ClipboardLinks { text }, cx);
        }
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        let now = now_ms();
        if let Some(state) = self.bridge.sync_snapshot() {
            self.state = state.clone();
            self.theme = UiTheme::from_state(&state);
            self.toolbar = ToolbarModel::derive(&state);
            self.status.tick(&state, now);
            let downloads_snapshot = Arc::new(crate::table::TableSnapshot::from_downloads(&state));
            self.downloads.apply_structural(downloads_snapshot);
            let lg_snapshot = Arc::new(crate::table::TableSnapshot::from_linkgrabber(&state));
            self.linkgrabber.apply_structural(lg_snapshot);
            self.tray_model = TrayModel::derive(&state);
            self.bubbles.set_silent_mode(state.status.silent_mode);
            let applied_query = self.advanced.applied_query().to_owned();
            self.advanced = AdvancedSettingsModel::from_state(&state);
            self.advanced.apply_query(&applied_query);
            if self.password.enabled() && self.password.has_secret() {
                // Keep an unlocked window unlocked across background refreshes.
            }
            let lg_count = state.linkgrabber.len();
            let lg_changed = lg_count != self.last_lg_count;
            if lg_count > self.last_lg_count {
                let growth = lg_count - self.last_lg_count;
                let attention = resolve_new_links_attention(&state, self.tab, growth);
                if attention.switch_tab && self.tab != Tab::Linkgrabber {
                    self.tab = Tab::Linkgrabber;
                }
                if attention.bring_to_front || attention.focus_window {
                    self.pending_window_action = Some(WindowAction::Activate);
                }
                let _ = attention.flash_taskbar; // GPUI windows cannot flash the taskbar; the bubble is the cue.
                if attention.action != NewLinksAction::Nothing {
                    self.bubbles
                        .push_bubble(BubbleKind::NewLinks, vec![growth.to_string()], now);
                }
            }
            self.last_lg_count = lg_count;
            let engine = state.status.engine;
            if engine != self.last_engine {
                match (self.last_engine, engine) {
                    (previous, EngineState::Running) if previous != EngineState::Running => {
                        self.bubbles
                            .push_bubble(BubbleKind::DownloadStarted, Vec::new(), now);
                    }
                    (EngineState::Running, EngineState::Paused | EngineState::Stopped) => {
                        self.bubbles
                            .push_bubble(BubbleKind::DownloadStopped, Vec::new(), now);
                    }
                    _ => {}
                }
                self.last_engine = engine;
            }
            if lg_changed {
                self.lg_quick_cache.invalidate(now);
            }
            if state.status.reconnect_active && !self.last_reconnect {
                self.bubbles
                    .push_bubble(BubbleKind::ReconnectStart, Vec::new(), now);
            }
            self.last_reconnect = state.status.reconnect_active;
            if state.status.update_available && !self.last_update_available {
                self.bubbles
                    .push_bubble(BubbleKind::UpdateAvailable, Vec::new(), now);
            }
            self.last_update_available = state.status.update_available;
            let captcha_count = state.captcha.len();
            if captcha_count > self.last_captcha_count && self.tab != Tab::Downloads {
                self.bubbles.push_bubble(
                    BubbleKind::CaptchaInBackground,
                    vec![captcha_count.to_string()],
                    now,
                );
            }
            self.last_captcha_count = captcha_count;
            self.lg_quick_cache
                .poll(&state, self.linkgrabber.quick_filter(), now);
            if self.captcha.is_none() {
                self.captcha = captcha_dialog_from_state(&state, now);
                if let Some(dialog) = &self.captcha {
                    self.input_target = match dialog.kind {
                        CaptchaDialogKind::Image => InputTarget::CaptchaAnswer,
                        CaptchaDialogKind::MultiClick => InputTarget::None,
                    };
                }
            }
            if self.captcha.is_some() {
                self.lg_quick_cache
                    .refresh(&state, self.linkgrabber.quick_filter());
            }
            if let Some(dialog) = &self.captcha {
                if let Some(action) = dialog.timeout_action(now) {
                    let command = dialog.action_command(action);
                    self.captcha = None;
                    if let Err(err) = self.bridge.send(command) {
                        self.error_banner = Some(err.to_string());
                    }
                }
            }
            self.advanced.apply_due(now);
            self.poll_search_due(now);
            self.bubbles.prune(now);
            cx.notify();
        } else {
            self.lg_quick_cache
                .poll(&self.state, self.linkgrabber.quick_filter(), now);
            if self.advanced.apply_due(now) || self.poll_search_due(now) {
                cx.notify();
            }
            self.bubbles.prune(now);
        }
    }

    fn poll_search_due(&mut self, now: i64) -> bool {
        let mut applied = false;
        if let Some(query) = self.downloads_search.due_query(now) {
            if let Err(err) = self.downloads.set_search(query) {
                self.error_banner = Some(err.to_string());
            }
            applied = true;
        }
        if let Some(query) = self.linkgrabber_search.due_query(now) {
            if let Err(err) = self.linkgrabber.set_search(query) {
                self.error_banner = Some(err.to_string());
            }
            applied = true;
        }
        applied
    }

    fn poll_forwarded(&mut self, window: &mut Window) {
        let action = forwarded_queue()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        match action {
            Some(ForwardedAction::Focus) => window.activate_window(),
            Some(ForwardedAction::Minimize) => window.minimize_window(),
            None => {}
        }
    }

    fn send(&mut self, command: UiCommand, cx: &mut Context<Self>) {
        match self.bridge.send(command) {
            Ok(()) => self.error_banner = None,
            Err(err) => self.error_banner = Some(err.to_string()),
        }
        self.refresh(cx);
        cx.notify();
    }

    fn persist_config(&mut self, namespace: &str, key: &str, value: Value) {
        let command = UiCommand::SetConfig {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
            value,
        };
        if let Err(err) = self.bridge.send(command) {
            self.error_banner = Some(err.to_string());
        }
    }

    fn set_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        if self.tab != tab {
            self.blur_search(true);
            self.blur_settings(true);
        }
        self.tab = tab;
        self.context_menu = None;
        self.menu_open = None;
        self.search_category_open = false;
        if self.input_target != InputTarget::UnlockPassword
            && self.input_target != InputTarget::SettingsField
        {
            self.input_target = InputTarget::None;
        }
        if tab == Tab::Settings
            && SETTINGS_SECTIONS
                .get(self.selected_section)
                .is_some_and(|section| section.id == "advanced")
        {
            self.input_target = InputTarget::AdvancedSearch;
        }
        cx.notify();
    }

    fn settings_section_index(&self, id: &str) -> usize {
        SETTINGS_SECTIONS
            .iter()
            .position(|section| section.id == id)
            .unwrap_or(0)
    }

    fn default_download_folder(&self) -> String {
        self.state
            .config_value("general", "DefaultDownloadFolder")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned()
    }

    fn open_add_links(&mut self, cx: &mut Context<Self>) {
        let folder = self.default_download_folder();
        self.add_links.open(folder);
        self.add_links.apply_remembered_size(&self.state);
        if let Some(saved) = persisted_dialog_value(&self.state, DIALOG_STATE_KEY, "add_links") {
            if let Some(items) = saved.get("destination_history").and_then(Value::as_array) {
                self.add_links.destination_history = items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
            }
            if let Some(items) = saved.get("package_history").and_then(Value::as_array) {
                self.add_links.package_history = items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
            }
        }
        self.add_links_error.clear();
        self.input_target = InputTarget::AddLinksText;
        cx.notify();
    }

    fn close_add_links(&mut self, cx: &mut Context<Self>) {
        if !self.add_links.open {
            return;
        }
        self.add_links.remember_destination();
        self.add_links.remember_package();
        let history = serde_json::json!({
            "destination_history": self.add_links.destination_history,
            "package_history": self.add_links.package_history,
        });
        let state = self.state.clone();
        let command =
            persist_dialog_value(&state, DIALOG_STATE_KEY, AddLinksDialog::DIALOG_ID, history);
        if let Err(err) = self.bridge.send(command) {
            eprintln!("rdownloader: failed to persist add-links state: {err}");
        }
        let size_command = self.add_links.persist_size_command(&state);
        if let Err(err) = self.bridge.send(size_command) {
            eprintln!("rdownloader: failed to persist add-links size: {err}");
        }
        self.add_links.close();
        self.add_links_error.clear();
        if self.input_target == InputTarget::AddLinksText
            || self.input_target == InputTarget::AddLinksDestination
            || self.input_target == InputTarget::AddLinksPackage
            || self.input_target == InputTarget::AddLinksArchivePassword
            || self.input_target == InputTarget::AddLinksDownloadPassword
            || self.input_target == InputTarget::AddLinksComment
        {
            self.input_target = InputTarget::None;
        }
        cx.notify();
    }

    fn submit_add_links(&mut self, cx: &mut Context<Self>) {
        match self.add_links.command() {
            Ok(command) => {
                self.close_add_links(cx);
                self.send(command, cx);
            }
            Err(errors) => {
                self.add_links_error = errors;
                cx.notify();
            }
        }
    }

    fn open_add_container(&mut self, cx: &mut Context<Self>) {
        let mut dialog = AddContainerDialog::restore(&self.state);
        dialog.open("");
        self.add_container = Some(dialog);
        self.add_container_error = None;
        self.input_target = InputTarget::AddContainerInput;
        cx.notify();
    }

    fn close_add_container(&mut self, cx: &mut Context<Self>) {
        if let Some(dialog) = self.add_container.take() {
            let state = self.state.clone();
            let command = dialog.policy_command(&state);
            if let Err(err) = self.bridge.send(command) {
                eprintln!("rdownloader: failed to persist container dialog state: {err}");
            }
        }
        self.add_container_error = None;
        if self.input_target == InputTarget::AddContainerInput
            || self.input_target == InputTarget::AddContainerPassword
        {
            self.input_target = InputTarget::None;
        }
        cx.notify();
    }

    fn submit_add_container(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.add_container.as_ref() else {
            return;
        };
        if dialog.needs_password() {
            let input = dialog.input.clone();
            self.add_container = None;
            self.close_add_container(cx);
            self.container_password = Some(ContainerPasswordDialog::new(input));
            self.container_password_error = None;
            self.input_target = InputTarget::ContainerPassword;
            cx.notify();
            return;
        }
        match dialog.command() {
            Ok(command) => {
                self.add_container = None;
                self.close_add_container(cx);
                self.send(command, cx);
                self.bubbles
                    .push_bubble(BubbleKind::ContainerLoaded, Vec::new(), now_ms());
            }
            Err(errors) => {
                self.add_container_error = errors.first().copied();
                cx.notify();
            }
        }
    }

    fn submit_container_password(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.container_password.as_ref() else {
            return;
        };
        match dialog.command() {
            Ok(command) => {
                self.container_password = None;
                self.container_password_error = None;
                self.input_target = InputTarget::None;
                self.send(command, cx);
                self.bubbles
                    .push_bubble(BubbleKind::ContainerLoaded, Vec::new(), now_ms());
            }
            Err(errors) => {
                self.container_password_error = errors.first().copied();
                cx.notify();
            }
        }
    }

    fn open_folder_chooser(
        &mut self,
        path: String,
        purpose: FolderPurpose,
        cx: &mut Context<Self>,
    ) {
        let mut dialog = FolderChooserDialog::new();
        dialog.open(path.clone());
        self.folder_chooser = Some(FolderChooserState {
            dialog,
            purpose,
            request_id: 0,
            pending_path: String::new(),
            pending_submit: false,
        });
        self.folder_error = None;
        self.input_target = InputTarget::FolderChooserPath;
        self.start_folder_listing(path, FolderRequestKind::Browse, cx);
    }

    fn start_folder_listing(
        &mut self,
        path: String,
        kind: FolderRequestKind,
        cx: &mut Context<Self>,
    ) {
        let trimmed = path.trim().to_owned();
        self.folder_request_seq = self.folder_request_seq.wrapping_add(1);
        let request_id = self.folder_request_seq;
        let Some(state) = self.folder_chooser.as_mut() else {
            return;
        };
        state.request_id = request_id;
        state.pending_path = trimmed.clone();
        state.pending_submit = kind == FolderRequestKind::Submit;
        state.dialog.begin_listing();
        if kind == FolderRequestKind::Browse {
            state.dialog.path = trimmed.clone();
        }
        self.folder_error = None;
        let rx = self.bridge.list_subdirectories(trimmed);
        cx.spawn(async move |weak, cx| {
            let result = rx.await.unwrap_or_else(|_| {
                Err(ServiceError::Internal(
                    "directory listing task cancelled".to_string(),
                ))
            });
            let _ = weak.update(cx, |this, cx| {
                this.finish_folder_listing(request_id, result, cx);
            });
        })
        .detach();
        cx.notify();
    }

    fn finish_folder_listing(
        &mut self,
        request_id: u64,
        result: Result<Vec<String>, ServiceError>,
        cx: &mut Context<Self>,
    ) {
        let Some(state) = self.folder_chooser.as_mut() else {
            return;
        };
        if state.request_id != request_id {
            return;
        }
        let pending_path = state.pending_path.clone();
        let pending_submit = state.pending_submit;
        if state.dialog.path.trim() != pending_path {
            state.dialog.listing = false;
            state.pending_submit = false;
            cx.notify();
            return;
        }
        match result {
            Ok(directories) => {
                state.dialog.apply_listing(pending_path, directories);
                if !pending_submit {
                    cx.notify();
                    return;
                }
                let resolved = state.dialog.resolved_path();
                let purpose = state.purpose;
                state.dialog.remember_current();
                self.folder_chooser = None;
                self.folder_error = None;
                self.input_target = InputTarget::None;
                self.apply_folder_choice(purpose, resolved, cx);
            }
            Err(_) => {
                state
                    .dialog
                    .fail_listing("dialog.folder_chooser.list_error");
                if pending_submit {
                    self.folder_error = Some("dialog.folder_chooser.list_error");
                }
                cx.notify();
            }
        }
    }

    fn apply_folder_choice(
        &mut self,
        purpose: FolderPurpose,
        path: String,
        cx: &mut Context<Self>,
    ) {
        match purpose {
            FolderPurpose::AddLinksDestination => {
                self.add_links.destination = path;
                self.input_target = InputTarget::AddLinksDestination;
            }
            FolderPurpose::Settings(namespace, key) => {
                self.send(
                    UiCommand::SetConfig {
                        namespace: namespace.to_owned(),
                        key: key.to_owned(),
                        value: Value::String(path),
                    },
                    cx,
                );
            }
            FolderPurpose::ContextDownloadFolder => {
                let nodes = self.selection_nodes(self.tab == Tab::Linkgrabber);
                if !nodes.is_empty() {
                    self.send(
                        UiCommand::SetDownloadFolder {
                            nodes,
                            folder: path,
                        },
                        cx,
                    );
                }
            }
        }
        cx.notify();
    }

    fn browse_folder_child(&mut self, name: &str, cx: &mut Context<Self>) {
        let Some(target) = self
            .folder_chooser
            .as_ref()
            .map(|state| state.dialog.child_path(name))
        else {
            return;
        };
        self.start_folder_listing(target, FolderRequestKind::Browse, cx);
    }

    fn browse_folder_parent(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self
            .folder_chooser
            .as_ref()
            .and_then(|state| state.dialog.parent_path())
        else {
            return;
        };
        self.start_folder_listing(target, FolderRequestKind::Browse, cx);
    }

    fn submit_folder_chooser(&mut self, cx: &mut Context<Self>) {
        let Some(state) = self.folder_chooser.as_ref() else {
            return;
        };
        match state.dialog.validate() {
            Ok(_) => {
                let path = state.dialog.path.trim().to_owned();
                self.folder_error = None;
                self.start_folder_listing(path, FolderRequestKind::Submit, cx);
            }
            Err(errors) => {
                self.folder_error = errors.first().copied();
                cx.notify();
            }
        }
    }

    fn open_new_package(&mut self, name: String, cx: &mut Context<Self>) {
        let mut dialog = NewPackageDialog::new();
        dialog.open(name);
        self.new_package = Some(dialog);
        self.new_package_error = None;
        self.input_target = InputTarget::NewPackageName;
        cx.notify();
    }

    fn submit_new_package(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.new_package.as_ref() else {
            return;
        };
        match dialog.validate() {
            Ok(name) => {
                self.new_package = None;
                self.new_package_error = None;
                self.input_target = InputTarget::None;
                let packages: Vec<NodeId> = self
                    .selection_nodes(self.tab == Tab::Linkgrabber)
                    .into_iter()
                    .filter(|node| matches!(node, NodeId::Package(_)))
                    .collect();
                if packages.is_empty() {
                    self.error_banner =
                        Some(self.i18n.t("disabled.no_package_selected").to_owned());
                    cx.notify();
                    return;
                }
                for node in packages {
                    self.send(
                        UiCommand::Rename {
                            node,
                            name: name.clone(),
                        },
                        cx,
                    );
                }
            }
            Err(errors) => {
                self.new_package_error = errors.first().copied();
                cx.notify();
            }
        }
    }

    fn open_merge_package(&mut self, cx: &mut Context<Self>) {
        let mut targets: Vec<String> = self
            .state
            .packages
            .iter()
            .map(|pkg| pkg.name.clone())
            .collect();
        targets.sort();
        targets.dedup();
        self.merge_dialog = Some(MergePackageDialog::new(targets));
        self.merge_error = None;
        self.input_target = InputTarget::None;
        cx.notify();
    }

    fn open_comment_prompt(&mut self, nodes: Vec<NodeId>, cx: &mut Context<Self>) {
        if nodes.is_empty() {
            return;
        }
        self.comment_prompt = Some(CommentPromptState {
            nodes,
            text: String::new(),
        });
        self.input_target = InputTarget::CommentPrompt;
        cx.notify();
    }

    fn submit_comment_prompt(&mut self, cx: &mut Context<Self>) {
        let Some(prompt) = self.comment_prompt.take() else {
            return;
        };
        self.input_target = InputTarget::None;
        let comment = if prompt.text.trim().is_empty() {
            None
        } else {
            Some(prompt.text)
        };
        self.send(
            UiCommand::SetComment {
                nodes: prompt.nodes,
                comment,
            },
            cx,
        );
    }

    fn submit_merge_package(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.merge_dialog.as_ref() else {
            return;
        };
        match dialog.validate() {
            Ok(_) => {
                self.merge_dialog = None;
                self.merge_error = None;
                self.input_target = InputTarget::None;
                self.error_banner = Some(
                    "merging packages is not exposed by the current rd-host handle".to_owned(),
                );
                cx.notify();
            }
            Err(errors) => {
                self.merge_error = errors.first().copied();
                cx.notify();
            }
        }
    }

    fn open_ask_password(&mut self, kind: AskPasswordKind, cx: &mut Context<Self>) {
        let dialog = AskPasswordDialog::new(kind, now_ms());
        self.input_target = if kind.needs_username() {
            InputTarget::AskPasswordUsername
        } else if kind.needs_link() {
            InputTarget::AskPasswordLink
        } else if kind.needs_password() {
            InputTarget::AskPasswordPassword
        } else {
            InputTarget::None
        };
        self.ask_password = Some(dialog);
        self.ask_password_error = None;
        cx.notify();
    }

    fn submit_ask_password(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.ask_password.as_ref() else {
            return;
        };
        match dialog.validate(now_ms()) {
            Ok(answer) => {
                let kind = answer.kind;
                self.ask_password = None;
                self.ask_password_error = None;
                self.input_target = InputTarget::None;
                let message = match kind {
                    AskPasswordKind::Download => {
                        "setting download passwords is not exposed by the current rd-host handle"
                    }
                    AskPasswordKind::Crawler => {
                        "crawler passwords are not exposed by the current rd-host handle"
                    }
                    AskPasswordKind::UserPassword => {
                        "user credentials are not exposed by the current rd-host handle"
                    }
                    AskPasswordKind::CryptedLink => {
                        "crypted links are not exposed by the current rd-host handle"
                    }
                    AskPasswordKind::DownloadLink => {
                        "download link input is not exposed by the current rd-host handle"
                    }
                    AskPasswordKind::Extraction => {
                        "extraction passwords are not exposed by the current rd-host handle"
                    }
                };
                self.error_banner = Some(message.to_owned());
                cx.notify();
            }
            Err(errors) => {
                self.ask_password_error = errors.first().copied();
                cx.notify();
            }
        }
    }

    fn open_rule_editor(&mut self, kind: &str, cx: &mut Context<Self>) {
        let state = &self.state;
        let packagizer = if kind == "packagizer" {
            Some(PackagizerRuleEditor::new())
        } else {
            None
        };
        let linkfilter = if kind == "linkfilter" {
            Some(LinkFilterRuleEditor::new())
        } else {
            None
        };
        let _ = state;
        self.rule_editor = Some(RuleEditorState {
            packagizer,
            linkfilter,
            error: None,
            condition_index: None,
            action_index: None,
        });
        self.rule_name_focus = true;
        self.input_target = InputTarget::RuleName;
        cx.notify();
    }

    fn edit_packagizer_rule(&mut self, rule: &rd_core::PackagizerRule, cx: &mut Context<Self>) {
        self.rule_editor = Some(RuleEditorState {
            packagizer: Some(PackagizerRuleEditor::from_rule(rule)),
            linkfilter: None,
            error: None,
            condition_index: None,
            action_index: None,
        });
        self.rule_name_focus = true;
        self.input_target = InputTarget::RuleName;
        cx.notify();
    }

    fn edit_linkfilter_rule(&mut self, rule: &rd_core::LinkFilterRule, cx: &mut Context<Self>) {
        self.rule_editor = Some(RuleEditorState {
            packagizer: None,
            linkfilter: Some(LinkFilterRuleEditor::from_rule(rule)),
            error: None,
            condition_index: None,
            action_index: None,
        });
        self.rule_name_focus = true;
        self.input_target = InputTarget::RuleName;
        cx.notify();
    }

    fn save_rule_editor(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = self.rule_editor.as_ref() else {
            return;
        };
        let state = self.state.clone();
        let result = if let Some(pack) = &editor.packagizer {
            pack.persist_command(&state)
        } else if let Some(filter) = &editor.linkfilter {
            filter.persist_command(&state)
        } else {
            return;
        };
        match result {
            Ok(command) => {
                self.rule_editor = None;
                self.rule_name_focus = false;
                self.input_target = InputTarget::None;
                self.send(command, cx);
            }
            Err(errors) => {
                if let Some(editor) = self.rule_editor.as_mut() {
                    editor.error = errors.first().copied();
                }
                cx.notify();
            }
        }
    }

    fn close_rule_editor(&mut self, cx: &mut Context<Self>) {
        self.rule_editor = None;
        self.rule_name_focus = false;
        if matches!(
            self.input_target,
            InputTarget::RuleName | InputTarget::RuleCondition | InputTarget::RuleAction
        ) {
            self.input_target = InputTarget::None;
        }
        cx.notify();
    }

    fn open_captcha_wizard(&mut self, cx: &mut Context<Self>) {
        self.captcha_wizard = Some(CaptchaWizardState {
            wizard: CaptchaWizard::from_state(&self.state),
            error: None,
        });
        self.input_target = InputTarget::None;
        cx.notify();
    }

    fn finish_captcha_wizard(&mut self, cx: &mut Context<Self>) {
        let Some(state) = self.captcha_wizard.as_mut() else {
            return;
        };
        let commands = state.wizard.finish(&self.state);
        self.captcha_wizard = None;
        for command in commands {
            self.send(command, cx);
        }
    }

    fn close_captcha_wizard(&mut self, cx: &mut Context<Self>) {
        if let Some(state) = self.captcha_wizard.as_mut() {
            state.wizard.cancel();
        }
        self.captcha_wizard = None;
        cx.notify();
    }

    fn selection_nodes(&self, linkgrabber: bool) -> Vec<NodeId> {
        let proj = if linkgrabber {
            &self.linkgrabber
        } else {
            &self.downloads
        };
        proj.selection().to_vec()
    }

    fn blur_search(&mut self, permanent: bool) {
        if matches!(
            self.input_target,
            InputTarget::SearchDownloads | InputTarget::SearchLinkgrabber
        ) {
            self.downloads_search.focus_lost(permanent);
            self.linkgrabber_search.focus_lost(permanent);
        }
    }

    fn blur_settings(&mut self, commit: bool) {
        if self.input_target == InputTarget::SettingsField && commit {
            self.commit_settings_edit();
        }
    }

    fn persist_search_history(&mut self, cx: &mut Context<Self>) {
        let value = if self.tab == Tab::Linkgrabber || !self.linkgrabber_search.text().is_empty() {
            self.linkgrabber_search.history_value()
        } else {
            self.downloads_search.history_value()
        };
        if value != self.last_search_history {
            self.last_search_history = value.clone();
            self.persist_config(GUI_NAMESPACE, "search_history", value);
            cx.notify();
        }
    }

    fn persist_downloads_state(&mut self, _cx: &mut Context<Self>) {
        let value = persist_downloads_state(&self.downloads, &self.downloads_columns).to_value();
        self.persist_config(GUI_NAMESPACE, DOWNLOADS_TABLE_STATE_KEY, value);
    }

    fn persist_linkgrabber_state(&mut self, _cx: &mut Context<Self>) {
        let value =
            persist_downloads_state(&self.linkgrabber, &self.linkgrabber_columns).to_value();
        self.persist_config(GUI_NAMESPACE, "linkgrabber_table_state", value);
    }

    fn apply_pending_scroll(&mut self, cx: &mut Context<Self>) {
        let handle = if self.tab == Tab::Linkgrabber {
            &self.linkgrabber_scroll
        } else {
            &self.downloads_scroll
        };
        let projection = if self.tab == Tab::Linkgrabber {
            &mut self.linkgrabber
        } else {
            &mut self.downloads
        };
        if let Some(scroll) = projection.take_pending_scroll() {
            handle.scroll_to_item(scroll.first_row, gpui::ScrollStrategy::Top);
        }
        cx.notify();
    }

    fn apply_selection_step(&mut self, step: SelectionStep, extend: bool, cx: &mut Context<Self>) {
        let linkgrabber = self.tab == Tab::Linkgrabber;
        let proj = if linkgrabber {
            &mut self.linkgrabber
        } else {
            &mut self.downloads
        };
        let visible_len = proj.visible_len() as isize;
        let page = (visible_len / 3).max(1);
        let delta = match step {
            SelectionStep::PageUp => -page,
            SelectionStep::PageDown => page,
            SelectionStep::First => -visible_len,
            SelectionStep::Last => visible_len,
        };
        proj.move_lead(delta, extend);
        self.apply_pending_scroll(cx);
    }

    fn selection_counts(&self, nodes: &[NodeId]) -> (usize, usize) {
        let mut links = 0usize;
        let mut packages = 0usize;
        for node in nodes {
            match node {
                NodeId::Link(_) => links += 1,
                NodeId::Package(_) => packages += 1,
            }
        }
        (links, packages)
    }

    fn open_confirm_delete(
        &mut self,
        nodes: &[NodeId],
        delete_files: bool,
        final_selection: bool,
        cx: &mut Context<Self>,
    ) {
        let (links, packages) = self.selection_counts(nodes);
        let mut dialog = ConfirmDeleteDialog::new(links, packages, self.state.trash_available);
        dialog.delete_files = delete_files && self.state.trash_available;
        dialog.final_selection = final_selection;
        self.confirm_delete = Some(dialog);
        self.input_target = InputTarget::None;
        cx.notify();
    }

    fn request_delete(
        &mut self,
        nodes: Vec<NodeId>,
        delete_files: bool,
        final_selection: bool,
        cx: &mut Context<Self>,
    ) {
        if nodes.is_empty() {
            return;
        }
        if delete_confirm_dismissed(&self.state) {
            self.send(
                UiCommand::DeleteSelection {
                    nodes,
                    delete_files,
                    final_selection,
                },
                cx,
            );
        } else {
            self.open_confirm_delete(&nodes, delete_files, final_selection, cx);
        }
    }

    fn accept_confirm_delete(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.confirm_delete.clone() else {
            return;
        };
        let nodes = self.selection_nodes(self.tab == Tab::Linkgrabber);
        match dialog.command(&nodes) {
            Ok(command) => {
                let state = self.state.clone();
                if let Some(persist) = dialog.persist_command(&state) {
                    if let Err(err) = self.bridge.send(persist) {
                        eprintln!("rdownloader: failed to persist delete dialog settings: {err}");
                    }
                }
                self.confirm_delete = None;
                self.send(command, cx);
            }
            Err(err) => {
                self.error_banner = Some(self.i18n.t(err.message_key()).to_owned());
                cx.notify();
            }
        }
    }

    fn begin_rename(&mut self, node: NodeId, cx: &mut Context<Self>) {
        let linkgrabber = self.tab == Tab::Linkgrabber;
        let proj = if linkgrabber {
            &self.linkgrabber
        } else {
            &self.downloads
        };
        let (target, text) = match node {
            NodeId::Link(id) => {
                let name = proj
                    .snapshot()
                    .links
                    .get(&id)
                    .map(|link| link.name.to_string())
                    .unwrap_or_default();
                (RenameTarget::Link, name)
            }
            NodeId::Package(id) => {
                let name = proj
                    .snapshot()
                    .package(id)
                    .map(|pkg| pkg.name.to_string())
                    .unwrap_or_default();
                (RenameTarget::Package, name)
            }
        };
        self.rename = Some(RenameState {
            node,
            target,
            text,
            error: None,
        });
        self.context_menu = None;
        self.input_target = InputTarget::Rename;
        cx.notify();
    }

    fn begin_rename_selected(&mut self, cx: &mut Context<Self>) {
        let nodes = self.selection_nodes(self.tab == Tab::Linkgrabber);
        if let Some(node) = nodes.first().copied() {
            self.begin_rename(node, cx);
        }
    }

    fn commit_rename(&mut self, cx: &mut Context<Self>) {
        let Some(rename) = self.rename.clone() else {
            self.input_target = InputTarget::None;
            return;
        };
        match validate_rename(&rename.text, rename.target) {
            Ok(name) => {
                self.rename = None;
                self.input_target = InputTarget::None;
                self.send(
                    UiCommand::Rename {
                        node: rename.node,
                        name,
                    },
                    cx,
                );
            }
            Err(err) => {
                if let Some(state) = self.rename.as_mut() {
                    state.error = Some(err.message_key());
                }
                cx.notify();
            }
        }
    }

    fn commit_settings_edit(&mut self) {
        let Some(editor) = self.settings_editor.take() else {
            return;
        };
        let Some(def) = field_def(editor.namespace, editor.key) else {
            return;
        };
        let parsed = match def.kind {
            SettingsFieldKind::String | SettingsFieldKind::Secret | SettingsFieldKind::Enum(_) => {
                Ok(Value::String(editor.draft.clone()))
            }
            SettingsFieldKind::Bool | SettingsFieldKind::Toggle => {
                match editor.draft.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => Ok(Value::Bool(true)),
                    "false" | "0" | "no" => Ok(Value::Bool(false)),
                    _ => Err("settings.validation.invalid_value"),
                }
            }
            SettingsFieldKind::Int { .. }
            | SettingsFieldKind::Bytes { .. }
            | SettingsFieldKind::BytesPerSec { .. } => editor
                .draft
                .trim()
                .parse::<i64>()
                .map(Value::from)
                .map_err(|_| "settings.validation.invalid_value"),
            SettingsFieldKind::Value => serde_json::from_str::<Value>(editor.draft.trim())
                .map_err(|_| "settings.validation.invalid_value"),
        };
        let value = match parsed {
            Ok(value) => prepare_config_value(editor.namespace, editor.key, value),
            Err(reason) => {
                self.set_settings_error(def, reason);
                self.settings_editor = Some(editor);
                return;
            }
        };
        match SettingsModel::validate(editor.namespace, editor.key, &value) {
            Ok(()) => {
                self.settings_errors
                    .remove(&(editor.namespace.to_owned(), editor.key.to_owned()));
                let command = UiCommand::SetConfig {
                    namespace: editor.namespace.to_owned(),
                    key: editor.key.to_owned(),
                    value,
                };
                if let Err(err) = self.bridge.send(command) {
                    self.set_settings_error(def, &err.to_string());
                }
            }
            Err(err) => {
                let text = settings_error_text(&self.i18n, &err);
                self.settings_errors
                    .insert((editor.namespace.to_owned(), editor.key.to_owned()), text);
                self.settings_editor = Some(editor);
            }
        }
    }

    fn set_settings_error(&mut self, def: SettingsFieldDef, reason: &str) {
        let text = if reason.contains('.') && self.i18n.t(reason) != reason {
            self.i18n.t(reason).to_owned()
        } else {
            reason.to_owned()
        };
        self.settings_errors
            .insert((def.namespace.to_owned(), def.key.to_owned()), text);
    }

    fn set_settings_field(&mut self, def: SettingsFieldDef, value: Value) {
        let value = prepare_config_value(def.namespace, def.key, value);
        match SettingsModel::validate(def.namespace, def.key, &value) {
            Ok(()) => {
                self.settings_errors
                    .remove(&(def.namespace.to_owned(), def.key.to_owned()));
                let command = UiCommand::SetConfig {
                    namespace: def.namespace.to_owned(),
                    key: def.key.to_owned(),
                    value,
                };
                if let Err(err) = self.bridge.send(command) {
                    self.error_banner = Some(err.to_string());
                }
            }
            Err(err) => {
                let text = settings_error_text(&self.i18n, &err);
                self.settings_errors
                    .insert((def.namespace.to_owned(), def.key.to_owned()), text);
            }
        }
    }

    fn reset_settings_field(&mut self, def: SettingsFieldDef) {
        match SettingsModel::reset(self.bridge.backend().as_ref(), def.namespace, def.key) {
            Ok(()) => {
                self.settings_errors
                    .remove(&(def.namespace.to_owned(), def.key.to_owned()));
            }
            Err(err) => {
                let text = settings_error_text(&self.i18n, &err);
                self.settings_errors
                    .insert((def.namespace.to_owned(), def.key.to_owned()), text);
            }
        }
    }

    fn on_row_click(
        &mut self,
        linkgrabber: bool,
        node: NodeId,
        event: &MouseDownEvent,
        cx: &mut Context<Self>,
    ) {
        let mode = if event.modifiers.shift {
            SelectMode::Range
        } else if event.modifiers.control || event.modifiers.platform {
            SelectMode::Toggle
        } else {
            SelectMode::Replace
        };
        self.blur_search(true);
        self.input_target = InputTarget::None;
        self.context_menu = None;
        self.menu_open = None;
        {
            let proj = if linkgrabber {
                &mut self.linkgrabber
            } else {
                &mut self.downloads
            };
            proj.select_click(node, mode);
            if event.click_count >= 2 {
                if let NodeId::Package(pkg) = node {
                    proj.toggle_expanded(pkg);
                }
            }
        }
        if linkgrabber {
            self.persist_linkgrabber_state(cx);
        } else {
            self.persist_downloads_state(cx);
        }
        cx.notify();
    }

    fn open_context_menu(
        &mut self,
        linkgrabber: bool,
        node: NodeId,
        event: &MouseDownEvent,
        cx: &mut Context<Self>,
    ) {
        {
            let proj = if linkgrabber {
                &mut self.linkgrabber
            } else {
                &mut self.downloads
            };
            if !proj.selection().contains(node) {
                proj.select_only(node);
            }
        }
        self.context_menu = Some(ContextMenuState {
            node,
            x: event.position.x.as_f32(),
            y: event.position.y.as_f32(),
        });
        self.menu_open = None;
        cx.notify();
    }

    fn on_toolbar(&mut self, action: ToolbarAction, cx: &mut Context<Self>) {
        match action {
            ToolbarAction::Start => {
                self.send(UiCommand::StartDownloads, cx);
                self.bubbles
                    .push_bubble(BubbleKind::StartPauseStop, Vec::new(), now_ms());
            }
            ToolbarAction::Pause => {
                self.send(UiCommand::PauseDownloads, cx);
                self.bubbles
                    .push_bubble(BubbleKind::StartPauseStop, Vec::new(), now_ms());
            }
            ToolbarAction::Stop => {
                self.send(UiCommand::StopDownloads, cx);
                self.bubbles
                    .push_bubble(BubbleKind::StartPauseStop, Vec::new(), now_ms());
            }
            ToolbarAction::StopMark => {
                let nodes = self.selection_nodes(false);
                self.send(UiCommand::SetStopMark(nodes), cx);
            }
            ToolbarAction::SpeedLimiter => {
                let active = self.toolbar.speed_limiter.active;
                self.persist_config("general", "DownloadSpeedLimitEnabled", Value::Bool(!active));
                self.send(UiCommand::RequestSnapshot, cx);
            }
            ToolbarAction::ClipboardMonitor => {
                let active = self.toolbar.clipboard_monitor.active;
                self.persist_config("gui", "ClipboardMonitored", Value::Bool(!active));
                self.send(UiCommand::RequestSnapshot, cx);
            }
            ToolbarAction::Reconnect => self.send(UiCommand::Reconnect, cx),
            ToolbarAction::AutoReconnect => {
                let active = self.toolbar.auto_reconnect.active;
                self.persist_config("reconnect", "AutoReconnectEnabled", Value::Bool(!active));
                self.send(UiCommand::RequestSnapshot, cx);
            }
            ToolbarAction::UpdateCheck => self.send(UiCommand::CheckForUpdates, cx),
            ToolbarAction::OpenDownloadFolder => {
                let folder = self.default_download_folder();
                if !folder.is_empty() {
                    self.send(UiCommand::OpenDownloadFolder(folder), cx);
                }
            }
            ToolbarAction::SilentMode => {
                let active = self.toolbar.silent_mode.active;
                self.persist_config("gui", "silent_mode", Value::Bool(!active));
                self.send(UiCommand::RequestSnapshot, cx);
            }
            ToolbarAction::GlobalPremium => {
                let active = self.toolbar.global_premium.active;
                self.persist_config("accounts", "use_available_accounts", Value::Bool(!active));
                self.send(UiCommand::RequestSnapshot, cx);
            }
            ToolbarAction::AlwaysOnTop => {
                let active = self.toolbar.always_on_top.active;
                self.persist_config("gui", "always_on_top", Value::Bool(!active));
                self.send(UiCommand::RequestSnapshot, cx);
            }
            ToolbarAction::Settings => {
                self.selected_section = self.settings_section_index("general");
                self.set_tab(Tab::Settings, cx);
            }
        }
    }

    fn on_downloads_menu_action(&mut self, action: DownloadsMenuAction, cx: &mut Context<Self>) {
        let nodes = self.selection_nodes(false);
        let node = self
            .context_menu
            .map(|menu| menu.node)
            .or_else(|| nodes.first().copied());
        self.context_menu = None;
        match action {
            DownloadsMenuAction::AddLinks => self.open_add_links(cx),
            DownloadsMenuAction::AddContainer => self.open_add_container(cx),
            DownloadsMenuAction::Cancel => self.send(UiCommand::CancelDownloads(nodes), cx),
            DownloadsMenuAction::Rename => {
                if let Some(node) = node {
                    self.begin_rename(node, cx);
                }
            }
            DownloadsMenuAction::OpenInBrowser => {
                let url = node
                    .and_then(|node| match node {
                        NodeId::Link(id) => self
                            .downloads
                            .snapshot()
                            .links
                            .get(&id)
                            .map(|link| link.url.to_string()),
                        NodeId::Package(_) => None,
                    })
                    .or_else(|| {
                        nodes.iter().find_map(|node| match node {
                            NodeId::Link(id) => self
                                .downloads
                                .snapshot()
                                .links
                                .get(id)
                                .map(|link| link.url.to_string()),
                            NodeId::Package(_) => None,
                        })
                    });
                if let Some(url) = url {
                    if url.starts_with("http://") || url.starts_with("https://") {
                        cx.open_url(&url);
                        cx.notify();
                    } else {
                        self.error_banner = Some("unsupported URL scheme".to_owned());
                        cx.notify();
                    }
                }
            }
            DownloadsMenuAction::OpenFile | DownloadsMenuAction::OpenDirectory => {
                let folder = node.and_then(|node| match node {
                    NodeId::Link(id) => self
                        .downloads
                        .snapshot()
                        .links
                        .get(&id)
                        .map(|link| (link.download_folder.to_string(), link.name.to_string())),
                    NodeId::Package(_) => None,
                });
                if let Some((folder, name)) = folder {
                    let path = if action == DownloadsMenuAction::OpenDirectory {
                        PathBuf::from(folder)
                    } else {
                        Path::new(&folder).join(&name)
                    };
                    cx.open_with_system(&path);
                    cx.notify();
                } else if action == DownloadsMenuAction::OpenDirectory {
                    let folder = self.default_download_folder();
                    if !folder.is_empty() {
                        self.send(UiCommand::OpenDownloadFolder(folder), cx);
                    }
                }
            }
            DownloadsMenuAction::SetDownloadFolder => {
                if !nodes.is_empty() {
                    let current = self.default_download_folder();
                    self.open_folder_chooser(current, FolderPurpose::ContextDownloadFolder, cx);
                }
            }
            DownloadsMenuAction::SetDownloadPassword => {
                self.open_ask_password(AskPasswordKind::Download, cx);
            }
            DownloadsMenuAction::PackageName => {
                let name = node
                    .and_then(|node| match node {
                        NodeId::Package(id) => self
                            .downloads
                            .snapshot()
                            .package(id)
                            .map(|pkg| pkg.name.to_string()),
                        NodeId::Link(_) => None,
                    })
                    .unwrap_or_default();
                self.open_new_package(name, cx);
            }
            DownloadsMenuAction::SetPriority(priority) => {
                self.send(UiCommand::SetPriority { nodes, priority }, cx);
            }
            DownloadsMenuAction::SetChunks(chunks) => {
                self.send(UiCommand::SetChunks { nodes, chunks }, cx);
            }
            DownloadsMenuAction::SetComment => {
                self.open_comment_prompt(nodes, cx);
            }
            DownloadsMenuAction::MoveUp => {
                self.send(
                    UiCommand::MoveRows {
                        nodes,
                        delta: crate::bridge::MoveDelta::Up,
                    },
                    cx,
                );
            }
            DownloadsMenuAction::MoveDown => {
                self.send(
                    UiCommand::MoveRows {
                        nodes,
                        delta: crate::bridge::MoveDelta::Down,
                    },
                    cx,
                );
            }
            DownloadsMenuAction::MoveTop => {
                self.send(
                    UiCommand::MoveRows {
                        nodes,
                        delta: crate::bridge::MoveDelta::Top,
                    },
                    cx,
                );
            }
            DownloadsMenuAction::MoveBottom => {
                self.send(
                    UiCommand::MoveRows {
                        nodes,
                        delta: crate::bridge::MoveDelta::Bottom,
                    },
                    cx,
                );
            }
            DownloadsMenuAction::ToggleEnabled => {
                let all_enabled = self.all_selected_enabled(&nodes);
                self.send(
                    UiCommand::SetEnabled {
                        nodes,
                        enabled: !all_enabled,
                    },
                    cx,
                );
            }
            DownloadsMenuAction::ForceDownload => {
                self.send(UiCommand::ForceDownload(nodes), cx);
            }
            DownloadsMenuAction::SetStopMark => {
                self.send(UiCommand::SetStopMark(nodes), cx);
            }
            DownloadsMenuAction::ClearStopMark => {
                self.send(UiCommand::SetStopMark(Vec::new()), cx);
            }
            DownloadsMenuAction::DeleteSelected => {
                self.request_delete(nodes, false, false, cx);
            }
            DownloadsMenuAction::DeleteRecycle => {
                self.request_delete(nodes, true, false, cx);
            }
            DownloadsMenuAction::DeleteFiltered { filter, recycle } => {
                let filtered = filter_nodes(&nodes, filter, &self.downloads);
                self.request_delete(filtered, recycle, false, cx);
            }
            DownloadsMenuAction::OpenProperties => {
                self.show_properties = !self.show_properties;
                cx.notify();
            }
            DownloadsMenuAction::Collapse | DownloadsMenuAction::Expand => {
                let expand = action == DownloadsMenuAction::Expand;
                for node in &nodes {
                    if let NodeId::Package(id) = node {
                        self.downloads.set_expanded(*id, expand);
                    }
                }
                cx.notify();
            }
            DownloadsMenuAction::Copy => {
                self.copy_selection(false, cx);
            }
            DownloadsMenuAction::MergeToPackage => self.open_merge_package(cx),
            other => {
                self.error_banner = Some(format!(
                    "{} is not exposed by the current rd-host handle",
                    self.i18n.t(other.label_key())
                ));
                cx.notify();
            }
        }
    }

    fn on_linkgrabber_menu_action(
        &mut self,
        action: LinkGrabberMenuAction,
        cx: &mut Context<Self>,
    ) {
        let nodes = self.selection_nodes(true);
        let node = self
            .context_menu
            .map(|menu| menu.node)
            .or_else(|| nodes.first().copied());
        self.context_menu = None;
        if let Some(command) = action.ui_command(&nodes) {
            self.send(command, cx);
            return;
        }
        match action {
            LinkGrabberMenuAction::AddLinks => self.open_add_links(cx),
            LinkGrabberMenuAction::Paste => {
                if let Some(text) = cx
                    .read_from_clipboard()
                    .and_then(|item| item.text())
                    .map(|text| text.to_string())
                {
                    self.send(
                        UiCommand::PasteLinks {
                            text,
                            deep_decrypt: false,
                        },
                        cx,
                    );
                }
            }
            LinkGrabberMenuAction::AddContainer => self.open_add_container(cx),
            LinkGrabberMenuAction::Rename => {
                if let Some(node) = node {
                    self.begin_rename(node, cx);
                }
            }
            LinkGrabberMenuAction::SetDownloadFolder => {
                let folder = self.default_download_folder();
                self.open_folder_chooser(folder, FolderPurpose::ContextDownloadFolder, cx);
            }
            LinkGrabberMenuAction::SetDownloadPassword => {
                self.open_ask_password(AskPasswordKind::Download, cx);
            }
            LinkGrabberMenuAction::Enabled(enabled) => {
                self.send(UiCommand::SetEnabled { nodes, enabled }, cx);
            }
            LinkGrabberMenuAction::SetComment => {
                self.open_comment_prompt(nodes, cx);
            }
            LinkGrabberMenuAction::MergeToPackage => self.open_merge_package(cx),
            LinkGrabberMenuAction::Delete => {
                self.request_delete(nodes, false, false, cx);
            }
            LinkGrabberMenuAction::Properties => {
                self.show_properties = !self.show_properties;
                cx.notify();
            }
            LinkGrabberMenuAction::OpenInBrowser => {
                let url = node.and_then(|node| match node {
                    NodeId::Link(id) => self
                        .linkgrabber
                        .snapshot()
                        .links
                        .get(&id)
                        .map(|link| link.url.to_string()),
                    NodeId::Package(_) => None,
                });
                if let Some(url) = url {
                    if url.starts_with("http://") || url.starts_with("https://") {
                        cx.open_url(&url);
                        cx.notify();
                    }
                }
            }
            other => {
                self.error_banner = Some(format!(
                    "{} is not exposed by the current rd-host handle",
                    self.i18n.t(other.label_key())
                ));
                cx.notify();
            }
        }
    }

    fn copy_selection(&mut self, linkgrabber: bool, cx: &mut Context<Self>) {
        let snapshot = if linkgrabber {
            self.linkgrabber.snapshot()
        } else {
            self.downloads.snapshot()
        };
        let urls: Vec<String> = self
            .selection_nodes(linkgrabber)
            .into_iter()
            .filter_map(|node| match node {
                NodeId::Link(id) => snapshot.links.get(&id).map(|l| l.url.to_string()),
                NodeId::Package(_) => None,
            })
            .collect();
        if !urls.is_empty() {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(urls.join("\n")));
        }
        cx.notify();
    }

    fn all_selected_enabled(&self, nodes: &[NodeId]) -> bool {
        let linkgrabber = self.tab == Tab::Linkgrabber;
        let snapshot = if linkgrabber {
            self.linkgrabber.snapshot()
        } else {
            self.downloads.snapshot()
        };
        nodes.iter().all(|node| match node {
            NodeId::Link(id) => snapshot.links.get(id).is_some_and(|link| link.enabled),
            NodeId::Package(id) => snapshot
                .package(*id)
                .map(|pkg| pkg.enabled)
                .unwrap_or(false),
        })
    }

    fn on_downloads_bottom(&mut self, action: BottomAction, cx: &mut Context<Self>) {
        match action {
            BottomAction::AddLinks => self.open_add_links(cx),
            BottomAction::Delete => {
                let nodes = self.selection_nodes(false);
                self.request_delete(nodes, false, false, cx);
            }
            BottomAction::QuickSettings => {
                self.selected_section = self.settings_section_index("general");
                self.set_tab(Tab::Settings, cx);
            }
            BottomAction::Search => {
                self.input_target = InputTarget::SearchDownloads;
                self.search_category_open = false;
                cx.notify();
            }
            BottomAction::Overview => {
                self.show_overview = !self.show_overview;
                self.persist_config(
                    GUI_NAMESPACE,
                    "downloads_overview_visible",
                    Value::Bool(self.show_overview),
                );
                cx.notify();
            }
            BottomAction::QuickFilter => {
                self.quick_filter_open = !self.quick_filter_open;
                cx.notify();
            }
        }
    }

    fn on_linkgrabber_bottom(&mut self, action: LinkGrabberBottomAction, cx: &mut Context<Self>) {
        let actions = LinkGrabberActions::derive(&self.state, self.linkgrabber.selection());
        match action {
            LinkGrabberBottomAction::AddLinks => self.open_add_links(cx),
            LinkGrabberBottomAction::AddContainer => self.open_add_container(cx),
            LinkGrabberBottomAction::PasteLinks => {
                if let Some(text) = cx
                    .read_from_clipboard()
                    .and_then(|item| item.text())
                    .map(|text| text.to_string())
                {
                    self.send(
                        UiCommand::PasteLinks {
                            text,
                            deep_decrypt: false,
                        },
                        cx,
                    );
                }
            }
            LinkGrabberBottomAction::ConfirmSelection => {
                let nodes = self.selection_nodes(true);
                if !nodes.is_empty() {
                    self.send(UiCommand::ConfirmLinks(Some(nodes)), cx);
                }
            }
            LinkGrabberBottomAction::ConfirmAll => {
                self.send(UiCommand::ConfirmLinks(None), cx);
            }
            LinkGrabberBottomAction::AutoConfirm => {
                self.send(UiCommand::SetAutoConfirm(!actions.auto_confirm.active), cx);
            }
            LinkGrabberBottomAction::AutoStart => {
                self.send(UiCommand::SetAutoStart(!actions.auto_start.active), cx);
            }
            LinkGrabberBottomAction::StopAutoConfirm => {
                self.send(UiCommand::SetAutoConfirm(false), cx);
            }
            LinkGrabberBottomAction::LinkFilter => {
                self.send(UiCommand::SetLinkFilter(!actions.link_filter.active), cx);
            }
            LinkGrabberBottomAction::ClearList => {
                self.send(UiCommand::ClearLinkgrabber, cx);
            }
            LinkGrabberBottomAction::AddAtTop => {
                self.persist_config(
                    "linkgrabber",
                    "add_at_top",
                    Value::Bool(!actions.add_at_top.active),
                );
                self.send(UiCommand::RequestSnapshot, cx);
            }
            LinkGrabberBottomAction::QuickSettings => {
                self.selected_section = self.settings_section_index("linkgrabber");
                self.set_tab(Tab::Settings, cx);
            }
            LinkGrabberBottomAction::Search => {
                self.input_target = InputTarget::SearchLinkgrabber;
                self.search_category_open = false;
                cx.notify();
            }
            LinkGrabberBottomAction::Overview => {
                self.show_overview = !self.show_overview;
                cx.notify();
            }
            LinkGrabberBottomAction::Properties => {
                self.show_properties = !self.show_properties;
                cx.notify();
            }
            LinkGrabberBottomAction::Sidebar => {
                self.show_sidebar = !self.show_sidebar;
                self.persist_config(
                    GUI_NAMESPACE,
                    "linkgrabber_sidebar_visible",
                    Value::Bool(self.show_sidebar),
                );
                cx.notify();
            }
        }
    }

    fn toggle_lg_quick_filter(
        &mut self,
        group: QuickFilterGroup,
        name: &str,
        cx: &mut Context<Self>,
    ) {
        let active = self.linkgrabber.quick_filter().clone();
        let next = toggle_quick_filter_value(&active, group, name);
        self.linkgrabber.set_quick_filter(next.clone());
        apply_quick_view_selection(&mut self.linkgrabber, &self.state);
        self.lg_quick_cache.refresh(&self.state, &next);
        cx.notify();
    }

    fn on_menu_action(&mut self, action_id: &'static str, cx: &mut Context<Self>) {
        self.menu_open = None;
        self.menu_submenu = None;
        match action_id {
            "add_links" => self.open_add_links(cx),
            "add_container" => self.open_add_container(cx),
            "open_settings" => {
                self.selected_section = self.settings_section_index("general");
                self.set_tab(Tab::Settings, cx);
            }
            "open_myjd" => self.set_tab(Tab::MyJd, cx),
            "check_for_updates" => self.send(UiCommand::CheckForUpdates, cx),
            "exit" => cx.quit(),
            "inline_chunks" => self.nudge_inline("general", "MaxChunksPerFile", true, cx),
            "inline_parallel_downloads" => {
                self.nudge_inline("general", "MaxSimultaneDownloads", true, cx);
            }
            "inline_parallel_downloads_per_host" => {
                self.nudge_inline("general", "MaxSimultaneDownloadsPerHost", true, cx);
            }
            "inline_speed_limit" => {
                self.nudge_inline("general", "DownloadSpeedLimit", true, cx);
            }
            "captcha_mode" | "captcha_solver_services" | "captcha_use_solver_accounts" => {
                self.selected_section = self.settings_section_index("captcha");
                self.set_tab(Tab::Settings, cx);
            }
            "about_app" => {
                self.about_open = true;
                cx.notify();
            }
            _ => {
                self.error_banner = Some(format!(
                    "{} is not available in this build",
                    self.i18n.t(menu_action_label_key(action_id))
                ));
                cx.notify();
            }
        }
    }

    fn nudge_inline(
        &mut self,
        namespace: &'static str,
        key: &'static str,
        up: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(def) = field_def(namespace, key) else {
            return;
        };
        let model = SettingsModel::from_state(&self.state);
        let current = model
            .value(def.namespace, def.key)
            .cloned()
            .unwrap_or_else(|| def.default_value());
        let Some(next) = step_settings_value(&def, &current, up) else {
            return;
        };
        self.set_settings_field(def, next);
        cx.notify();
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let text = event
            .keystroke
            .key_char
            .clone()
            .or_else(|| (key == "space").then(|| " ".to_owned()));
        let chord_mods = Modifiers {
            ctrl: event.keystroke.modifiers.control,
            shift: event.keystroke.modifiers.shift,
            alt: event.keystroke.modifiers.alt,
            meta: event.keystroke.modifiers.platform,
        };
        let chord = shortcut_key(key).map(|k| KeyChord::new(k, chord_mods));

        if (self.input_target != InputTarget::None || self.has_active_dialog())
            && self.handle_input_key(key, text.as_deref(), chord_mods.ctrl, chord_mods.shift, cx)
        {
            return;
        }

        if let Some(chord) = chord {
            let focus = self.focus_target();
            if let Some(action) = self.shortcuts.resolve(chord, focus) {
                self.handle_action(action, cx);
                let _ = window;
                return;
            }
        }

        match key {
            "up" => self.dispatch_local(
                LocalAction::MoveSelection {
                    delta: -1,
                    extend: event.keystroke.modifiers.shift,
                },
                cx,
            ),
            "down" => self.dispatch_local(
                LocalAction::MoveSelection {
                    delta: 1,
                    extend: event.keystroke.modifiers.shift,
                },
                cx,
            ),
            _ => {}
        }
    }

    fn has_active_dialog(&self) -> bool {
        self.add_links.open
            || self.add_container.is_some()
            || self.container_password.is_some()
            || self.folder_chooser.is_some()
            || self.new_package.is_some()
            || self.merge_dialog.is_some()
            || self.ask_password.is_some()
            || self.file_exists.is_some()
            || self.confirm_delete.is_some()
            || self.rule_editor.is_some()
            || self.captcha_wizard.is_some()
            || self.close_prompt.is_some()
            || self.close_notice.is_some()
            || self.about_open
            || self.comment_prompt.is_some()
            || self.captcha.is_some()
            || self.password.is_locked()
    }

    fn handle_input_key(
        &mut self,
        key: &str,
        text: Option<&str>,
        ctrl: bool,
        shift: bool,
        cx: &mut Context<Self>,
    ) -> bool {
        let now = now_ms();
        if ctrl && key == "v" && self.paste_into_active_input(cx) {
            return true;
        }
        if self.input_target == InputTarget::SearchDownloads
            || self.input_target == InputTarget::SearchLinkgrabber
        {
            return self.handle_search_key(key, text, ctrl, cx);
        }
        if self.input_target == InputTarget::UnlockPassword {
            if key == "backspace" {
                self.unlock_draft.pop();
            } else if key == "enter" {
                self.try_unlock(cx);
            } else if !ctrl {
                if let Some(text) = text {
                    self.unlock_draft.push_str(text);
                }
            }
            cx.notify();
            return true;
        }
        if self.input_target == InputTarget::SettingsField {
            if key == "escape" {
                self.settings_editor = None;
                self.input_target = InputTarget::None;
                cx.notify();
                return true;
            }
            if key == "enter" {
                self.commit_settings_edit();
                if let Some(editor) = self.settings_editor.as_ref() {
                    if editor.error.is_some() {
                        cx.notify();
                        return true;
                    }
                }
                self.input_target = InputTarget::None;
                self.send(UiCommand::RequestSnapshot, cx);
                return true;
            }
            if key == "backspace" {
                if let Some(editor) = self.settings_editor.as_mut() {
                    editor.draft.pop();
                }
                cx.notify();
                return true;
            }
            if !ctrl {
                if let Some(text) = text {
                    if let Some(editor) = self.settings_editor.as_mut() {
                        editor.draft.push_str(text);
                    }
                }
            }
            cx.notify();
            return true;
        }
        if self.input_target == InputTarget::AdvancedSearch {
            if key == "escape" {
                self.advanced_query_text.clear();
                self.advanced.apply_query("");
                self.input_target = InputTarget::None;
                cx.notify();
                return true;
            }
            if key == "enter" {
                self.advanced.apply_pending();
                self.input_target = InputTarget::None;
                cx.notify();
                return true;
            }
            if key == "backspace" {
                self.advanced_query_text.pop();
                self.advanced.input(self.advanced_query_text.clone(), now);
                cx.notify();
                return true;
            }
            if !ctrl {
                if let Some(text) = text {
                    self.advanced_query_text.push_str(text);
                    self.advanced.input(self.advanced_query_text.clone(), now);
                }
            }
            cx.notify();
            return true;
        }
        if self.input_target == InputTarget::Rename {
            if key == "escape" {
                self.rename = None;
                self.input_target = InputTarget::None;
                cx.notify();
                return true;
            }
            if key == "enter" {
                self.commit_rename(cx);
                return true;
            }
            if key == "backspace" {
                if let Some(rename) = self.rename.as_mut() {
                    rename.text.pop();
                    rename.error = None;
                }
                cx.notify();
                return true;
            }
            if !ctrl {
                if let Some(text) = text {
                    if let Some(rename) = self.rename.as_mut() {
                        rename.text.push_str(text);
                        rename.error = None;
                    }
                }
            }
            cx.notify();
            return true;
        }
        if matches!(
            self.input_target,
            InputTarget::RuleName | InputTarget::RuleCondition | InputTarget::RuleAction
        ) {
            if key == "escape" {
                self.input_target = InputTarget::None;
                cx.notify();
                return true;
            }
            if key == "enter" {
                self.save_rule_editor(cx);
                return true;
            }
            if key == "backspace" {
                self.edit_rule_text(|value| {
                    value.pop();
                });
                cx.notify();
                return true;
            }
            if !ctrl {
                if let Some(text) = text {
                    self.edit_rule_text(|value| value.push_str(text));
                }
            }
            cx.notify();
            return true;
        }
        if key == "escape" {
            self.escape_top(cx);
            return true;
        }
        if key == "enter" && self.accept_top(cx) {
            return true;
        }
        if key == "tab" && self.add_links.open {
            self.cycle_add_links_focus(shift);
            cx.notify();
            return true;
        }
        if key == "backspace" {
            let target = self.field_text_mut();
            if let Some(target) = target {
                target.pop();
            }
            cx.notify();
            return true;
        }
        if ctrl {
            return false;
        }
        let Some(text) = text else {
            return true;
        };
        if let Some(target) = self.field_text_mut() {
            target.push_str(text);
        }
        cx.notify();
        true
    }

    fn paste_into_active_input(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(raw) = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .map(|text| text.to_string())
        else {
            return false;
        };
        match self.input_target {
            InputTarget::SearchDownloads | InputTarget::SearchLinkgrabber => {
                let single_line = sanitize_single_line(&raw);
                return self.handle_search_key("", Some(single_line.as_str()), false, cx);
            }
            InputTarget::UnlockPassword => self.unlock_draft.push_str(&raw),
            InputTarget::SettingsField => {
                if let Some(editor) = self.settings_editor.as_mut() {
                    editor.draft.push_str(&raw);
                }
            }
            InputTarget::AdvancedSearch => {
                self.advanced_query_text.push_str(&raw);
                self.advanced
                    .input(self.advanced_query_text.clone(), now_ms());
            }
            InputTarget::Rename => {
                if let Some(rename) = self.rename.as_mut() {
                    rename.text.push_str(&raw);
                    rename.error = None;
                }
            }
            InputTarget::RuleName | InputTarget::RuleCondition | InputTarget::RuleAction => {
                self.edit_rule_text(|value| value.push_str(&raw));
            }
            InputTarget::AddLinksText => self.add_links.text.push_str(&raw),
            _ => {
                let sanitized = sanitize_single_line(&raw);
                let Some(target) = self.field_text_mut() else {
                    return false;
                };
                target.push_str(&sanitized);
            }
        }
        cx.notify();
        true
    }

    fn edit_rule_text(&mut self, edit: impl FnOnce(&mut String)) {
        let Some(editor) = self.rule_editor.as_mut() else {
            return;
        };
        match self.input_target {
            InputTarget::RuleName => {
                if let Some(pack) = editor.packagizer.as_mut() {
                    edit(&mut pack.name);
                } else if let Some(filter) = editor.linkfilter.as_mut() {
                    edit(&mut filter.name);
                }
            }
            InputTarget::RuleCondition => {
                if let Some(index) = editor.condition_index {
                    if let Some(pack) = editor.packagizer.as_mut() {
                        if let Some(condition) = pack.conditions.get_mut(index) {
                            edit(&mut condition.pattern);
                        }
                    } else if let Some(filter) = editor.linkfilter.as_mut() {
                        if let Some(condition) = filter.conditions.get_mut(index) {
                            edit(&mut condition.pattern);
                        }
                    }
                }
            }
            InputTarget::RuleAction => {
                if let Some(index) = editor.action_index {
                    if let Some(pack) = editor.packagizer.as_mut() {
                        if let Some(action) = pack.actions.get_mut(index) {
                            edit(&mut action.value);
                        }
                    }
                }
            }
            _ => {}
        }
        editor.error = None;
    }

    fn field_text_mut(&mut self) -> Option<&mut String> {
        match self.input_target {
            InputTarget::AddLinksText => Some(&mut self.add_links.text),
            InputTarget::AddLinksDestination => Some(&mut self.add_links.destination),
            InputTarget::AddLinksPackage => Some(&mut self.add_links.package_name),
            InputTarget::AddLinksArchivePassword => Some(&mut self.add_links.archive_password),
            InputTarget::AddLinksDownloadPassword => Some(&mut self.add_links.download_password),
            InputTarget::AddLinksComment => Some(&mut self.add_links.comment),
            InputTarget::CommentPrompt => {
                self.comment_prompt.as_mut().map(|prompt| &mut prompt.text)
            }
            InputTarget::AddContainerInput => {
                self.add_container.as_mut().map(|dialog| &mut dialog.input)
            }
            InputTarget::AddContainerPassword => self
                .add_container
                .as_mut()
                .map(|dialog| &mut dialog.password),
            InputTarget::ContainerPassword => self
                .container_password
                .as_mut()
                .map(|dialog| &mut dialog.password),
            InputTarget::FolderChooserPath => self
                .folder_chooser
                .as_mut()
                .map(|state| &mut state.dialog.path),
            InputTarget::FolderChooserNewName => self
                .folder_chooser
                .as_mut()
                .map(|state| &mut state.dialog.new_folder_name),
            InputTarget::NewPackageName => self.new_package.as_mut().map(|dialog| &mut dialog.name),
            InputTarget::MergeNewName => self
                .merge_dialog
                .as_mut()
                .map(|dialog| &mut dialog.new_name),
            InputTarget::AskPasswordUsername => self
                .ask_password
                .as_mut()
                .map(|dialog| &mut dialog.username),
            InputTarget::AskPasswordPassword => self
                .ask_password
                .as_mut()
                .map(|dialog| &mut dialog.password),
            InputTarget::AskPasswordLink => {
                self.ask_password.as_mut().map(|dialog| &mut dialog.link)
            }
            InputTarget::MyJdEmail => Some(&mut self.myjd_draft.email),
            InputTarget::MyJdPassword => Some(&mut self.myjd_draft.password),
            InputTarget::MyJdDevice => Some(&mut self.myjd_draft.device_name),
            InputTarget::CaptchaAnswer => self.captcha.as_mut().map(|dialog| &mut dialog.answer),
            _ => None,
        }
    }

    fn cycle_add_links_focus(&mut self, reverse: bool) {
        const ORDER: [InputTarget; 6] = [
            InputTarget::AddLinksText,
            InputTarget::AddLinksDestination,
            InputTarget::AddLinksPackage,
            InputTarget::AddLinksArchivePassword,
            InputTarget::AddLinksDownloadPassword,
            InputTarget::AddLinksComment,
        ];
        let index = ORDER
            .iter()
            .position(|target| *target == self.input_target)
            .unwrap_or(0);
        let next = if reverse {
            (index + ORDER.len() - 1) % ORDER.len()
        } else {
            (index + 1) % ORDER.len()
        };
        self.input_target = ORDER[next];
    }

    fn handle_search_key(
        &mut self,
        key: &str,
        text: Option<&str>,
        ctrl: bool,
        cx: &mut Context<Self>,
    ) -> bool {
        let linkgrabber = self.input_target == InputTarget::SearchLinkgrabber;
        let now = now_ms();
        let search_key = match key {
            "up" => Some(SearchKey::Up),
            "down" => Some(SearchKey::Down),
            "enter" => Some(SearchKey::Enter),
            "escape" => Some(SearchKey::Escape),
            "delete" => Some(SearchKey::Delete),
            _ => None,
        };
        let outcome = if let Some(search_key) = search_key {
            if linkgrabber {
                self.linkgrabber_search.handle_key(search_key, now)
            } else {
                self.downloads_search.handle_key(search_key, now)
            }
        } else if key == "backspace" {
            if linkgrabber {
                self.linkgrabber_search.delete_back(now);
            } else {
                self.downloads_search.delete_back(now);
            }
            SearchOutcome::TextChanged
        } else if !ctrl {
            match text {
                Some(text) => {
                    if linkgrabber {
                        let next = format!("{}{}", self.linkgrabber_search.text(), text);
                        self.linkgrabber_search.set_text(next, now);
                    } else {
                        let next = format!("{}{}", self.downloads_search.text(), text);
                        self.downloads_search.set_text(next, now);
                    }
                    SearchOutcome::TextChanged
                }
                None => SearchOutcome::None,
            }
        } else {
            SearchOutcome::None
        };
        let mut escape_none = false;
        match outcome {
            SearchOutcome::Cleared(query) | SearchOutcome::QueryApplied(query) => {
                let result = if linkgrabber {
                    self.linkgrabber.set_search(query)
                } else {
                    self.downloads.set_search(query)
                };
                if let Err(err) = result {
                    self.error_banner = Some(err.to_string());
                }
            }
            SearchOutcome::TextChanged => {}
            SearchOutcome::HistoryRemoved => {
                self.persist_search_history(cx);
            }
            SearchOutcome::None if key == "escape" => escape_none = true,
            _ => {}
        }
        if escape_none {
            self.blur_search(true);
            self.input_target = InputTarget::None;
        }
        self.persist_search_history(cx);
        cx.notify();
        true
    }

    fn set_search_category(
        &mut self,
        linkgrabber: bool,
        category: SearchCategory,
        cx: &mut Context<Self>,
    ) {
        let now = now_ms();
        if linkgrabber {
            self.linkgrabber_search.set_category(category, now);
            let query = self.linkgrabber_search.query();
            if let Err(err) = self.linkgrabber.set_search(query) {
                self.error_banner = Some(err.to_string());
            }
        } else {
            self.downloads_search.set_category(category, now);
            let query = self.downloads_search.query();
            if let Err(err) = self.downloads.set_search(query) {
                self.error_banner = Some(err.to_string());
            }
        }
        self.search_category_open = false;
        cx.notify();
    }

    fn choose_search_suggestion(
        &mut self,
        linkgrabber: bool,
        suggestion: &str,
        cx: &mut Context<Self>,
    ) {
        let now = now_ms();
        let index = if linkgrabber {
            self.linkgrabber_search
                .suggestions()
                .iter()
                .position(|s| *s == suggestion)
        } else {
            self.downloads_search
                .suggestions()
                .iter()
                .position(|s| *s == suggestion)
        };
        let Some(index) = index else {
            return;
        };
        let query = if linkgrabber {
            self.linkgrabber_search.choose_suggestion(index, now)
        } else {
            self.downloads_search.choose_suggestion(index, now)
        };
        if let Some(query) = query {
            let result = if linkgrabber {
                self.linkgrabber.set_search(query)
            } else {
                self.downloads.set_search(query)
            };
            if let Err(err) = result {
                self.error_banner = Some(err.to_string());
            }
        }
        self.persist_search_history(cx);
        cx.notify();
    }

    fn try_unlock(&mut self, cx: &mut Context<Self>) {
        let candidate = std::mem::take(&mut self.unlock_draft);
        if self.password.verify(&candidate, verify_password) {
            self.unlock_error = None;
            self.input_target = InputTarget::None;
        } else {
            self.unlock_error = Some("password.wrong");
            self.input_target = InputTarget::UnlockPassword;
        }
        cx.notify();
    }

    fn escape_top(&mut self, cx: &mut Context<Self>) {
        if self.about_open {
            self.about_open = false;
            cx.notify();
            return;
        }
        if self.close_prompt.is_some() {
            self.close_prompt = None;
            cx.notify();
            return;
        }
        if self.comment_prompt.is_some() {
            self.comment_prompt = None;
            self.input_target = InputTarget::None;
            cx.notify();
            return;
        }
        if self.close_notice.is_some() {
            self.close_notice = None;
            cx.notify();
            return;
        }
        if self.confirm_delete.is_some() {
            self.confirm_delete = None;
            self.input_target = InputTarget::None;
            cx.notify();
            return;
        }
        if self.file_exists.is_some() {
            self.file_exists = None;
            self.input_target = InputTarget::None;
            cx.notify();
            return;
        }
        if self.folder_chooser.is_some() {
            if let Some(mut state) = self.folder_chooser.take() {
                state.dialog.close();
            }
            self.input_target = InputTarget::None;
            cx.notify();
            return;
        }
        if self.new_package.is_some() {
            self.new_package = None;
            self.input_target = InputTarget::None;
            cx.notify();
            return;
        }
        if self.merge_dialog.is_some() {
            self.merge_dialog = None;
            self.input_target = InputTarget::None;
            cx.notify();
            return;
        }
        if self.ask_password.is_some() {
            self.ask_password = None;
            self.input_target = InputTarget::None;
            cx.notify();
            return;
        }
        if self.rule_editor.is_some() {
            self.close_rule_editor(cx);
            return;
        }
        if self.captcha_wizard.is_some() {
            self.close_captcha_wizard(cx);
            return;
        }
        if self.container_password.is_some() {
            self.container_password = None;
            self.container_password_error = None;
            self.input_target = InputTarget::None;
            cx.notify();
            return;
        }
        if self.add_container.is_some() {
            self.close_add_container(cx);
            return;
        }
        if self.add_links.open {
            self.close_add_links(cx);
            return;
        }
        if let Some(dialog) = self.captcha.as_ref() {
            let command = dialog.action_command(CaptchaAction::Abort);
            self.captcha = None;
            self.input_target = InputTarget::None;
            self.send(command, cx);
            return;
        }
        self.blur_search(true);
        self.input_target = InputTarget::None;
        self.column_chooser_open = false;
        self.quick_filter_open = false;
        self.status_overflow_open = false;
        self.search_category_open = false;
        self.menu_open = None;
        self.context_menu = None;
        cx.notify();
    }

    fn accept_top(&mut self, cx: &mut Context<Self>) -> bool {
        if self.about_open {
            self.about_open = false;
            cx.notify();
            return true;
        }
        if self.close_prompt.is_some() {
            if let Some(prompt) = self.close_prompt.clone() {
                self.apply_close_choice(OnCloseAction::Exit, prompt.dont_ask_again, cx);
            }
            return true;
        }
        if self.close_notice.is_some() {
            self.close_notice = None;
            cx.quit();
            return true;
        }
        if self.comment_prompt.is_some() {
            self.submit_comment_prompt(cx);
            return true;
        }
        if self.confirm_delete.is_some() {
            self.accept_confirm_delete(cx);
            return true;
        }
        if self.file_exists.is_some() {
            self.submit_file_exists(cx);
            return true;
        }
        if self.folder_chooser.is_some() {
            self.submit_folder_chooser(cx);
            return true;
        }
        if self.new_package.is_some() {
            self.submit_new_package(cx);
            return true;
        }
        if self.merge_dialog.is_some() {
            self.submit_merge_package(cx);
            return true;
        }
        if self.ask_password.is_some() {
            self.submit_ask_password(cx);
            return true;
        }
        if self.rule_editor.is_some() {
            self.save_rule_editor(cx);
            return true;
        }
        if self.captcha_wizard.is_some() {
            self.finish_captcha_wizard(cx);
            return true;
        }
        if self.container_password.is_some() {
            self.submit_container_password(cx);
            return true;
        }
        if self.add_container.is_some() {
            self.submit_add_container(cx);
            return true;
        }
        if self.add_links.open {
            self.submit_add_links(cx);
            return true;
        }
        if let Some(dialog) = self.captcha.as_ref() {
            if dialog.kind == CaptchaDialogKind::Image {
                self.submit_captcha(cx);
                return true;
            }
        }
        false
    }

    fn submit_file_exists(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.file_exists.as_ref() else {
            return;
        };
        match dialog.command() {
            Ok(command) => {
                self.file_exists = None;
                self.input_target = InputTarget::None;
                self.send(command, cx);
            }
            Err(err) => {
                self.error_banner = Some(self.i18n.t(err.message_key()).to_owned());
                cx.notify();
            }
        }
    }

    fn apply_close_choice(
        &mut self,
        choice: OnCloseAction,
        dont_ask_again: bool,
        cx: &mut Context<Self>,
    ) {
        self.close_prompt = None;
        let has_tray = self.state.has_tray;
        let resolution = self
            .close_model
            .apply_ask_answer(choice, dont_ask_again, has_tray);
        if dont_ask_again {
            self.persist_config(
                "gui",
                "on_close_action",
                Value::String(choice.as_str().to_owned()),
            );
            let state = self.state.clone();
            let command =
                persist_dialog_value(&state, "dont_show_again", "on_close", Value::Bool(true));
            if let Err(err) = self.bridge.send(command) {
                eprintln!("rdownloader: failed to persist close dialog settings: {err}");
            }
        }
        self.run_close_resolution(resolution, cx);
    }

    fn handle_window_close(&mut self, cx: &mut Context<Self>) -> bool {
        let has_tray = self.state.has_tray;
        let resolution = self.close_model.resolve_close(has_tray);
        match resolution {
            CloseResolution::Exit => true,
            other => {
                self.run_close_resolution(other, cx);
                false
            }
        }
    }

    fn run_close_resolution(&mut self, resolution: CloseResolution, cx: &mut Context<Self>) {
        match resolution {
            CloseResolution::Ask => {
                self.close_prompt = Some(ClosePromptState {
                    dont_ask_again: false,
                });
                cx.notify();
            }
            CloseResolution::Exit => cx.quit(),
            CloseResolution::NoticeThenExit { notice_key } => {
                self.close_notice = Some(notice_key);
                cx.notify();
            }
            CloseResolution::ToTaskbar => {
                self.pending_window_action = Some(WindowAction::Minimize);
                cx.notify();
            }
            CloseResolution::ToTray => {
                // This GPUI build has no hide-to-tray call, so minimizing keeps the app running.
                self.pending_window_action = Some(WindowAction::Minimize);
                cx.notify();
            }
        }
    }

    fn submit_captcha(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.captcha.as_ref() else {
            return;
        };
        match dialog.submit_command(now_ms()) {
            Ok(command) => {
                self.captcha = None;
                self.input_target = InputTarget::None;
                self.send(command, cx);
            }
            Err(err) => {
                self.error_banner = Some(self.i18n.t(err.message_key()).to_owned());
                cx.notify();
            }
        }
    }

    fn dispatch_local(&mut self, local: LocalAction, cx: &mut Context<Self>) {
        match local {
            LocalAction::OpenAddLinksDialog => self.open_add_links(cx),
            LocalAction::OpenAddContainerDialog => self.open_add_container(cx),
            LocalAction::FocusSearch => {
                self.input_target = match self.tab {
                    Tab::Linkgrabber => InputTarget::SearchLinkgrabber,
                    Tab::Settings
                        if SETTINGS_SECTIONS
                            .get(self.selected_section)
                            .is_some_and(|section| section.id == "advanced") =>
                    {
                        InputTarget::AdvancedSearch
                    }
                    _ => InputTarget::SearchDownloads,
                };
                self.search_category_open = false;
                cx.notify();
            }
            LocalAction::ClosePopupOrClearSearch => self.escape_top(cx),
            LocalAction::SwitchTab(tab) => self.set_tab(tab, cx),
            LocalAction::CloseWindow => {
                let has_tray = self.state.has_tray;
                let resolution = self.close_model.resolve_close(has_tray);
                self.run_close_resolution(resolution, cx);
            }
            LocalAction::MoveSelection { delta, extend } => {
                match self.tab {
                    Tab::Linkgrabber => self.linkgrabber.move_lead(delta, extend),
                    _ => self.downloads.move_lead(delta, extend),
                }
                self.apply_pending_scroll(cx);
            }
            LocalAction::SelectAll => {
                match self.tab {
                    Tab::Linkgrabber => self.linkgrabber.select_all_visible(),
                    _ => self.downloads.select_all_visible(),
                }
                cx.notify();
            }
            LocalAction::CopySelection => self.copy_selection(self.tab == Tab::Linkgrabber, cx),
            LocalAction::CutSelection => self.copy_selection(self.tab == Tab::Linkgrabber, cx),
            LocalAction::AcceptDefault => {
                if !self.accept_top(cx) {
                    if let Some(dialog) = self.captcha.as_mut() {
                        let command = dialog.action_command(CAPTCHA_DEFAULT_ACTION);
                        self.send(command, cx);
                    }
                }
            }
            LocalAction::ToggleEnabled => {
                if self.tab == Tab::Linkgrabber && self.show_sidebar {
                    if let Some((group, name)) = self.lg_highlight.clone() {
                        let counts = self.lg_quick_cache.counts().clone();
                        let items = match group {
                            QuickFilterGroup::Extensions => &counts.extensions,
                            QuickFilterGroup::Hosters => &counts.hosters,
                            QuickFilterGroup::Exceptions => &counts.exceptions,
                        };
                        let index = items.iter().position(|item| item.name == name);
                        let active = self.linkgrabber.quick_filter().clone();
                        if let Some(next) =
                            toggle_highlighted_quick_filter(&active, group, items, index)
                        {
                            self.linkgrabber.set_quick_filter(next.clone());
                            apply_quick_view_selection(&mut self.linkgrabber, &self.state);
                            self.lg_quick_cache.refresh(&self.state, &next);
                            cx.notify();
                            return;
                        }
                    }
                }
                let nodes = self.selection_nodes(self.tab == Tab::Linkgrabber);
                if !nodes.is_empty() {
                    let all_enabled = self.all_selected_enabled(&nodes);
                    self.send(
                        UiCommand::SetEnabled {
                            nodes,
                            enabled: !all_enabled,
                        },
                        cx,
                    );
                }
            }
            LocalAction::BeginRename => self.begin_rename_selected(cx),
            LocalAction::ResetWindowGeometry => {
                let geometry = WindowGeometry::default();
                self.persist_config(GUI_NAMESPACE, "window_geometry", geometry.to_config_value());
                cx.notify();
            }
        }
    }

    fn handle_action(&mut self, action: ShortcutAction, cx: &mut Context<Self>) {
        let focus = self.focus_target();
        if self.captcha.is_some()
            && matches!(
                focus,
                FocusTarget::CaptchaImage | FocusTarget::CaptchaMultiClick
            )
        {
            if let Some(dialog) = self.captcha.as_mut() {
                if dialog.apply_shortcut(action) {
                    cx.notify();
                    return;
                }
            }
        }
        if self.has_active_dialog() {
            if let Some(outcome) = match action {
                ShortcutAction::Enter => Some(dialog_key_outcome(DialogKey::Enter, true)),
                ShortcutAction::Escape => Some(dialog_key_outcome(DialogKey::Escape, false)),
                _ => None,
            } {
                match outcome {
                    DialogOutcome::Default | DialogOutcome::Ignore => {
                        if action == ShortcutAction::Enter && self.accept_top(cx) {
                            return;
                        }
                    }
                    DialogOutcome::Cancel => {
                        self.escape_top(cx);
                        return;
                    }
                }
            }
        }
        if matches!(
            action,
            ShortcutAction::Delete | ShortcutAction::DeleteFinal | ShortcutAction::DeleteFinalShift
        ) {
            let nodes = self.selection_nodes(self.tab == Tab::Linkgrabber);
            if nodes.is_empty() {
                return;
            }
            if crate::shortcuts::delete_confirmation_required(&self.state, action) {
                let final_selection = action != ShortcutAction::Delete;
                self.open_confirm_delete(
                    &nodes,
                    action == ShortcutAction::DeleteFinalShift,
                    final_selection,
                    cx,
                );
                return;
            }
        }
        let linkgrabber_tab = self.tab == Tab::Linkgrabber;
        let selection = self.selection_nodes(linkgrabber_tab);
        let ctx = crate::shortcuts::DispatchContext {
            tab: self.tab,
            selection_all_enabled: self.all_selected_enabled(&selection),
            selection,
            clipboard_text: cx
                .read_from_clipboard()
                .and_then(|item| item.text())
                .map(|text| text.to_string()),
        };
        let output = dispatch_action(action, &ctx);
        if let Some(step) = output.selection_step {
            self.apply_selection_step(step, false, cx);
        }
        if let Some(command) = output.command {
            self.send(command, cx);
        }
        if let Some(local) = output.local {
            self.dispatch_local(local, cx);
        }
    }

    fn focus_target(&self) -> FocusTarget {
        match self.input_target {
            InputTarget::SearchDownloads | InputTarget::SearchLinkgrabber => {
                FocusTarget::SearchField
            }
            InputTarget::AdvancedSearch => FocusTarget::SearchField,
            InputTarget::None => {
                if let Some(dialog) = &self.captcha {
                    match dialog.kind {
                        CaptchaDialogKind::Image => FocusTarget::CaptchaImage,
                        CaptchaDialogKind::MultiClick => FocusTarget::CaptchaMultiClick,
                    }
                } else if self.add_links.open {
                    FocusTarget::TextInput
                } else if !self.has_active_dialog()
                    && (self.tab == Tab::Downloads || self.tab == Tab::Linkgrabber)
                {
                    FocusTarget::Table
                } else {
                    FocusTarget::None
                }
            }
            _ => FocusTarget::TextInput,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "toolbar, bottom bar and dialog icon buttons pass explicit dimensions"
    )]
    fn icon_button(
        &self,
        id: impl Into<gpui::ElementId>,
        icon_key: &str,
        label: &str,
        state: ActionState,
        active: Option<bool>,
        size: f32,
        icon_size: f32,
    ) -> Stateful<Div> {
        let tokens = &self.theme.tokens;
        let tooltip = if state.enabled {
            label.to_owned()
        } else {
            format!(
                "{label} - {}",
                self.i18n
                    .t(state.reason_key.unwrap_or("disabled.nothing_selected"))
            )
        };
        let active_bg = tokens.selected_row;
        let bg = if active == Some(true) {
            active_bg
        } else {
            tokens.panel
        };
        let border = if active == Some(true) {
            tokens.accent
        } else {
            tokens.panel
        };
        let mut el = div()
            .id(id)
            .w(px(size))
            .h(px(size))
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .rounded_sm()
            .border_1()
            .border_color(to_gpui_color(border))
            .bg(to_gpui_color(bg))
            .text_color(to_gpui_color(if state.enabled {
                tokens.fg
            } else {
                tokens.disabled
            }));
        if state.enabled {
            el = el.hover(|this| this.bg(to_gpui_color(tokens.hover_row)));
        } else {
            el = el.opacity(0.5);
        }
        with_tooltip(
            el,
            SharedString::from(tooltip),
            to_gpui_color(tokens.tooltip_bg),
            to_gpui_color(tokens.tooltip_fg),
        )
        .child(icons::icon(&self.theme, icon_key, icon_size))
    }

    fn text_button(
        &self,
        id: impl Into<gpui::ElementId>,
        label: SharedString,
        enabled: bool,
        active: Option<bool>,
    ) -> Stateful<Div> {
        let tokens = &self.theme.tokens;
        div()
            .id(id)
            .px_2()
            .py(px(2.0))
            .rounded_sm()
            .border_1()
            .border_color(to_gpui_color(if active == Some(true) {
                tokens.accent
            } else {
                tokens.border
            }))
            .bg(to_gpui_color(if active == Some(true) {
                tokens.selected_row
            } else {
                tokens.surface
            }))
            .text_color(to_gpui_color(if enabled {
                tokens.fg
            } else {
                tokens.disabled
            }))
            .when(enabled, |this| {
                this.hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
            })
            .child(label)
    }

    fn render_tab_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let tab_icons = [
            icons::keys::DOWNLOADS,
            icons::keys::LINKGRABBER,
            icons::keys::SETTINGS,
            icons::keys::MYJD,
        ];
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(TAB_HEIGHT))
            .border_b_1()
            .border_color(to_gpui_color(tokens.separator))
            .bg(to_gpui_color(tokens.panel));
        for tab in Tab::ALL {
            let active = self.tab == tab;
            let icon_key = tab_icons[tab.index()];
            row = row.child(
                div()
                    .id(("tab", tab.index()))
                    .px_2()
                    .h_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .border_r_1()
                    .border_color(to_gpui_color(tokens.separator))
                    .bg(to_gpui_color(if active {
                        tokens.surface
                    } else {
                        tokens.panel
                    }))
                    .text_color(to_gpui_color(if active { tokens.fg } else { tokens.muted }))
                    .when(active, |this| {
                        this.border_t_2().border_color(to_gpui_color(tokens.accent))
                    })
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .on_click(cx.listener(move |this, _, _, cx| this.set_tab(tab, cx)))
                    .child(icons::icon(&self.theme, icon_key, 16.0))
                    .child(SharedString::from(self.i18n.t(tab.label_key()).to_owned())),
            );
        }
        row
    }

    fn render_menu_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let model = MenuBarModel::from_state(&self.state);
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(MENU_BAR_HEIGHT))
            .px_1()
            .border_b_1()
            .border_color(to_gpui_color(tokens.separator))
            .bg(to_gpui_color(tokens.panel));
        for menu in &model.menus {
            let action_id = menu.action_id;
            let open = self.menu_open == Some(action_id);
            let label = self.i18n.t(menu.label_key).to_owned();
            let icon_key = menu.icon_key.unwrap_or("");
            let mut button = div()
                .id(format!("menu-{action_id}"))
                .px_2()
                .h_full()
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .text_color(to_gpui_color(tokens.fg))
                .when(open, |this| this.bg(to_gpui_color(tokens.hover_row)))
                .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.menu_open = if this.menu_open == Some(action_id) {
                        None
                    } else {
                        Some(action_id)
                    };
                    this.menu_submenu = None;
                    cx.notify();
                }));
            if !icon_key.is_empty() {
                button = button.child(icons::icon(&self.theme, icon_key, 16.0));
            }
            row = row.child(button.child(SharedString::from(label)));
        }
        row
    }

    fn render_menu_popup(&self, cx: &mut Context<Self>) -> Option<Div> {
        let open = self.menu_open?;
        let tokens = &self.theme.tokens;
        let model = MenuBarModel::from_state(&self.state);
        let index = model
            .menus
            .iter()
            .position(|menu| menu.action_id == open)
            .unwrap_or(0);
        let menu = model.menus.get(index)?;
        let entries = self.render_menu_entries(&menu.children, cx);
        Some(
            div()
                .absolute()
                .top(px(MENU_BAR_HEIGHT))
                .left(px(4.0 + index as f32 * 68.0))
                .w(px(260.0))
                .p_1()
                .flex()
                .flex_col()
                .bg(to_gpui_color(tokens.panel))
                .border_1()
                .border_color(to_gpui_color(tokens.border))
                .text_color(to_gpui_color(tokens.fg))
                .text_xs()
                .children(entries),
        )
    }

    fn render_menu_entries(&self, items: &[MenuItem], cx: &mut Context<Self>) -> Vec<AnyElement> {
        let tokens = &self.theme.tokens;
        let mut out = Vec::new();
        for item in items {
            if item.is_separator() {
                out.push(
                    div()
                        .h(px(1.0))
                        .my(px(2.0))
                        .bg(to_gpui_color(tokens.separator))
                        .into_any_element(),
                );
                continue;
            }
            if item.kind == MenuItemKind::InlineEditor {
                if let Some((namespace, key)) = inline_field_key(item.action_id) {
                    let model = SettingsModel::from_state(&self.state);
                    let value = model.value(namespace, key).cloned().unwrap_or(Value::Null);
                    let display = match value {
                        Value::String(s) => s,
                        other => other.to_string(),
                    };
                    let mut row = div()
                        .px_2()
                        .h(px(22.0))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .text_color(to_gpui_color(tokens.fg))
                        .child(
                            div()
                                .flex_1()
                                .truncate()
                                .child(SharedString::from(self.i18n.t(item.label_key).to_owned())),
                        )
                        .child(SharedString::from(display));
                    for (up, glyph) in [(false, "-"), (true, "+")] {
                        row = row.child(
                            self.text_button(
                                format!("inline-{}-{}", item.action_id, glyph),
                                SharedString::from(glyph),
                                true,
                                None,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.nudge_inline(namespace, key, up, cx);
                                },
                            )),
                        );
                    }
                    out.push(row.into_any_element());
                }
                continue;
            }
            if item.kind == MenuItemKind::Submenu {
                let expanded = self.menu_submenu.as_deref() == Some(item.action_id);
                let label = self.i18n.t(item.label_key).to_owned();
                let mut row = div()
                    .id(format!("menu-item-{}", item.action_id))
                    .px_2()
                    .h(px(22.0))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .text_color(to_gpui_color(tokens.fg))
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .child(
                        div().w(px(16.0)).flex_none().child(
                            item.icon_key
                                .map(|key| icons::icon(&self.theme, key, 16.0))
                                .unwrap_or_else(|| div().into_any_element()),
                        ),
                    )
                    .child(div().flex_1().child(SharedString::from(label)));
                if item.children.is_empty() {
                    row = row.opacity(0.6).child(SharedString::from(
                        self.i18n.t("menu.tools.no_windows").to_owned(),
                    ));
                } else {
                    let action_id = item.action_id;
                    row = row
                        .child(SharedString::from(if expanded { "▾" } else { "▸" }))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.menu_submenu = if this.menu_submenu.as_deref() == Some(action_id) {
                                None
                            } else {
                                Some(action_id.to_owned())
                            };
                            cx.notify();
                        }));
                }
                out.push(row.into_any_element());
                if expanded {
                    let children = self.render_menu_entries(&item.children, cx);
                    let mut nested = div().flex().flex_col().pl(px(14.0));
                    for child in children {
                        nested = nested.child(child);
                    }
                    out.push(nested.into_any_element());
                }
                continue;
            }
            let enabled = item.is_enabled();
            let label = self.i18n.t(item.label_key).to_owned();
            let tooltip = if enabled {
                label.clone()
            } else {
                format!(
                    "{label} - {}",
                    self.i18n
                        .t(item.enabled_reason.unwrap_or("disabled.nothing_selected"))
                )
            };
            let action_id = item.action_id;
            let mut row = div()
                .id(format!("menu-item-{}", item.action_id))
                .px_2()
                .h(px(22.0))
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .text_color(to_gpui_color(if enabled {
                    tokens.fg
                } else {
                    tokens.disabled
                }))
                .child(
                    div().w(px(16.0)).flex_none().child(
                        item.icon_key
                            .map(|key| icons::icon(&self.theme, key, 16.0))
                            .unwrap_or_else(|| div().into_any_element()),
                    ),
                )
                .child(div().flex_1().truncate().child(SharedString::from(label)))
                .when(item.accelerator.is_some(), |this| {
                    this.child(
                        div()
                            .flex_none()
                            .text_color(to_gpui_color(tokens.menu_accelerator))
                            .child(SharedString::from(
                                item.accelerator.unwrap_or("").to_owned(),
                            )),
                    )
                });
            if enabled {
                row = row
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.on_menu_action(action_id, cx);
                    }));
            }
            row = with_tooltip(
                row,
                SharedString::from(tooltip),
                to_gpui_color(tokens.tooltip_bg),
                to_gpui_color(tokens.tooltip_fg),
            );
            out.push(row.into_any_element());
        }
        out
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let items = self.toolbar.items();
        let has_selection = !self.downloads.selection().is_empty();
        let move_state = if has_selection {
            ActionState::enabled()
        } else {
            ActionState::disabled("disabled.nothing_selected")
        };
        enum Entry {
            Toolbar(ToolbarAction),
            Menu(DownloadsMenuAction, ActionState),
            Sep,
        }
        let mut entries = vec![
            Entry::Toolbar(ToolbarAction::Start),
            Entry::Toolbar(ToolbarAction::Pause),
            Entry::Toolbar(ToolbarAction::Stop),
            Entry::Toolbar(ToolbarAction::StopMark),
            Entry::Sep,
            Entry::Menu(DownloadsMenuAction::MoveTop, move_state),
            Entry::Menu(DownloadsMenuAction::MoveUp, move_state),
            Entry::Menu(DownloadsMenuAction::MoveDown, move_state),
            Entry::Menu(DownloadsMenuAction::MoveBottom, move_state),
            Entry::Sep,
            Entry::Menu(
                DownloadsMenuAction::MergeSameNamedPackages,
                ActionState::disabled("disabled.not_available"),
            ),
            Entry::Toolbar(ToolbarAction::ClipboardMonitor),
            Entry::Toolbar(ToolbarAction::AutoReconnect),
            Entry::Toolbar(ToolbarAction::GlobalPremium),
            Entry::Toolbar(ToolbarAction::SilentMode),
            Entry::Toolbar(ToolbarAction::SpeedLimiter),
            Entry::Sep,
            Entry::Toolbar(ToolbarAction::Reconnect),
            Entry::Toolbar(ToolbarAction::UpdateCheck),
            Entry::Toolbar(ToolbarAction::OpenDownloadFolder),
            Entry::Toolbar(ToolbarAction::AlwaysOnTop),
            Entry::Toolbar(ToolbarAction::Settings),
        ];
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(36.0))
            .px_1()
            .border_b_1()
            .border_color(to_gpui_color(tokens.separator))
            .bg(to_gpui_color(tokens.panel));
        let mut index = 0usize;
        entries.retain(|entry| match entry {
            Entry::Toolbar(ToolbarAction::UpdateCheck) => self.toolbar.update_check.is_some(),
            _ => true,
        });
        for entry in entries {
            match entry {
                Entry::Sep => {
                    row = row.child(
                        div()
                            .w(px(TOOLBAR_SEPARATOR_WIDTH))
                            .h(px(24.0))
                            .mx(px(TOOLBAR_SEPARATOR_GAP))
                            .flex_none()
                            .bg(to_gpui_color(tokens.toolbar_separator)),
                    );
                }
                Entry::Toolbar(action) => {
                    let Some(item) = items.iter().find(|item| item.action == action).copied()
                    else {
                        continue;
                    };
                    let label = self.i18n.t(item.label_key).to_owned();
                    let icon_key = toolbar_icon_key(action);
                    let button = self.icon_button(
                        ("toolbar", index),
                        icon_key,
                        &label,
                        item.state,
                        item.active,
                        TOOLBAR_BUTTON,
                        TOOLBAR_ICON,
                    );
                    let child = if item.state.enabled {
                        button
                            .on_click(
                                cx.listener(move |this, _, _, cx| this.on_toolbar(action, cx)),
                            )
                            .into_any_element()
                    } else {
                        button.into_any_element()
                    };
                    let mut wrapper = div().relative().flex_none().child(child);
                    if action == ToolbarAction::SpeedLimiter && item.active == Some(true) {
                        let limit = self
                            .state
                            .config_value("general", "DownloadSpeedLimit")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        if limit > 0 {
                            wrapper = wrapper.child(
                                div()
                                    .absolute()
                                    .bottom(px(-2.0))
                                    .right(px(-2.0))
                                    .px(px(2.0))
                                    .rounded_sm()
                                    .bg(to_gpui_color(tokens.accent))
                                    .text_color(to_gpui_color(tokens.surface))
                                    .text_size(px(8.0))
                                    .child(SharedString::from(format_bytes(limit))),
                            );
                        }
                    }
                    row = row.child(wrapper);
                    index += 1;
                }
                Entry::Menu(action, state) => {
                    let label = self.i18n.t(action.label_key()).to_owned();
                    let button = self.icon_button(
                        ("toolbar", index),
                        action.icon_key(),
                        &label,
                        state,
                        None,
                        TOOLBAR_BUTTON,
                        TOOLBAR_ICON,
                    );
                    row = row.child(if state.enabled {
                        button
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.on_downloads_menu_action(action, cx)
                            }))
                            .into_any_element()
                    } else {
                        button.into_any_element()
                    });
                    index += 1;
                }
            }
        }
        row
    }

    fn status_indicator_budget(&self) -> f32 {
        const RIGHT_AREA: f32 = 180.0;
        self.last_geometry
            .map(|geometry| (geometry.width as f32 - RIGHT_AREA).max(200.0))
            .unwrap_or(1000.0)
    }

    fn premium_tooltip(&self) -> String {
        let mut lines = Vec::new();
        for account in self.state.accounts.iter().filter(|account| account.valid) {
            let left = account
                .traffic_left
                .map(format_bytes)
                .unwrap_or_else(|| "?".to_owned());
            let max = account
                .traffic_max
                .map(format_bytes)
                .unwrap_or_else(|| "?".to_owned());
            lines.push(
                self.i18n
                    .format("statusbar.traffic", &[&account.hoster, &left, &max]),
            );
        }
        lines.join("\n")
    }

    fn render_status_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let (visible, overflow) = self
            .status
            .layout_indicators(&self.i18n, self.status_indicator_budget());
        let mut left = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .min_w(px(0.0));
        if !self.state.has_tray {
            left = left.child(
                self.icon_button(
                    "tray-fallback",
                    icons::keys::MYJD,
                    self.i18n.t("tray.menu"),
                    ActionState::enabled(),
                    Some(self.tray_menu_open),
                    20.0,
                    14.0,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.tray_menu_open = !this.tray_menu_open;
                    cx.notify();
                })),
            );
        }
        let mut speed_text = String::new();
        let traffic_tooltip = self.premium_tooltip();
        for indicator in &visible {
            if indicator.id == "speed" {
                speed_text = indicator.text.clone();
                continue;
            }
            let id_text = indicator.id.to_owned();
            let text = if matches!(indicator.id, "crawler" | "linkcheck") {
                format!("{} {}", STATUS_SPINNER_GLYPH, indicator.text)
            } else {
                indicator.text.clone()
            };
            let mut item = div()
                .id(format!("status-{}", indicator.id))
                .px_1()
                .h(px(STATUS_BAR_FIXED))
                .flex()
                .items_center()
                .rounded_sm()
                .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    if id_text == "premium" {
                        let index = this.settings_section_index("gui");
                        this.selected_section = index;
                        this.set_tab(Tab::Settings, cx);
                    } else if id_text == "captcha" {
                        let index = this.settings_section_index("captcha");
                        this.selected_section = index;
                        this.set_tab(Tab::Settings, cx);
                    }
                    cx.notify();
                }))
                .child(SharedString::from(text));
            if indicator.id == "premium" && !traffic_tooltip.is_empty() {
                item = with_tooltip(
                    item,
                    SharedString::from(traffic_tooltip.clone()),
                    to_gpui_color(tokens.tooltip_bg),
                    to_gpui_color(tokens.tooltip_fg),
                );
            }
            left = left.child(item);
        }
        if overflow > 0 {
            left = left.child(
                self.text_button(
                    "status-overflow",
                    SharedString::from(format!("+{overflow}")),
                    true,
                    Some(self.status_overflow_open),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.status_overflow_open = !this.status_overflow_open;
                    cx.notify();
                })),
            );
        }
        if speed_text.is_empty() {
            speed_text = self.status.speed_text();
        }
        let max_sample = self
            .status
            .speed_meter
            .iter()
            .copied()
            .max()
            .unwrap_or(1)
            .max(1);
        let mut graph = div()
            .flex()
            .flex_row()
            .items_end()
            .gap(px(1.0))
            .h(px(18.0))
            .w(px(120.0));
        for sample in &self.status.speed_meter {
            let height = if *sample > 0 {
                ((*sample as f32 / max_sample as f32) * 16.0).max(1.0)
            } else {
                0.0
            };
            graph = graph.child(
                div()
                    .w(px(1.0))
                    .h(px(height))
                    .flex_none()
                    .bg(to_gpui_color(tokens.speed_meter)),
            );
        }
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .px_2()
            .h(px(STATUS_BAR_FIXED))
            .flex_none()
            .border_t_1()
            .border_color(to_gpui_color(tokens.separator))
            .bg(to_gpui_color(tokens.panel))
            .text_color(to_gpui_color(tokens.fg))
            .text_size(px(11.0))
            .child(left)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .flex_none()
                    .child(graph)
                    .child(SharedString::from(speed_text)),
            )
    }

    fn render_status_overflow(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.status_overflow_open {
            return None;
        }
        let tokens = &self.theme.tokens;
        let (visible, _) = self
            .status
            .layout_indicators(&self.i18n, self.status_indicator_budget());
        let all = self.status.indicators(&self.i18n);
        let hidden: Vec<_> = all.into_iter().skip(visible.len()).collect();
        let mut card = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .min_w(px(180.0))
            .bg(to_gpui_color(tokens.panel))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .text_color(to_gpui_color(tokens.fg))
            .text_xs();
        for indicator in hidden {
            let id_text = indicator.id.to_owned();
            card = card.child(
                div()
                    .id(format!("status-overflow-{}", indicator.id))
                    .px_1()
                    .py(px(2.0))
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.status_overflow_open = false;
                        if id_text == "premium" {
                            let index = this.settings_section_index("gui");
                            this.selected_section = index;
                            this.set_tab(Tab::Settings, cx);
                        } else if id_text == "captcha" {
                            let index = this.settings_section_index("captcha");
                            this.selected_section = index;
                            this.set_tab(Tab::Settings, cx);
                        }
                        cx.notify();
                    }))
                    .child(SharedString::from(indicator.text)),
            );
        }
        Some(
            div()
                .absolute()
                .top(px(0.0))
                .left(px(0.0))
                .size_full()
                .flex()
                .items_end()
                .justify_end()
                .p_1()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.status_overflow_open = false;
                        cx.notify();
                    }),
                )
                .child(card),
        )
    }

    fn render_quick_filter_popover(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.quick_filter_open {
            return None;
        }
        let tokens = &self.theme.tokens;
        let current = self.downloads.quick_filter().status;
        let mut card = div()
            .id("quick-filter-card")
            .flex()
            .flex_col()
            .gap(px(1.0))
            .p_1()
            .min_w(px(160.0))
            .bg(to_gpui_color(tokens.panel))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .text_color(to_gpui_color(tokens.fg))
            .text_xs()
            .child(
                div()
                    .px_1()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("action.quick_filter").to_owned(),
                    )),
            );
        for (preset, key) in quick_filter_presets() {
            let selected = preset == current;
            let label = self.i18n.t(key).to_owned();
            card = card.child(
                div()
                    .id(format!("quick-filter-{key}"))
                    .px_1()
                    .h(px(20.0))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .when(selected, |this| this.bg(to_gpui_color(tokens.selected_row)))
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .text_color(to_gpui_color(tokens.fg))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.downloads
                            .set_quick_filter(status_preset_filter(preset));
                        this.quick_filter_open = false;
                        cx.notify();
                    }))
                    .when(selected, |this| this.child(SharedString::from("✓")))
                    .child(SharedString::from(label)),
            );
        }
        Some(
            div()
                .absolute()
                .top(px(0.0))
                .left(px(0.0))
                .size_full()
                .flex()
                .items_end()
                .justify_start()
                .p_1()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.quick_filter_open = false;
                        cx.notify();
                    }),
                )
                .child(card),
        )
    }

    fn render_header(
        &self,
        linkgrabber: bool,
        defs: &'static [ColumnDef],
        columns: &ColumnState,
        cx: &mut Context<Self>,
    ) -> Div {
        let tokens = &self.theme.tokens;
        let projection = if linkgrabber {
            &self.linkgrabber
        } else {
            &self.downloads
        };
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(HEADER_HEIGHT))
            .flex_none()
            .bg(to_gpui_color(tokens.table_header))
            .border_b_1()
            .border_color(to_gpui_color(tokens.header_grid))
            .text_color(to_gpui_color(tokens.fg))
            .text_xs();
        for column in columns.visible_columns() {
            let width = columns.width(column, defs);
            let sortable = defs
                .iter()
                .find(|def| def.column == column)
                .map(|def| def.sortable)
                .unwrap_or(false);
            let indicator = match projection.sort().indicator(column) {
                Some(SortDirection::Asc) => " ▲",
                Some(SortDirection::Desc) => " ▼",
                None => "",
            };
            let label = self.i18n.t(column.label_key()).to_owned();
            let mut cell = div()
                .id(format!("header-{column:?}"))
                .w(px(width))
                .h_full()
                .flex_none()
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .px(px(3.0))
                .overflow_hidden()
                .whitespace_nowrap()
                .border_r_1()
                .border_color(to_gpui_color(tokens.header_grid))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .truncate()
                        .child(SharedString::from(label)),
                )
                .when(!indicator.is_empty(), |this| {
                    this.child(
                        div()
                            .flex_none()
                            .text_color(to_gpui_color(tokens.sorted_accent))
                            .child(SharedString::from(indicator.to_owned())),
                    )
                });
            if sortable {
                cell = cell
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let proj = if linkgrabber {
                            &mut this.linkgrabber
                        } else {
                            &mut this.downloads
                        };
                        proj.click_sort(column);
                        if linkgrabber {
                            this.persist_linkgrabber_state(cx);
                        } else {
                            this.persist_downloads_state(cx);
                        }
                        cx.notify();
                    }));
            }
            row = row.child(cell);
        }
        row
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "file cell renders chevron, status, stop marker and name for one row"
    )]
    fn render_file_cell(
        &self,
        proj: &TableProjection,
        node: NodeId,
        visual: &crate::views::downloads::RowVisual,
        width: f32,
        ix: usize,
        linkgrabber: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let tokens = &self.theme.tokens;
        let mut cell = div()
            .w(px(width))
            .h_full()
            .flex_none()
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .px(px(2.0))
            .overflow_hidden()
            .border_r_1()
            .border_color(to_gpui_color(tokens.table_grid));
        if visual.is_package {
            let chevron = if visual.expanded == Some(true) {
                "▾"
            } else {
                "▸"
            };
            let package = match node {
                NodeId::Package(pkg) => Some(pkg),
                NodeId::Link(_) => None,
            };
            cell = cell
                .child(
                    div()
                        .id(("file-chevron", ix))
                        .w(px(12.0))
                        .h_full()
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let Some(pkg) = package else {
                                return;
                            };
                            if linkgrabber {
                                this.linkgrabber.toggle_expanded(pkg);
                                this.persist_linkgrabber_state(cx);
                            } else {
                                this.downloads.toggle_expanded(pkg);
                                this.persist_downloads_state(cx);
                            }
                            cx.notify();
                        }))
                        .child(SharedString::new_static(chevron)),
                )
                .child(icons::icon(
                    &self.theme,
                    if visual.expanded == Some(true) {
                        icons::keys::PACKAGE_OPEN
                    } else {
                        icons::keys::PACKAGE_CLOSED
                    },
                    16.0,
                ));
        } else {
            cell = cell.child(div().w(px(14.0)).flex_none());
            let status = node_status_icon(proj, node);
            cell = cell.child(icons::icon(&self.theme, status.icon_key, 16.0));
        }
        if visual.stop_sign {
            cell = cell.child(icons::icon(&self.theme, icons::keys::STOP_MARK, 12.0));
        }
        let renaming = self
            .rename
            .as_ref()
            .is_some_and(|rename| rename.node == node && self.input_target == InputTarget::Rename);
        if renaming {
            if let Some(rename) = self.rename.as_ref() {
                let border = if rename.error.is_some() {
                    tokens.error
                } else {
                    tokens.focus_ring
                };
                cell = cell.child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .px_1()
                        .border_1()
                        .border_color(to_gpui_color(border))
                        .bg(to_gpui_color(tokens.surface))
                        .cursor(gpui::CursorStyle::IBeam)
                        .truncate()
                        .child(SharedString::from(format!("{}|", rename.text))),
                );
            }
        } else {
            let text = format_cell(proj, node, Column::File, &self.i18n);
            cell = cell.child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .truncate()
                    .when(visual.bold, |this| this.font_weight(FontWeight::SEMIBOLD))
                    .child(SharedString::from(text)),
            );
        }
        cell
    }

    fn render_progress_cell(&self, proj: &TableProjection, node: NodeId, width: f32) -> Div {
        let tokens = &self.theme.tokens;
        let progress: ProgressCell = progress_cell(proj, node);
        let bar_width = (width - 6.0).max(8.0);
        let fraction = match progress.fraction {
            Some(value) => value.clamp(0.0, 1.0),
            None if progress.indeterminate => 0.35,
            None => 0.0,
        };
        div()
            .w(px(width))
            .h_full()
            .flex_none()
            .flex()
            .items_center()
            .px(px(3.0))
            .border_r_1()
            .border_color(to_gpui_color(tokens.table_grid))
            .child(
                div()
                    .relative()
                    .w(px(bar_width))
                    .h(px(12.0))
                    .bg(to_gpui_color(tokens.progress_track))
                    .border_1()
                    .border_color(to_gpui_color(tokens.table_grid))
                    .child(
                        div()
                            .h_full()
                            .w(px(bar_width * fraction))
                            .bg(to_gpui_color(tokens.progress_fill)),
                    )
                    .child(
                        div()
                            .absolute()
                            .top(px(0.0))
                            .left(px(0.0))
                            .w(px(bar_width))
                            .h(px(10.0))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(9.0))
                            .text_color(to_gpui_color(tokens.fg))
                            .child(SharedString::from(progress.label)),
                    ),
            )
    }

    fn render_cell_row(&self, spec: RowRenderSpec<'_>, cx: &mut Context<Self>) -> Stateful<Div> {
        let RowRenderSpec {
            projection,
            columns,
            defs,
            node,
            ix,
            linkgrabber,
        } = spec;
        let tokens = &self.theme.tokens;
        let visual = row_visual(projection, node, ix, None);
        let bg = if visual.selected {
            tokens.selected_row
        } else if visual.drop_target {
            tokens.drop_highlight
        } else {
            self.theme.row_color(visual.background_token)
        };
        let visible_columns = columns.visible_columns();
        let mut cells: Vec<AnyElement> = Vec::with_capacity(visible_columns.len());
        for column in visible_columns {
            let width = columns.width(column, defs);
            if column == Column::File {
                cells.push(
                    self.render_file_cell(projection, node, &visual, width, ix, linkgrabber, cx)
                        .into_any_element(),
                );
                continue;
            }
            if column == Column::Progress {
                cells.push(
                    self.render_progress_cell(projection, node, width)
                        .into_any_element(),
                );
                continue;
            }
            let text = format_cell(projection, node, column, &self.i18n);
            let numeric = column_is_numeric(column);
            cells.push(
                div()
                    .w(px(width))
                    .h_full()
                    .flex_none()
                    .flex()
                    .items_center()
                    .when(numeric, |this| this.justify_end())
                    .px(px(2.0))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .border_r_1()
                    .border_color(to_gpui_color(tokens.table_grid))
                    .when(visual.bold, |this| this.font_weight(FontWeight::SEMIBOLD))
                    .child(div().truncate().child(SharedString::from(text)))
                    .into_any_element(),
            );
        }
        div()
            .id(("row", ix))
            .h(px(ROW_HEIGHT))
            .flex()
            .flex_row()
            .items_center()
            .bg(to_gpui_color(bg))
            .text_color(to_gpui_color(tokens.fg))
            .text_size(px(11.0))
            .border_b_1()
            .border_color(to_gpui_color(tokens.table_grid))
            .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event, _, cx| {
                    this.on_row_click(linkgrabber, node, event, cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, event, _, cx| {
                    this.open_context_menu(linkgrabber, node, event, cx);
                }),
            )
            .children(cells)
    }

    fn render_table_rows(
        &self,
        linkgrabber: bool,
        defs: &'static [ColumnDef],
        columns: &ColumnState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let count = if linkgrabber {
            self.linkgrabber.visible_len()
        } else {
            self.downloads.visible_len()
        };
        let list_id = if linkgrabber {
            "linkgrabber-rows"
        } else {
            "downloads-rows"
        };
        let scroll = if linkgrabber {
            &self.linkgrabber_scroll
        } else {
            &self.downloads_scroll
        };
        let columns = columns.clone();
        uniform_list(
            list_id,
            count,
            cx.processor(move |this, range: Range<usize>, _, cx| {
                let mut rows = Vec::with_capacity(range.end - range.start);
                for ix in range {
                    let node = if linkgrabber {
                        this.linkgrabber.node_at(ix)
                    } else {
                        this.downloads.node_at(ix)
                    };
                    let Some(node) = node else {
                        continue;
                    };
                    let spec = if linkgrabber {
                        RowRenderSpec {
                            projection: &this.linkgrabber,
                            columns: &columns,
                            defs,
                            node,
                            ix,
                            linkgrabber: true,
                        }
                    } else {
                        RowRenderSpec {
                            projection: &this.downloads,
                            columns: &columns,
                            defs,
                            node,
                            ix,
                            linkgrabber: false,
                        }
                    };
                    rows.push(this.render_cell_row(spec, cx));
                }
                rows
            }),
        )
        .size_full()
        .track_scroll(scroll)
    }

    fn render_downloads(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let empty = downloads_empty_state(&self.state, self.downloads.visible_len());
        let mut view = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .bg(to_gpui_color(tokens.surface));
        if self.show_overview {
            let agg_links = self.state.links.len();
            let loaded: i64 = self
                .downloads
                .snapshot()
                .links
                .keys()
                .map(|id| self.downloads.effective_loaded(*id))
                .sum();
            let speed = self.state.status.speed_bps;
            view = view.child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .px_2()
                    .py_1()
                    .flex_none()
                    .border_b_1()
                    .border_color(to_gpui_color(tokens.separator))
                    .bg(to_gpui_color(tokens.panel))
                    .text_color(to_gpui_color(tokens.fg))
                    .text_xs()
                    .child(SharedString::from(
                        self.i18n
                            .format("overview.links", &[&agg_links.to_string()]),
                    ))
                    .child(SharedString::from(
                        self.i18n
                            .format("overview.loaded", &[&format_bytes(loaded)]),
                    ))
                    .child(SharedString::from(
                        self.i18n.format("overview.speed", &[&format_speed(speed)]),
                    )),
            );
        }
        if self.show_properties {
            let selected = self
                .downloads
                .selection()
                .iter()
                .next()
                .map(|node| format_cell(&self.downloads, node, Column::File, &self.i18n))
                .unwrap_or_default();
            view = view.child(
                div()
                    .px_2()
                    .py_1()
                    .flex_none()
                    .border_b_1()
                    .border_color(to_gpui_color(tokens.separator))
                    .bg(to_gpui_color(tokens.panel))
                    .text_xs()
                    .child(SharedString::from(selected)),
            );
        }
        view = view.child(self.render_header(false, DOWNLOAD_COLUMNS, &self.downloads_columns, cx));
        let content = match empty {
            DownloadsEmptyState::Loading => div()
                .p_4()
                .flex_1()
                .min_h(px(0.0))
                .text_color(to_gpui_color(tokens.muted))
                .child(SharedString::from(self.i18n.t("state.loading").to_owned()))
                .into_any_element(),
            DownloadsEmptyState::Error => div()
                .p_4()
                .flex_1()
                .min_h(px(0.0))
                .flex()
                .flex_col()
                .gap_2()
                .text_color(to_gpui_color(tokens.error))
                .child(SharedString::from(self.i18n.t("state.error").to_owned()))
                .child(
                    self.text_button(
                        "retry",
                        SharedString::from(self.i18n.t("action.retry").to_owned()),
                        true,
                        None,
                    )
                    .on_click(
                        cx.listener(|this, _, _, cx| this.send(UiCommand::RequestSnapshot, cx)),
                    ),
                )
                .into_any_element(),
            DownloadsEmptyState::Empty => div()
                .p_4()
                .flex_1()
                .min_h(px(0.0))
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_color(to_gpui_color(tokens.fg))
                        .child(SharedString::from(
                            self.i18n.t("empty.downloads.title").to_owned(),
                        )),
                )
                .child(
                    div()
                        .text_color(to_gpui_color(tokens.muted))
                        .child(SharedString::from(
                            self.i18n.t("empty.downloads.hint").to_owned(),
                        )),
                )
                .into_any_element(),
            DownloadsEmptyState::NoMatches => div()
                .p_4()
                .flex_1()
                .min_h(px(0.0))
                .text_color(to_gpui_color(tokens.muted))
                .child(SharedString::from(self.i18n.t("empty.search").to_owned()))
                .into_any_element(),
            DownloadsEmptyState::Populated => div()
                .flex_1()
                .min_h(px(0.0))
                .child(self.render_table_rows(false, DOWNLOAD_COLUMNS, &self.downloads_columns, cx))
                .into_any_element(),
        };
        view = view.child(content);
        view = view.child(self.render_search_area(false, cx));
        view = view.child(self.render_downloads_bottom_bar(cx));
        view
    }

    fn render_linkgrabber_sidebar(&self, cx: &mut Context<Self>) -> Div {
        let tokens = &self.theme.tokens;
        let counts: QuickFilterCounts = self.lg_quick_cache.counts().clone();
        let mut sidebar = div()
            .flex()
            .flex_col()
            .w(px(SIDEBAR_MIN_WIDTH))
            .min_w(px(SIDEBAR_MIN_WIDTH))
            .flex_none()
            .border_l_1()
            .border_color(to_gpui_color(tokens.separator))
            .p_1()
            .gap_1()
            .overflow_hidden()
            .bg(to_gpui_color(tokens.panel))
            .text_xs();
        let groups = [
            (QuickFilterGroup::Exceptions, counts.exceptions),
            (QuickFilterGroup::Extensions, counts.extensions),
            (QuickFilterGroup::Hosters, counts.hosters),
        ];
        let active = self.linkgrabber.quick_filter().clone();
        let mut has_any = false;
        for (group, items) in groups {
            sidebar = sidebar.child(
                div()
                    .pt_1()
                    .px_1()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(to_gpui_color(tokens.fg))
                    .child(SharedString::from(
                        self.i18n.t(group.title_key()).to_owned(),
                    )),
            );
            for (index, item) in items.iter().enumerate() {
                has_any = true;
                let name = item.name.clone();
                let enabled = is_quick_filter_active(&active, group, &item.name);
                let highlighted = self
                    .lg_highlight
                    .as_ref()
                    .is_some_and(|(g, n)| *g == group && n == &name);
                let row = div()
                    .id(format!("qf-{group:?}-{index}"))
                    .px_1()
                    .h(px(20.0))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .rounded_sm()
                    .when(enabled, |this| this.bg(to_gpui_color(tokens.selected_row)))
                    .when(highlighted, |this| {
                        this.border_1().border_color(to_gpui_color(tokens.accent))
                    })
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .text_color(to_gpui_color(tokens.fg))
                    .child(icons::icon(
                        &self.theme,
                        if enabled {
                            icons::keys::CHECKBOX_ON
                        } else {
                            icons::keys::CHECKBOX_OFF
                        },
                        14.0,
                    ))
                    .child(
                        div()
                            .flex_1()
                            .truncate()
                            .child(SharedString::from(name.clone())),
                    )
                    .child(SharedString::from(item.count.to_string()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.lg_highlight = Some((group, name.clone()));
                        this.toggle_lg_quick_filter(group, &name, cx);
                    }));
                sidebar = sidebar.child(row);
            }
        }
        if !has_any {
            sidebar = sidebar.child(div().px_1().text_color(to_gpui_color(tokens.muted)).child(
                SharedString::from(self.i18n.t("linkgrabber.sidebar.empty").to_owned()),
            ));
        }
        sidebar
    }

    fn render_linkgrabber(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let mut view = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .bg(to_gpui_color(tokens.surface));
        if self.show_overview {
            let links = self.state.linkgrabber.len();
            let packages = self.state.linkgrabber.packages.len();
            view = view.child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .px_2()
                    .py_1()
                    .flex_none()
                    .border_b_1()
                    .border_color(to_gpui_color(tokens.separator))
                    .bg(to_gpui_color(tokens.panel))
                    .text_color(to_gpui_color(tokens.fg))
                    .text_xs()
                    .child(SharedString::from(
                        self.i18n.format("overview.links", &[&links.to_string()]),
                    ))
                    .child(SharedString::from(
                        self.i18n
                            .format("overview.packages", &[&packages.to_string()]),
                    )),
            );
        }
        if self.show_properties {
            let selected = self
                .linkgrabber
                .selection()
                .iter()
                .next()
                .map(|node| format_cell(&self.linkgrabber, node, Column::File, &self.i18n))
                .unwrap_or_default();
            view = view.child(
                div()
                    .px_2()
                    .py_1()
                    .flex_none()
                    .border_b_1()
                    .border_color(to_gpui_color(tokens.separator))
                    .bg(to_gpui_color(tokens.panel))
                    .text_xs()
                    .child(SharedString::from(selected)),
            );
        }
        let empty = linkgrabber_empty_state(&self.state, self.linkgrabber.visible_len());
        let mut body = div().flex().flex_row().flex_1().min_h(px(0.0));
        let mut table = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .min_w(px(0.0));
        table = table.child(self.render_header(
            true,
            LINKGRABBER_COLUMNS,
            &self.linkgrabber_columns,
            cx,
        ));
        let content =
            match empty {
                LinkGrabberEmptyState::Populated => div()
                    .flex_1()
                    .min_h(px(0.0))
                    .child(self.render_table_rows(
                        true,
                        LINKGRABBER_COLUMNS,
                        &self.linkgrabber_columns,
                        cx,
                    ))
                    .into_any_element(),
                LinkGrabberEmptyState::Crawling => div()
                    .p_4()
                    .flex_1()
                    .min_h(px(0.0))
                    .text_color(to_gpui_color(tokens.muted))
                    .child(SharedString::from(crawling_text(
                        &self.i18n,
                        self.state.linkgrabber.active_jobs,
                    )))
                    .into_any_element(),
                LinkGrabberEmptyState::Empty => {
                    div()
                        .p_4()
                        .flex_1()
                        .min_h(px(0.0))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(div().text_color(to_gpui_color(tokens.fg)).child(
                            SharedString::from(self.i18n.t("empty.linkgrabber.title").to_owned()),
                        ))
                        .child(div().text_color(to_gpui_color(tokens.muted)).child(
                            SharedString::from(self.i18n.t("empty.linkgrabber.hint").to_owned()),
                        ))
                        .into_any_element()
                }
            };
        table = table.child(content);
        body = body.child(table);
        if self.show_sidebar {
            body = body.child(self.render_linkgrabber_sidebar(cx));
        }
        view = view.child(body);
        if let Some(countdown) = auto_confirm_countdown_text(&self.state, &self.i18n) {
            view = view.child(
                div()
                    .px_2()
                    .py(px(2.0))
                    .flex_none()
                    .bg(to_gpui_color(tokens.panel))
                    .border_t_1()
                    .border_color(to_gpui_color(tokens.separator))
                    .text_color(to_gpui_color(tokens.fg))
                    .child(SharedString::from(countdown)),
            );
        }
        view = view.child(self.render_search_area(true, cx));
        view = view.child(self.render_linkgrabber_bottom_bar(cx));
        view
    }

    fn render_search_area(&self, linkgrabber: bool, cx: &mut Context<Self>) -> Div {
        let tokens = &self.theme.tokens;
        let field = if linkgrabber {
            &self.linkgrabber_search
        } else {
            &self.downloads_search
        };
        let target = if linkgrabber {
            InputTarget::SearchLinkgrabber
        } else {
            InputTarget::SearchDownloads
        };
        let active = self.input_target == target;
        let text = field.text().to_owned();
        let completion = field.completion().to_owned();
        let mut col = div()
            .flex()
            .flex_col()
            .flex_none()
            .border_t_1()
            .border_color(to_gpui_color(tokens.separator));
        if active && field.popup_open() {
            let suggestions: Vec<String> = field
                .suggestions()
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            if !suggestions.is_empty() {
                let selected_text = field
                    .popup_selected()
                    .and_then(|index| suggestions.get(index).cloned());
                let rows: Vec<String> =
                    field.popup_rows().iter().map(|s| (*s).to_owned()).collect();
                let mut popup = div()
                    .flex()
                    .flex_col()
                    .border_b_1()
                    .border_color(to_gpui_color(tokens.border))
                    .bg(to_gpui_color(tokens.panel))
                    .text_xs();
                for row in rows {
                    let selected = selected_text.as_deref() == Some(row.as_str());
                    let row_text = row.clone();
                    let remove_text = row.clone();
                    let main = div()
                        .id(format!("search-history-{}", row))
                        .px_2()
                        .h(px(20.0))
                        .flex_1()
                        .min_w(px(0.0))
                        .flex()
                        .items_center()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.choose_search_suggestion(linkgrabber, &row_text, cx);
                        }))
                        .child(SharedString::from(row));
                    let remove = div()
                        .id(format!("search-history-remove-{}", remove_text))
                        .px_1()
                        .h(px(20.0))
                        .flex()
                        .items_center()
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let now = now_ms();
                            let outcome = if linkgrabber {
                                this.linkgrabber_search.remove_suggestion(&remove_text, now)
                            } else {
                                this.downloads_search.remove_suggestion(&remove_text, now)
                            };
                            if outcome == SearchOutcome::HistoryRemoved {
                                this.persist_search_history(cx);
                            }
                            cx.notify();
                        }))
                        .child(icons::icon(&self.theme, icons::keys::CLOSE, 10.0));
                    popup = popup.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .when(selected, |this| this.bg(to_gpui_color(tokens.selected_row)))
                            .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                            .text_color(to_gpui_color(tokens.fg))
                            .child(main)
                            .child(remove),
                    );
                }
                col = col.child(popup);
            }
        }
        if self.search_category_open {
            let mut menu = div()
                .flex()
                .flex_col()
                .border_b_1()
                .border_color(to_gpui_color(tokens.border))
                .bg(to_gpui_color(tokens.panel))
                .text_xs();
            for category in SearchCategory::ALL {
                let selected = field.category() == category;
                menu = menu.child(
                    div()
                        .id(format!(
                            "search-category-{}",
                            self.i18n.t(category.label_key())
                        ))
                        .px_2()
                        .h(px(20.0))
                        .flex()
                        .items_center()
                        .when(selected, |this| this.bg(to_gpui_color(tokens.selected_row)))
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .text_color(to_gpui_color(tokens.fg))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.set_search_category(linkgrabber, category, cx);
                        }))
                        .child(SharedString::from(
                            self.i18n.t(category.label_key()).to_owned(),
                        )),
                );
            }
            col = col.child(menu);
        }
        let border = if active {
            tokens.focus_ring
        } else {
            tokens.border
        };
        let display = if text.is_empty() {
            self.i18n.t("search.placeholder").to_owned()
        } else {
            format!("{text}{completion}")
        };
        let category = self.i18n.t(field.category().label_key()).to_owned();
        let row = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .px_2()
            .h(px(24.0))
            .flex_none()
            .text_xs()
            .child(div().opacity(0.6).flex_none().child(icons::icon(
                &self.theme,
                icons::keys::SEARCH,
                16.0,
            )))
            .child(
                self.text_button(
                    if linkgrabber {
                        "lg-search-category"
                    } else {
                        "dl-search-category"
                    },
                    SharedString::from(format!("{category} ▾")),
                    true,
                    None,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.search_category_open = !this.search_category_open;
                    cx.notify();
                })),
            )
            .child(
                div()
                    .id(if linkgrabber {
                        "linkgrabber-search"
                    } else {
                        "downloads-search"
                    })
                    .cursor(gpui::CursorStyle::IBeam)
                    .flex_1()
                    .min_w(px(0.0))
                    .h(px(20.0))
                    .flex()
                    .items_center()
                    .px_2()
                    .border_1()
                    .border_color(to_gpui_color(border))
                    .bg(to_gpui_color(tokens.surface))
                    .text_color(to_gpui_color(if text.is_empty() {
                        tokens.muted
                    } else {
                        tokens.fg
                    }))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.input_target = target;
                        this.search_category_open = false;
                        cx.notify();
                    }))
                    .child(div().truncate().child(SharedString::from(display))),
            );
        col = col.child(if text.is_empty() {
            row
        } else {
            row.child(
                self.icon_button(
                    if linkgrabber {
                        "lg-search-clear"
                    } else {
                        "dl-search-clear"
                    },
                    icons::keys::CLOSE,
                    self.i18n.t("action.clear"),
                    ActionState::enabled(),
                    None,
                    18.0,
                    12.0,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    let now = now_ms();
                    let query = if linkgrabber {
                        this.linkgrabber_search.clear(now)
                    } else {
                        this.downloads_search.clear(now)
                    };
                    let result = if linkgrabber {
                        this.linkgrabber.set_search(query)
                    } else {
                        this.downloads.set_search(query)
                    };
                    if let Err(err) = result {
                        this.error_banner = Some(err.to_string());
                    }
                    cx.notify();
                })),
            )
        });
        col
    }

    fn render_downloads_bottom_bar(&self, cx: &mut Context<Self>) -> Div {
        let tokens = &self.theme.tokens;
        let mut bar = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(BOTTOM_BAR_HEIGHT))
            .px_2()
            .flex_none()
            .border_t_1()
            .border_color(to_gpui_color(tokens.separator))
            .bg(to_gpui_color(tokens.panel));
        let items = downloads_bottom_bar(self.downloads.selection());
        let mut first = true;
        for item in items {
            if matches!(
                item.action,
                BottomAction::QuickSettings | BottomAction::Overview
            ) && !first
            {
                bar = bar.child(
                    div()
                        .w(px(1.0))
                        .h(px(16.0))
                        .mx(px(3.0))
                        .flex_none()
                        .bg(to_gpui_color(tokens.separator)),
                );
            }
            first = false;
            let label = self.i18n.t(item.label_key).to_owned();
            let icon_key = bottom_icon_key(item.action);
            let button = self.icon_button(
                ("dl-bottom", item.action as usize),
                icon_key,
                &label,
                item.state,
                Some(matches!(item.action, BottomAction::Overview) && self.show_overview),
                22.0,
                16.0,
            );
            bar = bar.child(if item.state.enabled {
                let action = item.action;
                button
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.on_downloads_bottom(action, cx)),
                    )
                    .into_any_element()
            } else {
                button.into_any_element()
            });
        }
        bar = bar.child(
            div()
                .w(px(1.0))
                .h(px(16.0))
                .mx(px(3.0))
                .flex_none()
                .bg(to_gpui_color(tokens.separator)),
        );
        bar = bar.child(
            self.icon_button(
                "dl-columns",
                icons::keys::PROPERTIES,
                self.i18n.t("action.columns"),
                ActionState::enabled(),
                Some(self.column_chooser_open),
                22.0,
                16.0,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.column_chooser_open = !this.column_chooser_open;
                cx.notify();
            })),
        );
        bar
    }

    fn render_linkgrabber_bottom_bar(&self, cx: &mut Context<Self>) -> Div {
        let tokens = &self.theme.tokens;
        let actions = LinkGrabberActions::derive(&self.state, self.linkgrabber.selection());
        let (left, right) = actions.items();
        let mut left_row = div().flex().flex_row().items_center();
        for item in left {
            let label = self.i18n.t(item.label_key).to_owned();
            let icon_key = linkgrabber_bottom_icon_key(item.action);
            let button = self.icon_button(
                ("lg-left", item.action as usize),
                icon_key,
                &label,
                item.state,
                item.active,
                22.0,
                16.0,
            );
            left_row = left_row.child(if item.state.enabled {
                let action = item.action;
                button
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.on_linkgrabber_bottom(action, cx)),
                    )
                    .into_any_element()
            } else {
                button.into_any_element()
            });
        }
        let mut right_row = div().flex().flex_row().items_center();
        for item in right {
            let label = self.i18n.t(item.label_key).to_owned();
            let icon_key = linkgrabber_bottom_icon_key(item.action);
            let active = item.active.or(Some(
                matches!(item.action, LinkGrabberBottomAction::Sidebar) && self.show_sidebar,
            ));
            let button = self.icon_button(
                ("lg-right", item.action as usize),
                icon_key,
                &label,
                item.state,
                active,
                22.0,
                16.0,
            );
            right_row = right_row.child(if item.state.enabled {
                let action = item.action;
                button
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.on_linkgrabber_bottom(action, cx)),
                    )
                    .into_any_element()
            } else {
                button.into_any_element()
            });
        }
        div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(BOTTOM_BAR_HEIGHT))
            .px_2()
            .flex_none()
            .border_t_1()
            .border_color(to_gpui_color(tokens.separator))
            .bg(to_gpui_color(tokens.panel))
            .child(left_row)
            .child(div().flex_1())
            .child(
                div()
                    .w(px(1.0))
                    .h(px(16.0))
                    .mx(px(3.0))
                    .flex_none()
                    .bg(to_gpui_color(tokens.separator)),
            )
            .child(right_row)
    }

    fn render_column_chooser(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.column_chooser_open {
            return None;
        }
        let tokens = &self.theme.tokens;
        let rows = self.downloads_columns.chooser_rows(DOWNLOAD_COLUMNS);
        let mut card = div()
            .id("column-chooser-card")
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .w(px(300.0))
            .max_h(px(420.0))
            .overflow_y_scroll()
            .bg(to_gpui_color(tokens.panel))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .text_color(to_gpui_color(tokens.fg))
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(self.i18n.t("action.columns").to_owned())),
            );
        for row in rows {
            let visible = row.visible;
            let can_hide = row.can_hide;
            let column = row.column;
            let label = self.i18n.t(row.label_key).to_owned();
            let width_text = format!("{:.0}", row.width_px);
            let entry = div()
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .h(px(20.0))
                .child(
                    self.icon_button(
                        format!("col-toggle-{:?}", column),
                        if visible {
                            icons::keys::CHECKBOX_ON
                        } else {
                            icons::keys::CHECKBOX_OFF
                        },
                        &label,
                        if can_hide {
                            ActionState::enabled()
                        } else {
                            ActionState::disabled("disabled.select_one")
                        },
                        Some(visible),
                        18.0,
                        12.0,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if can_hide {
                            this.downloads_columns.toggle_visible(column);
                            this.persist_downloads_state(cx);
                            cx.notify();
                        }
                    })),
                )
                .child(div().flex_1().truncate().child(SharedString::from(label)))
                .child(SharedString::from(width_text))
                .child(
                    self.text_button(
                        format!("col-up-{:?}", column),
                        SharedString::from("↑"),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.downloads_columns.move_column(column, -1);
                        this.persist_downloads_state(cx);
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        format!("col-down-{:?}", column),
                        SharedString::from("↓"),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.downloads_columns.move_column(column, 1);
                        this.persist_downloads_state(cx);
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        format!("col-dec-{:?}", column),
                        SharedString::from("-"),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.downloads_columns
                            .resize_width(column, -10.0, DOWNLOAD_COLUMNS);
                        this.persist_downloads_state(cx);
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        format!("col-inc-{:?}", column),
                        SharedString::from("+"),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.downloads_columns
                            .resize_width(column, 10.0, DOWNLOAD_COLUMNS);
                        this.persist_downloads_state(cx);
                        cx.notify();
                    })),
                );
            card = card.child(entry);
        }
        card = card.child(
            self.text_button(
                "columns-close",
                SharedString::from(self.i18n.t("action.close").to_owned()),
                true,
                None,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.column_chooser_open = false;
                cx.notify();
            })),
        );
        Some(div().absolute().top(px(72.0)).left(px(220.0)).child(card))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "labelled dialog input keeps field identity and focus target explicit"
    )]
    fn input_box(
        &self,
        id: impl Into<gpui::ElementId>,
        label: &str,
        value: &str,
        target: InputTarget,
        active: bool,
        placeholder: &str,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let tokens = &self.theme.tokens;
        div()
            .id(id)
            .flex()
            .flex_col()
            .gap(px(1.0))
            .min_w(px(0.0))
            .child(
                div()
                    .text_color(to_gpui_color(tokens.muted))
                    .child(SharedString::from(label.to_owned())),
            )
            .child(
                div()
                    .id(format!("{label}-field"))
                    .cursor(gpui::CursorStyle::IBeam)
                    .min_h(px(22.0))
                    .px_2()
                    .py(px(2.0))
                    .border_1()
                    .border_color(to_gpui_color(if active {
                        tokens.focus_ring
                    } else {
                        tokens.border
                    }))
                    .bg(to_gpui_color(tokens.surface))
                    .text_color(to_gpui_color(if value.is_empty() {
                        tokens.muted
                    } else {
                        tokens.fg
                    }))
                    .truncate()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.input_target = target;
                        cx.notify();
                    }))
                    .child(SharedString::from(if value.is_empty() {
                        placeholder.to_owned()
                    } else {
                        value.to_owned()
                    })),
            )
    }

    fn render_setting_field(
        &self,
        def: SettingsFieldDef,
        value: &Value,
        cx: &mut Context<Self>,
    ) -> Div {
        let tokens = &self.theme.tokens;
        let key_pair = (def.namespace.to_owned(), def.key.to_owned());
        let editing = self.input_target == InputTarget::SettingsField
            && self
                .settings_editor
                .as_ref()
                .is_some_and(|editor| editor.namespace == def.namespace && editor.key == def.key);
        let display = match def.kind {
            SettingsFieldKind::Secret => {
                let raw = value.as_str().unwrap_or("");
                mask_secret(raw)
            }
            _ => display_value(value, def.kind),
        };
        let shown = if editing {
            self.settings_editor
                .as_ref()
                .map(|editor| {
                    if def.kind.is_secret() {
                        mask_secret(&editor.draft)
                    } else {
                        editor.draft.clone()
                    }
                })
                .unwrap_or_else(|| display.clone())
        } else {
            display.clone()
        };
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .min_h(px(24.0))
            .py(px(2.0))
            .border_b_1()
            .border_color(to_gpui_color(tokens.separator))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .truncate()
                    .child(SharedString::from(self.i18n.t(def.title_key).to_owned())),
            );
        if def.requires_restart {
            row = row.child(
                div()
                    .flex_none()
                    .text_color(to_gpui_color(tokens.warning))
                    .child(SharedString::from(
                        self.i18n.t("settings.requires_restart").to_owned(),
                    )),
            );
        }
        match def.editor {
            EditorKind::Checkbox | EditorKind::Toggle => {
                let bool_value = value.as_bool().unwrap_or(false);
                let state = ActionState::enabled();
                row = row.child(
                    self.icon_button(
                        format!("set-toggle-{}", def.id()),
                        if bool_value {
                            icons::keys::CHECKBOX_ON
                        } else {
                            icons::keys::CHECKBOX_OFF
                        },
                        self.i18n.t(def.title_key),
                        state,
                        Some(bool_value),
                        20.0,
                        14.0,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let model = SettingsModel::from_state(&this.state);
                        let current = model
                            .value(def.namespace, def.key)
                            .cloned()
                            .unwrap_or_else(|| def.default_value());
                        if let Some(next) = step_settings_value(&def, &current, true) {
                            this.set_settings_field(def, next);
                        }
                        cx.notify();
                    })),
                );
            }
            EditorKind::Spinner => {
                let current = value.as_i64().unwrap_or(0);
                row = row.child(SharedString::from(current.to_string()));
                for (up, glyph) in [(false, "-"), (true, "+")] {
                    row = row.child(
                        self.text_button(
                            format!("set-step-{}-{}", def.id(), glyph),
                            SharedString::from(glyph),
                            true,
                            None,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let model = SettingsModel::from_state(&this.state);
                            let current = model
                                .value(def.namespace, def.key)
                                .cloned()
                                .unwrap_or_else(|| def.default_value());
                            if let Some(next) = step_settings_value(&def, &current, up) {
                                this.set_settings_field(def, next);
                            }
                            cx.notify();
                        })),
                    );
                }
            }
            EditorKind::Enum => {
                let current = value.as_str().unwrap_or("").to_owned();
                let label = if def.kind.is_secret() {
                    String::new()
                } else {
                    current.clone()
                };
                row = row.child(
                    self.text_button(
                        format!("set-enum-{}", def.id()),
                        SharedString::from(format!("{label} ▾")),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let model = SettingsModel::from_state(&this.state);
                        let current = model
                            .value(def.namespace, def.key)
                            .cloned()
                            .unwrap_or_else(|| def.default_value());
                        if let Some(next) = step_settings_value(&def, &current, true) {
                            this.set_settings_field(def, next);
                        }
                        cx.notify();
                    })),
                );
            }
            EditorKind::Text
            | EditorKind::Password
            | EditorKind::Folder
            | EditorKind::Color
            | EditorKind::Value => {
                let active = editing;
                row = row.child(
                    div()
                        .id(format!("set-edit-{}", def.id()))
                        .cursor(gpui::CursorStyle::IBeam)
                        .min_w(px(160.0))
                        .max_w(px(260.0))
                        .min_h(px(20.0))
                        .px_2()
                        .border_1()
                        .border_color(to_gpui_color(if active {
                            tokens.focus_ring
                        } else {
                            tokens.border
                        }))
                        .bg(to_gpui_color(tokens.surface))
                        .truncate()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let model = SettingsModel::from_state(&this.state);
                            let current = model
                                .value(def.namespace, def.key)
                                .cloned()
                                .unwrap_or_else(|| def.default_value());
                            let draft = match def.kind {
                                SettingsFieldKind::Secret => String::new(),
                                SettingsFieldKind::Value => {
                                    serde_json::to_string(&current).unwrap_or_default()
                                }
                                _ => current.as_str().unwrap_or("").to_owned(),
                            };
                            this.settings_editor = Some(SettingsEditorState {
                                namespace: def.namespace,
                                key: def.key,
                                draft,
                                error: None,
                            });
                            this.input_target = InputTarget::SettingsField;
                            cx.notify();
                        }))
                        .child(SharedString::from(shown.clone())),
                );
                if def.editor == EditorKind::Folder {
                    let current = value.as_str().unwrap_or("").to_owned();
                    row = row.child(
                        self.text_button(
                            format!("set-browse-{}", def.id()),
                            SharedString::from(self.i18n.t("action.browse").to_owned()),
                            true,
                            None,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.open_folder_chooser(
                                current.clone(),
                                FolderPurpose::Settings(def.namespace, def.key),
                                cx,
                            );
                        })),
                    );
                }
            }
        }
        row = row.child(
            self.text_button(
                format!("set-reset-{}", def.id()),
                SharedString::from(self.i18n.t("action.reset_default").to_owned()),
                true,
                None,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.reset_settings_field(def);
                cx.notify();
            })),
        );
        let mut col = div().flex().flex_col().gap(px(1.0)).child(row);
        if let Some(error) = self.settings_errors.get(&key_pair) {
            col = col.child(
                div()
                    .pl_2()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(error.clone())),
            );
        }
        col
    }

    fn render_advanced_panel(&self, cx: &mut Context<Self>) -> Div {
        let tokens = &self.theme.tokens;
        let active = self.input_target == InputTarget::AdvancedSearch;
        let mut panel = div().flex().flex_col().flex_1().min_h(px(0.0)).gap_1();
        let mut search_row = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .flex_none()
            .child(
                div()
                    .id("advanced-search")
                    .cursor(gpui::CursorStyle::IBeam)
                    .flex_1()
                    .min_h(px(22.0))
                    .px_2()
                    .border_1()
                    .border_color(to_gpui_color(if active {
                        tokens.focus_ring
                    } else {
                        tokens.border
                    }))
                    .bg(to_gpui_color(tokens.surface))
                    .text_color(to_gpui_color(if self.advanced_query_text.is_empty() {
                        tokens.muted
                    } else {
                        tokens.fg
                    }))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.input_target = InputTarget::AdvancedSearch;
                        cx.notify();
                    }))
                    .child(SharedString::from(if self.advanced_query_text.is_empty() {
                        self.i18n.t("settings.advanced.search").to_owned()
                    } else {
                        format!("{}|", self.advanced_query_text)
                    })),
            )
            .child(SharedString::from(self.i18n.format(
                "settings.advanced.matches",
                &[&self.advanced.match_count().to_string()],
            )));
        if !self.advanced_query_text.is_empty() {
            search_row = search_row.child(
                self.text_button(
                    "advanced-clear",
                    SharedString::from(self.i18n.t("action.clear").to_owned()),
                    true,
                    None,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.advanced_query_text.clear();
                    this.advanced.apply_query("");
                    cx.notify();
                })),
            );
        }
        panel = panel.child(search_row);
        let groups = self.advanced.groups();
        let mut list = div()
            .id("advanced-list")
            .flex()
            .flex_col()
            .gap_1()
            .flex_1()
            .min_h(px(0.0))
            .overflow_y_scroll();
        if groups.is_empty() {
            list = list.child(div().text_color(to_gpui_color(tokens.muted)).child(
                SharedString::from(self.i18n.t("settings.advanced.no_matches").to_owned()),
            ));
        }
        for group in groups {
            list = list.child(
                div()
                    .mt_1()
                    .px_1()
                    .bg(to_gpui_color(tokens.table_header))
                    .text_color(to_gpui_color(tokens.fg))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(group.interface.to_owned())),
            );
            for row in group.rows {
                let value_display = row.value_display.clone();
                let default_display = row.default_display.clone();
                let key_text = row.display_key.clone();
                let def = row.field;
                let value = row.value.clone();
                let mut entry = div()
                    .flex()
                    .flex_col()
                    .gap(px(1.0))
                    .px_1()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .text_color(to_gpui_color(tokens.muted))
                            .child(SharedString::from(key_text))
                            .child(SharedString::from(format!("= {value_display}")))
                            .child(SharedString::from(format!(
                                "{}: {default_display}",
                                self.i18n.t("settings.advanced.default")
                            ))),
                    )
                    .child(self.render_setting_field(def, &value, cx));
                entry = entry.on_mouse_down(MouseButton::Right, |_, _, _| {});
                list = list.child(entry);
            }
        }
        panel = panel.child(list);
        panel
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> Div {
        let tokens = &self.theme.tokens;
        let mut sidebar = div()
            .flex()
            .flex_col()
            .w(px(200.0))
            .flex_none()
            .border_r_1()
            .border_color(to_gpui_color(tokens.separator))
            .p_1()
            .gap(px(1.0))
            .bg(to_gpui_color(tokens.panel))
            .text_xs();
        for (ix, section) in SETTINGS_SECTIONS.iter().enumerate() {
            let active = ix == self.selected_section;
            let section_id = section.id;
            sidebar = sidebar.child(
                div()
                    .id(("settings-section", ix))
                    .px_1()
                    .h(px(22.0))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .rounded_sm()
                    .text_color(to_gpui_color(if active { tokens.fg } else { tokens.muted }))
                    .when(active, |this| this.bg(to_gpui_color(tokens.selected_row)))
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected_section = ix;
                        this.input_target = if section_id == "advanced" {
                            InputTarget::AdvancedSearch
                        } else {
                            InputTarget::None
                        };
                        this.settings_editor = None;
                        this.persist_config(
                            GUI_NAMESPACE,
                            "settings_section",
                            Value::String(section_id.to_owned()),
                        );
                        cx.notify();
                    }))
                    .child(icons::icon(&self.theme, section.icon_key, 16.0))
                    .child(SharedString::from(
                        self.i18n.t(section.title_key).to_owned(),
                    )),
            );
        }
        let section = SETTINGS_SECTIONS
            .get(self.selected_section)
            .copied()
            .unwrap_or(SETTINGS_SECTIONS[0]);
        let mut panel = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .min_w(px(0.0))
            .p_2()
            .gap_1()
            .text_color(to_gpui_color(tokens.fg))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t(section.title_key).to_owned(),
                    )),
            );
        if section.id == "advanced" {
            panel = panel.child(self.render_advanced_panel(cx));
        } else {
            let model = SettingsModel::from_state(&self.state);
            let fields = model.panel_values(section.id);
            let mut list = div()
                .id("settings-list")
                .flex()
                .flex_col()
                .gap(px(1.0))
                .flex_1()
                .min_h(px(0.0))
                .overflow_y_scroll();
            let mut count = 0usize;
            for (def, value) in fields {
                list = list.child(self.render_setting_field(def, &value, cx));
                count += 1;
            }
            match section.id {
                "packagizer" => {
                    list = list.child(self.render_rule_list("packagizer", cx));
                }
                "linkgrabber" => {
                    list = list.child(self.render_rule_list("linkfilter", cx));
                }
                "captcha" => {
                    list = list.child(
                        self.text_button(
                            "captcha-wizard",
                            SharedString::from(self.i18n.t("action.captcha_wizard").to_owned()),
                            true,
                            None,
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.open_captcha_wizard(cx))),
                    );
                }
                "hoster" => {
                    let mut accounts = div().flex().flex_col().gap(px(1.0)).pt_2();
                    for account in &self.state.accounts {
                        accounts = accounts.child(
                            div()
                                .px_1()
                                .h(px(20.0))
                                .flex()
                                .flex_row()
                                .gap_2()
                                .border_b_1()
                                .border_color(to_gpui_color(tokens.separator))
                                .child(SharedString::from(account.hoster.clone()))
                                .child(SharedString::from(if account.valid {
                                    self.i18n.t("status.finished").to_owned()
                                } else {
                                    self.i18n.t("status.error").to_owned()
                                })),
                        );
                    }
                    list = list.child(accounts);
                }
                "plugins" | "basicauth" => {
                    if let Some(empty) = section_empty_state(section.id) {
                        list = list.child(
                            div()
                                .p_2()
                                .text_color(to_gpui_color(tokens.muted))
                                .child(SharedString::from(self.i18n.t(empty.title_key).to_owned()))
                                .child(SharedString::from(self.i18n.t(empty.hint_key).to_owned())),
                        );
                        count += 1;
                    }
                }
                _ => {}
            }
            if count == 0 && !matches!(section.id, "hoster" | "plugins" | "basicauth") {
                list = list.child(div().p_2().text_color(to_gpui_color(tokens.muted)).child(
                    SharedString::from(self.i18n.t("settings.section.empty").to_owned()),
                ));
            }
            panel = panel.child(list);
        }
        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_h(px(0.0))
            .bg(to_gpui_color(tokens.surface))
            .text_xs()
            .child(sidebar)
            .child(panel)
    }

    fn render_rule_list(&self, kind: &'static str, cx: &mut Context<Self>) -> Div {
        let tokens = &self.theme.tokens;
        let (namespace, key, title_key) = if kind == "packagizer" {
            ("packagizer", "RuleList", "settings.packagizer.rules")
        } else {
            ("linkfilter", "FilterList", "settings.linkfilter.rules")
        };
        let mut block = div().flex().flex_col().gap_1().pt_2();
        block = block.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(SharedString::from(self.i18n.t(title_key).to_owned()))
                .child(
                    self.text_button(
                        format!("new-rule-{kind}"),
                        SharedString::from(self.i18n.t("action.new_rule").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_rule_editor(kind, cx);
                    })),
                ),
        );
        let stored = self
            .state
            .config_value(namespace, key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if stored.is_empty() {
            block = block.child(div().text_color(to_gpui_color(tokens.muted)).child(
                SharedString::from(self.i18n.t("settings.section.empty").to_owned()),
            ));
            return block;
        }
        for (index, item) in stored.iter().enumerate() {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let enabled = item.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let broken = kind == "packagizer"
                && item
                    .get("conditions")
                    .and_then(Value::as_array)
                    .is_some_and(|conditions| crate::views::dialogs::conditions_broken(conditions));
            let mut row = div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .min_h(px(22.0))
                .border_b_1()
                .border_color(to_gpui_color(tokens.separator))
                .child(SharedString::from(if enabled {
                    name.clone()
                } else {
                    format!("{name} ({})", self.i18n.t("status.disabled"))
                }))
                .when(broken, |this| {
                    this.child(div().text_color(to_gpui_color(tokens.error)).child(
                        SharedString::from(self.i18n.t("dialog.rule.validation_regex").to_owned()),
                    ))
                });
            let edit_label = self.i18n.t("action.edit_rule").to_owned();
            row = row.child(
                self.text_button(
                    format!("edit-rule-{kind}-{index}"),
                    SharedString::from(edit_label),
                    true,
                    None,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    let stored = this
                        .state
                        .config_value(namespace, key)
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let Some(item) = stored.get(index).cloned() else {
                        return;
                    };
                    if kind == "packagizer" {
                        if let Ok(rule) = serde_json::from_value::<rd_core::PackagizerRule>(item) {
                            this.edit_packagizer_rule(&rule, cx);
                        }
                    } else if let Ok(rule) = serde_json::from_value::<rd_core::LinkFilterRule>(item)
                    {
                        this.edit_linkfilter_rule(&rule, cx);
                    }
                })),
            );
            block = block.child(row);
        }
        block
    }

    fn render_rule_editor(&self, cx: &mut Context<Self>) -> Option<Div> {
        let editor = self.rule_editor.as_ref()?;
        let tokens = &self.theme.tokens;
        let title_key = if editor.packagizer.is_some() {
            "dialog.packagizer_rule.title"
        } else {
            "dialog.linkfilter_rule.title"
        };
        let mut card = dialog_card(tokens, 560.0).child(
            div()
                .font_weight(FontWeight::SEMIBOLD)
                .child(SharedString::from(self.i18n.t(title_key).to_owned())),
        );
        let name = if let Some(pack) = &editor.packagizer {
            pack.name.clone()
        } else if let Some(filter) = &editor.linkfilter {
            filter.name.clone()
        } else {
            String::new()
        };
        card = card.child(self.input_box(
            "rule-name",
            self.i18n.t("dialog.rule.name"),
            &name,
            InputTarget::RuleName,
            self.input_target == InputTarget::RuleName,
            "",
            cx,
        ));
        let (enabled, accept, order) = if let Some(pack) = &editor.packagizer {
            (pack.enabled, true, pack.order)
        } else if let Some(filter) = &editor.linkfilter {
            (filter.enabled, filter.accept, filter.order)
        } else {
            (true, true, 0)
        };
        let mut flags = div().flex().flex_row().items_center().gap_2();
        flags = flags.child(
            self.text_button(
                "rule-enabled",
                SharedString::from(format!(
                    "{}: {}",
                    self.i18n.t("dialog.rule.enabled"),
                    if enabled {
                        self.i18n.t("action.ok")
                    } else {
                        self.i18n.t("status.disabled")
                    }
                )),
                true,
                Some(enabled),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(editor) = this.rule_editor.as_mut() {
                    if let Some(pack) = editor.packagizer.as_mut() {
                        pack.enabled = !pack.enabled;
                    } else if let Some(filter) = editor.linkfilter.as_mut() {
                        filter.enabled = !filter.enabled;
                    }
                }
                cx.notify();
            })),
        );
        if editor.linkfilter.is_some() {
            flags = flags.child(
                self.text_button(
                    "rule-accept",
                    SharedString::from(if accept {
                        self.i18n.t("dialog.rule.accept")
                    } else {
                        self.i18n.t("dialog.rule.deny")
                    }),
                    true,
                    Some(accept),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(editor) = this.rule_editor.as_mut() {
                        if let Some(filter) = editor.linkfilter.as_mut() {
                            filter.accept = !filter.accept;
                        }
                    }
                    cx.notify();
                })),
            );
        }
        flags = flags
            .child(SharedString::from(format!(
                "{}: {order}",
                self.i18n.t("dialog.rule.order")
            )))
            .child(
                self.text_button("rule-order-dec", SharedString::from("-"), true, None)
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(editor) = this.rule_editor.as_mut() {
                            if let Some(pack) = editor.packagizer.as_mut() {
                                pack.order = pack.order.saturating_sub(1);
                            } else if let Some(filter) = editor.linkfilter.as_mut() {
                                filter.order = filter.order.saturating_sub(1);
                            }
                        }
                        cx.notify();
                    })),
            )
            .child(
                self.text_button("rule-order-inc", SharedString::from("+"), true, None)
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(editor) = this.rule_editor.as_mut() {
                            if let Some(pack) = editor.packagizer.as_mut() {
                                pack.order = pack.order.saturating_add(1);
                            } else if let Some(filter) = editor.linkfilter.as_mut() {
                                filter.order = filter.order.saturating_add(1);
                            }
                        }
                        cx.notify();
                    })),
            );
        card = card.child(flags);
        let conditions: Vec<RuleCondition> = if let Some(pack) = &editor.packagizer {
            pack.conditions.clone()
        } else if let Some(filter) = &editor.linkfilter {
            filter.conditions.clone()
        } else {
            Vec::new()
        };
        card = card.child(
            div()
                .font_weight(FontWeight::SEMIBOLD)
                .child(SharedString::from(
                    self.i18n.t("dialog.rule.conditions").to_owned(),
                )),
        );
        for (index, condition) in conditions.iter().enumerate() {
            let current_field = condition.field;
            let current_match = condition.match_type;
            let field_label = self.i18n.t(current_field.label_key()).to_owned();
            let match_label = self.i18n.t(current_match.label_key()).to_owned();
            let pattern_active = self.input_target == InputTarget::RuleCondition
                && editor.condition_index == Some(index);
            let mut row = div()
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .child(
                    self.text_button(
                        format!("rule-cond-field-{index}"),
                        SharedString::from(field_label),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let next = cycle_enum(&RuleConditionField::ALL, current_field);
                        if let Some(editor) = this.rule_editor.as_mut() {
                            let list = if let Some(pack) = editor.packagizer.as_mut() {
                                Some(&mut pack.conditions)
                            } else {
                                editor.linkfilter.as_mut().map(|f| &mut f.conditions)
                            };
                            if let Some(item) = list.and_then(|items| items.get_mut(index)) {
                                item.field = next;
                            }
                        }
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        format!("rule-cond-match-{index}"),
                        SharedString::from(match_label),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let next = cycle_enum(&RuleMatchType::ALL, current_match);
                        if let Some(editor) = this.rule_editor.as_mut() {
                            let list = if let Some(pack) = editor.packagizer.as_mut() {
                                Some(&mut pack.conditions)
                            } else {
                                editor.linkfilter.as_mut().map(|f| &mut f.conditions)
                            };
                            if let Some(item) = list.and_then(|items| items.get_mut(index)) {
                                item.match_type = next;
                            }
                        }
                        cx.notify();
                    })),
                )
                .child(
                    div()
                        .id(format!("rule-cond-pattern-{index}"))
                        .cursor(gpui::CursorStyle::IBeam)
                        .flex_1()
                        .min_w(px(120.0))
                        .min_h(px(20.0))
                        .px_2()
                        .border_1()
                        .border_color(to_gpui_color(if pattern_active {
                            tokens.focus_ring
                        } else {
                            tokens.border
                        }))
                        .bg(to_gpui_color(tokens.surface))
                        .truncate()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(editor) = this.rule_editor.as_mut() {
                                editor.condition_index = Some(index);
                                editor.action_index = None;
                            }
                            this.input_target = InputTarget::RuleCondition;
                            cx.notify();
                        }))
                        .child(SharedString::from(if condition.pattern.is_empty() {
                            self.i18n.t("dialog.rule.pattern").to_owned()
                        } else if pattern_active {
                            format!("{}|", condition.pattern)
                        } else {
                            condition.pattern.clone()
                        })),
                )
                .child(
                    self.text_button(
                        format!("rule-cond-remove-{index}"),
                        SharedString::from(self.i18n.t("action.remove").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(editor) = this.rule_editor.as_mut() {
                            if let Some(pack) = editor.packagizer.as_mut() {
                                if index < pack.conditions.len() {
                                    pack.conditions.remove(index);
                                }
                            } else if let Some(filter) = editor.linkfilter.as_mut() {
                                if index < filter.conditions.len() {
                                    filter.conditions.remove(index);
                                }
                            }
                        }
                        cx.notify();
                    })),
                );
            row = row.on_mouse_down(MouseButton::Right, |_, _, _| {});
            card = card.child(row);
        }
        card = card.child(
            self.text_button(
                "rule-add-condition",
                SharedString::from(self.i18n.t("dialog.rule.add_condition").to_owned()),
                true,
                None,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(editor) = this.rule_editor.as_mut() {
                    let condition = RuleCondition {
                        field: RuleConditionField::FileName,
                        match_type: RuleMatchType::Contains,
                        pattern: String::new(),
                    };
                    let len = if let Some(pack) = editor.packagizer.as_mut() {
                        pack.conditions.push(condition);
                        pack.conditions.len()
                    } else if let Some(filter) = editor.linkfilter.as_mut() {
                        filter.conditions.push(condition);
                        filter.conditions.len()
                    } else {
                        0
                    };
                    editor.condition_index = len.checked_sub(1);
                    editor.action_index = None;
                }
                this.input_target = InputTarget::RuleCondition;
                cx.notify();
            })),
        );
        if editor.packagizer.is_some() {
            card = card.child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.rule.actions").to_owned(),
                    )),
            );
            let actions: Vec<RuleAction> = editor
                .packagizer
                .as_ref()
                .map(|pack| pack.actions.clone())
                .unwrap_or_default();
            for (index, action) in actions.iter().enumerate() {
                let current_kind = action.kind;
                let kind_label = self.i18n.t(current_kind.label_key()).to_owned();
                let value_active = self.input_target == InputTarget::RuleAction
                    && editor.action_index == Some(index);
                let mut row = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .child(
                        self.text_button(
                            format!("rule-action-kind-{index}"),
                            SharedString::from(kind_label),
                            true,
                            None,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let next = cycle_enum(&RuleActionKind::ALL, current_kind);
                            if let Some(editor) = this.rule_editor.as_mut() {
                                if let Some(pack) = editor.packagizer.as_mut() {
                                    if let Some(item) = pack.actions.get_mut(index) {
                                        item.kind = next;
                                    }
                                }
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        div()
                            .id(format!("rule-action-value-{index}"))
                            .cursor(gpui::CursorStyle::IBeam)
                            .flex_1()
                            .min_w(px(120.0))
                            .min_h(px(20.0))
                            .px_2()
                            .border_1()
                            .border_color(to_gpui_color(if value_active {
                                tokens.focus_ring
                            } else {
                                tokens.border
                            }))
                            .bg(to_gpui_color(tokens.surface))
                            .truncate()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(editor) = this.rule_editor.as_mut() {
                                    editor.action_index = Some(index);
                                    editor.condition_index = None;
                                }
                                this.input_target = InputTarget::RuleAction;
                                cx.notify();
                            }))
                            .child(SharedString::from(if action.value.is_empty() {
                                self.i18n.t("dialog.rule.value").to_owned()
                            } else if value_active {
                                format!("{}|", action.value)
                            } else {
                                action.value.clone()
                            })),
                    )
                    .child(
                        self.text_button(
                            format!("rule-action-remove-{index}"),
                            SharedString::from(self.i18n.t("action.remove").to_owned()),
                            true,
                            None,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(editor) = this.rule_editor.as_mut() {
                                if let Some(pack) = editor.packagizer.as_mut() {
                                    if index < pack.actions.len() {
                                        pack.actions.remove(index);
                                    }
                                }
                            }
                            cx.notify();
                        })),
                    );
                row = row.on_mouse_down(MouseButton::Right, |_, _, _| {});
                card = card.child(row);
            }
            card = card.child(
                self.text_button(
                    "rule-add-action",
                    SharedString::from(self.i18n.t("dialog.rule.add_action").to_owned()),
                    true,
                    None,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(editor) = this.rule_editor.as_mut() {
                        if let Some(pack) = editor.packagizer.as_mut() {
                            pack.actions.push(RuleAction {
                                kind: RuleActionKind::DownloadDestination,
                                value: String::new(),
                            });
                            editor.action_index = pack.actions.len().checked_sub(1);
                            editor.condition_index = None;
                        }
                    }
                    this.input_target = InputTarget::RuleAction;
                    cx.notify();
                })),
            );
            let stop_after = editor
                .packagizer
                .as_ref()
                .is_some_and(|pack| pack.stop_after_this_rule);
            card = card.child(
                self.text_button(
                    "rule-stop-after",
                    SharedString::from(self.i18n.t("dialog.rule.stop_after").to_owned()),
                    true,
                    Some(stop_after),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(editor) = this.rule_editor.as_mut() {
                        if let Some(pack) = editor.packagizer.as_mut() {
                            pack.stop_after_this_rule = !pack.stop_after_this_rule;
                        }
                    }
                    cx.notify();
                })),
            );
        }
        if let Some(error) = editor.error {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t(error).to_owned())),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_end()
                .gap_2()
                .child(
                    self.text_button(
                        "rule-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.close_rule_editor(cx))),
                )
                .child(
                    self.text_button(
                        "rule-save",
                        SharedString::from(self.i18n.t("dialog.rule.save").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.save_rule_editor(cx))),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_captcha_wizard(&self, cx: &mut Context<Self>) -> Option<Div> {
        let state = self.captcha_wizard.as_ref()?;
        let tokens = &self.theme.tokens;
        let wizard = &state.wizard;
        let mut card =
            dialog_card(tokens, 560.0).child(div().font_weight(FontWeight::SEMIBOLD).child(
                SharedString::from(self.i18n.t("action.captcha_wizard").to_owned()),
            ));
        let mut steps = div().flex().flex_row().gap_1();
        for step in CaptchaWizardStep::ALL {
            let active = wizard.step == step;
            steps = steps.child(
                div()
                    .px_2()
                    .rounded_sm()
                    .text_color(to_gpui_color(if active { tokens.fg } else { tokens.muted }))
                    .when(active, |this| this.bg(to_gpui_color(tokens.selected_row)))
                    .child(SharedString::from(self.i18n.t(step.label_key()).to_owned())),
            );
        }
        card = card.child(steps);
        match wizard.step {
            CaptchaWizardStep::PreCheck => {
                for check in wizard.checks() {
                    card = card.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(icons::icon(
                                &self.theme,
                                if check.satisfied {
                                    icons::keys::OK
                                } else {
                                    icons::keys::WARNING
                                },
                                14.0,
                            ))
                            .child(SharedString::from(self.i18n.t(check.label_key).to_owned())),
                    );
                }
                let toggles = [
                    (
                        "wizard-silent",
                        "dialog.captcha_wizard.check.silent_mode",
                        wizard.silent_mode,
                    ),
                    (
                        "wizard-accounts",
                        "dialog.captcha_wizard.check.use_available_accounts",
                        wizard.use_available_accounts,
                    ),
                    (
                        "wizard-myjd",
                        "dialog.captcha_wizard.check.myjd",
                        wizard.myjd_auto_connect,
                    ),
                ];
                for (id, label_key, value) in toggles {
                    let key = match id {
                        "wizard-silent" => 0,
                        "wizard-accounts" => 1,
                        _ => 2,
                    };
                    card = card.child(
                        self.text_button(
                            id,
                            SharedString::from(format!("{}: {value}", self.i18n.t(label_key))),
                            true,
                            Some(value),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(state) = this.captcha_wizard.as_mut() {
                                match key {
                                    0 => state.wizard.silent_mode = !state.wizard.silent_mode,
                                    1 => {
                                        state.wizard.use_available_accounts =
                                            !state.wizard.use_available_accounts
                                    }
                                    _ => {
                                        state.wizard.myjd_auto_connect =
                                            !state.wizard.myjd_auto_connect
                                    }
                                }
                            }
                            cx.notify();
                        })),
                    );
                }
            }
            CaptchaWizardStep::Domains => {
                let domains = wizard.domains.clone();
                for item in domains {
                    let name = item.domain.clone();
                    let selected = item.selected;
                    card = card.child(
                        self.icon_button(
                            format!("wizard-domain-{}", item.domain),
                            if selected {
                                icons::keys::CHECKBOX_ON
                            } else {
                                icons::keys::CHECKBOX_OFF
                            },
                            &name,
                            ActionState::enabled(),
                            Some(selected),
                            18.0,
                            12.0,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(state) = this.captcha_wizard.as_mut() {
                                state.wizard.toggle_domain(&name);
                            }
                            cx.notify();
                        }))
                        .child(SharedString::from(item.domain)),
                    );
                }
            }
            CaptchaWizardStep::CaptchaTypes => {
                let kinds = wizard.captcha_types.clone();
                for item in kinds {
                    let kind = item.kind;
                    let selected = item.selected;
                    let label = self.i18n.t(captcha_kind_label_key(kind)).to_owned();
                    card = card.child(
                        self.icon_button(
                            format!("wizard-kind-{:?}", kind),
                            if selected {
                                icons::keys::CHECKBOX_ON
                            } else {
                                icons::keys::CHECKBOX_OFF
                            },
                            &label,
                            ActionState::enabled(),
                            Some(selected),
                            18.0,
                            12.0,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(state) = this.captcha_wizard.as_mut() {
                                state.wizard.toggle_captcha_type(kind);
                            }
                            cx.notify();
                        }))
                        .child(SharedString::from(label)),
                    );
                }
            }
            CaptchaWizardStep::Solvers => {
                for (solver, label_key) in CAPTCHA_SOLVERS {
                    let selected = wizard.solver_order.iter().any(|item| item == solver);
                    let label = self.i18n.t(label_key).to_owned();
                    let solver_id = solver;
                    card = card.child(
                        self.icon_button(
                            format!("wizard-solver-{solver}"),
                            if selected {
                                icons::keys::CHECKBOX_ON
                            } else {
                                icons::keys::CHECKBOX_OFF
                            },
                            &label,
                            ActionState::enabled(),
                            Some(selected),
                            18.0,
                            12.0,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(state) = this.captcha_wizard.as_mut() {
                                state.wizard.set_solver(solver_id, !selected);
                            }
                            cx.notify();
                        }))
                        .child(SharedString::from(label)),
                    );
                }
            }
        }
        if let Some(error) = state.error {
            card = card.child(SharedString::from(self.i18n.t(error).to_owned()));
        }
        let step = wizard.step;
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .child(
                            self.text_button(
                                "wizard-back",
                                SharedString::from(self.i18n.t("action.back").to_owned()),
                                step.previous().is_some(),
                                None,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(state) = this.captcha_wizard.as_mut() {
                                    state.wizard.previous_step();
                                }
                                cx.notify();
                            })),
                        )
                        .child(
                            self.text_button(
                                "wizard-cancel",
                                SharedString::from(self.i18n.t("action.cancel").to_owned()),
                                true,
                                None,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.close_captcha_wizard(cx);
                            })),
                        ),
                )
                .child(
                    self.text_button(
                        "wizard-next",
                        SharedString::from(if step.next().is_some() {
                            self.i18n.t("action.next").to_owned()
                        } else {
                            self.i18n.t("action.finish").to_owned()
                        }),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(state) = this.captcha_wizard.as_mut() {
                            if !state.wizard.next_step() {
                                this.finish_captcha_wizard(cx);
                                return;
                            }
                        }
                        cx.notify();
                    })),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_myjd(&self, cx: &mut Context<Self>) -> Div {
        let tokens = &self.theme.tokens;
        let vm = MyJdViewModel::from_state(&self.state, self.myjd_draft.clone());
        let masked: String = mask_secret(&self.myjd_draft.password);
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_2()
            .flex_1()
            .text_color(to_gpui_color(tokens.fg))
            .text_xs()
            .child(self.input_box(
                "myjd-email",
                self.i18n.t("myjd.email"),
                &self.myjd_draft.email,
                InputTarget::MyJdEmail,
                self.input_target == InputTarget::MyJdEmail,
                "",
                cx,
            ))
            .child(self.input_box(
                "myjd-password",
                self.i18n.t("myjd.password"),
                &masked,
                InputTarget::MyJdPassword,
                self.input_target == InputTarget::MyJdPassword,
                "",
                cx,
            ))
            .child(self.input_box(
                "myjd-device",
                self.i18n.t("myjd.device_name"),
                &self.myjd_draft.device_name,
                InputTarget::MyJdDevice,
                self.input_target == InputTarget::MyJdDevice,
                "",
                cx,
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        self.text_button(
                            "myjd-auto",
                            SharedString::from(self.i18n.t("myjd.auto_connect").to_owned()),
                            true,
                            Some(self.myjd_draft.auto_connect),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.myjd_draft.auto_connect = !this.myjd_draft.auto_connect;
                            cx.notify();
                        })),
                    )
                    .child(
                        self.text_button(
                            "myjd-mode",
                            SharedString::from(format!(
                                "{}: {}",
                                self.i18n.t("myjd.direct_connect_mode"),
                                self.i18n.t(self.myjd_draft.direct_connect_mode.label_key())
                            )),
                            true,
                            None,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            let modes = crate::bridge::DirectConnectMode::ALL;
                            let current = this.myjd_draft.direct_connect_mode;
                            let index = modes.iter().position(|m| *m == current).unwrap_or(0);
                            this.myjd_draft.direct_connect_mode = modes[(index + 1) % modes.len()];
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .text_color(to_gpui_color(tokens.muted))
                    .child(SharedString::from(format!(
                        "{}: {}",
                        self.i18n.t("myjd.status"),
                        self.i18n.t(vm.status_key())
                    ))),
            );
        if let Some(message) = &self.state.myjd.message {
            panel = panel.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(message.clone())),
            );
        }
        // rd-host exposes no MyJD API, so connect/disconnect stay disabled rather than erroring.
        let unavailable = self.i18n.t("disabled.not_available").to_owned();
        let connect_tooltip = format!("{} - {unavailable}", self.i18n.t("action.connect"));
        let disconnect_tooltip = format!("{} - {unavailable}", self.i18n.t("action.disconnect"));
        panel.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_color(to_gpui_color(tokens.muted))
                        .child(SharedString::from(unavailable)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(with_tooltip(
                            self.text_button(
                                "myjd-connect",
                                SharedString::from(self.i18n.t("action.connect").to_owned()),
                                false,
                                None,
                            ),
                            SharedString::from(connect_tooltip),
                            to_gpui_color(tokens.tooltip_bg),
                            to_gpui_color(tokens.tooltip_fg),
                        ))
                        .child(with_tooltip(
                            self.text_button(
                                "myjd-disconnect",
                                SharedString::from(self.i18n.t("action.disconnect").to_owned()),
                                false,
                                None,
                            ),
                            SharedString::from(disconnect_tooltip),
                            to_gpui_color(tokens.tooltip_bg),
                            to_gpui_color(tokens.tooltip_fg),
                        )),
                ),
        )
    }

    fn render_add_links(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.add_links.open {
            return None;
        }
        let tokens = &self.theme.tokens;
        let dialog = &self.add_links;
        let window_width = self
            .last_geometry
            .map(|geometry| geometry.width as f32)
            .unwrap_or(1024.0);
        let width = (dialog.size.width as f32).min((window_width - 16.0).max(320.0));
        let height = dialog.size.height as f32;
        let left = ((window_width - width) / 2.0).max(8.0);
        let mut card = dialog_card(tokens, width)
            .min_h(px(height))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.add_links.title").to_owned(),
                    )),
            )
            .child(
                div()
                    .text_color(to_gpui_color(tokens.muted))
                    .child(SharedString::from(
                        self.i18n.t("dialog.add_links.description").to_owned(),
                    )),
            )
            .child(
                div()
                    .id("add-links-text")
                    .cursor(gpui::CursorStyle::IBeam)
                    .min_h(px(44.0))
                    .px_2()
                    .py(px(2.0))
                    .border_1()
                    .border_color(to_gpui_color(
                        if self.input_target == InputTarget::AddLinksText {
                            tokens.focus_ring
                        } else {
                            tokens.border
                        },
                    ))
                    .bg(to_gpui_color(tokens.surface))
                    .text_color(to_gpui_color(if dialog.text.is_empty() {
                        tokens.muted
                    } else {
                        tokens.fg
                    }))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.input_target = InputTarget::AddLinksText;
                        cx.notify();
                    }))
                    .child(SharedString::from(if dialog.text.is_empty() {
                        self.i18n.t("dialog.add_links.input_placeholder").to_owned()
                    } else {
                        format!("{}|", dialog.text)
                    })),
            );
        let mut dest_row = div().flex().flex_row().items_end().gap_1();
        dest_row = dest_row.child(div().flex_1().min_w(px(0.0)).child(self.input_box(
            "add-links-destination",
            self.i18n.t("dialog.add_links.destination"),
            &dialog.destination,
            InputTarget::AddLinksDestination,
            self.input_target == InputTarget::AddLinksDestination,
            "",
            cx,
        )));
        dest_row = dest_row.child(
            self.text_button(
                "add-links-browse",
                SharedString::from(self.i18n.t("action.browse").to_owned()),
                true,
                None,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                let path = this.add_links.destination.clone();
                this.open_folder_chooser(path, FolderPurpose::AddLinksDestination, cx);
            })),
        );
        card = card.child(dest_row);
        if self.input_target == InputTarget::AddLinksDestination {
            for suggestion in dialog.destination_history.iter().take(5) {
                let text = suggestion.clone();
                card = card.child(
                    div()
                        .id(format!("add-links-dest-hist-{suggestion}"))
                        .px_2()
                        .h(px(18.0))
                        .border_1()
                        .border_color(to_gpui_color(tokens.separator))
                        .bg(to_gpui_color(tokens.panel))
                        .truncate()
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.add_links.destination = text.clone();
                            cx.notify();
                        }))
                        .child(SharedString::from(suggestion.clone())),
                );
            }
        }
        card = card.child(self.input_box(
            "add-links-package",
            self.i18n.t("dialog.add_links.packagename"),
            &dialog.package_name,
            InputTarget::AddLinksPackage,
            self.input_target == InputTarget::AddLinksPackage,
            "",
            cx,
        ));
        if self.input_target == InputTarget::AddLinksPackage {
            for suggestion in dialog.package_history.iter().take(5) {
                let text = suggestion.clone();
                card = card.child(
                    div()
                        .id(format!("add-links-pkg-hist-{suggestion}"))
                        .px_2()
                        .h(px(18.0))
                        .border_1()
                        .border_color(to_gpui_color(tokens.separator))
                        .bg(to_gpui_color(tokens.panel))
                        .truncate()
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.add_links.package_name = text.clone();
                            cx.notify();
                        }))
                        .child(SharedString::from(suggestion.clone())),
                );
            }
        }
        let archive_masked = mask_secret(&dialog.archive_password);
        let download_masked = mask_secret(&dialog.download_password);
        card = card.child(self.input_box(
            "add-links-comment",
            self.i18n.t("dialog.add_links.comment"),
            &dialog.comment,
            InputTarget::AddLinksComment,
            self.input_target == InputTarget::AddLinksComment,
            "",
            cx,
        ));
        card = card.child(
            div()
                .flex()
                .flex_row()
                .items_end()
                .gap_1()
                .child(div().flex_1().min_w(px(0.0)).child(self.input_box(
                    "add-links-archive-password",
                    self.i18n.t("dialog.add_links.archive_password"),
                    &archive_masked,
                    InputTarget::AddLinksArchivePassword,
                    self.input_target == InputTarget::AddLinksArchivePassword,
                    "",
                    cx,
                )))
                .child(
                    self.text_button(
                        "add-links-extract",
                        SharedString::from(self.i18n.t("dialog.add_links.extract").to_owned()),
                        true,
                        Some(dialog.extract),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.add_links.extract = !this.add_links.extract;
                        cx.notify();
                    })),
                ),
        );
        card = card.child(
            div()
                .flex()
                .flex_row()
                .items_end()
                .gap_1()
                .child(div().flex_1().min_w(px(0.0)).child(self.input_box(
                    "add-links-download-password",
                    self.i18n.t("dialog.add_links.download_password"),
                    &download_masked,
                    InputTarget::AddLinksDownloadPassword,
                    self.input_target == InputTarget::AddLinksDownloadPassword,
                    "",
                    cx,
                )))
                .child(
                    self.text_button(
                        "add-links-priority",
                        SharedString::from(format!(
                            "{}: {}",
                            self.i18n.t("dialog.add_links.priority"),
                            self.i18n.t(priority_label_key(dialog.priority))
                        )),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let levels = [
                            Priority::Lowest,
                            Priority::Low,
                            Priority::Lower,
                            Priority::Normal,
                            Priority::Higher,
                            Priority::High,
                            Priority::Highest,
                        ];
                        let index = levels
                            .iter()
                            .position(|p| *p == this.add_links.priority)
                            .unwrap_or(3);
                        this.add_links.priority = levels[(index + 1) % levels.len()];
                        cx.notify();
                    })),
                ),
        );
        for error_key in &self.add_links_error {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t(error_key).to_owned())),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    self.text_button(
                        "add-links-deep",
                        SharedString::from(self.i18n.t("dialog.add_links.deep_analyse").to_owned()),
                        true,
                        Some(dialog.deep_analyse),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.add_links.deep_analyse = !this.add_links.deep_analyse;
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        "add-links-packagizer",
                        SharedString::from(
                            self.i18n
                                .t("dialog.add_links.overwrite_packagizer")
                                .to_owned(),
                        ),
                        true,
                        Some(dialog.overwrite_packagizer),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.add_links.overwrite_packagizer = !this.add_links.overwrite_packagizer;
                        cx.notify();
                    })),
                )
                .child(div().flex_1())
                .child(
                    self.text_button(
                        "add-links-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.close_add_links(cx))),
                )
                .child(
                    self.text_button(
                        "add-links-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_add_links(cx))),
                ),
        );
        // Modeless dialog: no full-window backdrop so the table stays interactive.
        Some(div().absolute().top(px(96.0)).left(px(left)).child(card))
    }

    fn render_add_container(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.add_container.as_ref()?;
        let tokens = &self.theme.tokens;
        let mut card = dialog_card(tokens, 460.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.add_container.title").to_owned(),
                    )),
            )
            .child(self.input_box(
                "container-input",
                self.i18n.t("dialog.add_container.input"),
                &dialog.input,
                InputTarget::AddContainerInput,
                self.input_target == InputTarget::AddContainerInput,
                "",
                cx,
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        self.text_button(
                            "container-encrypted",
                            SharedString::from(
                                self.i18n.t("dialog.add_container.encrypted").to_owned(),
                            ),
                            true,
                            Some(dialog.encrypted),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(dialog) = this.add_container.as_mut() {
                                dialog.encrypted = !dialog.encrypted;
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        self.text_button(
                            "container-policy",
                            SharedString::from(
                                self.i18n.t(dialog.delete_policy.label_key()).to_owned(),
                            ),
                            true,
                            None,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(dialog) = this.add_container.as_mut() {
                                let all = crate::views::dialogs::ContainerDeletePolicy::ALL;
                                let index = all
                                    .iter()
                                    .position(|policy| *policy == dialog.delete_policy)
                                    .unwrap_or(3);
                                dialog.delete_policy = all[(index + 1) % all.len()];
                            }
                            cx.notify();
                        })),
                    ),
            );
        let masked = mask_secret(&dialog.password);
        card = card.child(self.input_box(
            "container-password",
            self.i18n.t("dialog.add_container.password"),
            &masked,
            InputTarget::AddContainerPassword,
            self.input_target == InputTarget::AddContainerPassword,
            "",
            cx,
        ));
        if let Some(error) = self.add_container_error {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t(error).to_owned())),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_end()
                .gap_2()
                .child(
                    self.text_button(
                        "container-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.close_add_container(cx))),
                )
                .child(
                    self.text_button(
                        "container-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_add_container(cx))),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_container_password(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.container_password.as_ref()?;
        let tokens = &self.theme.tokens;
        let masked = dialog.masked_password();
        let mut card = dialog_card(tokens, 380.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.container_password.title").to_owned(),
                    )),
            )
            .child(SharedString::from(dialog.input.clone()))
            .child(self.input_box(
                "container-pw-input",
                self.i18n.t("dialog.container_password.password"),
                &masked,
                InputTarget::ContainerPassword,
                self.input_target == InputTarget::ContainerPassword,
                "",
                cx,
            ))
            .child(
                self.text_button(
                    "container-pw-remember",
                    SharedString::from(
                        self.i18n.t("dialog.container_password.remember").to_owned(),
                    ),
                    true,
                    Some(dialog.remember),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(dialog) = this.container_password.as_mut() {
                        dialog.remember = !dialog.remember;
                    }
                    cx.notify();
                })),
            );
        if let Some(error) = self.container_password_error {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t(error).to_owned())),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_end()
                .gap_2()
                .child(
                    self.text_button(
                        "container-pw-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(dialog) = this.container_password.as_mut() {
                            dialog.cancel();
                        }
                        this.container_password = None;
                        this.input_target = InputTarget::None;
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        "container-pw-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_container_password(cx))),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_folder_chooser(&self, cx: &mut Context<Self>) -> Option<Div> {
        let state = self.folder_chooser.as_ref()?;
        let tokens = &self.theme.tokens;
        let dialog = &state.dialog;
        let mut card = dialog_card(tokens, 480.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.folder_chooser.title").to_owned(),
                    )),
            )
            .child(self.input_box(
                "folder-path",
                self.i18n.t("dialog.folder_chooser.path"),
                &dialog.path,
                InputTarget::FolderChooserPath,
                self.input_target == InputTarget::FolderChooserPath,
                "",
                cx,
            ))
            .child(
                self.text_button(
                    "folder-up",
                    SharedString::from(self.i18n.t("dialog.folder_chooser.up").to_owned()),
                    dialog.parent_path().is_some(),
                    None,
                )
                .on_click(cx.listener(|this, _, _, cx| this.browse_folder_parent(cx))),
            )
            .child({
                let mut list = div()
                    .id("folder-list")
                    .flex()
                    .flex_col()
                    .max_h(px(160.0))
                    .overflow_y_scroll()
                    .border_1()
                    .border_color(to_gpui_color(tokens.separator));
                let listed = dialog.listed_directories();
                if dialog.listing {
                    list = list.child(div().text_color(to_gpui_color(tokens.muted)).child(
                        SharedString::from(self.i18n.t("dialog.folder_chooser.loading").to_owned()),
                    ));
                } else if let Some(error) = dialog.listing_error {
                    list = list.child(
                        div()
                            .text_color(to_gpui_color(tokens.error))
                            .child(SharedString::from(self.i18n.t(error).to_owned())),
                    );
                } else if dialog.listed_path.as_deref() == Some(dialog.path.trim())
                    && listed.is_empty()
                {
                    list = list.child(div().text_color(to_gpui_color(tokens.muted)).child(
                        SharedString::from(self.i18n.t("dialog.folder_chooser.empty").to_owned()),
                    ));
                } else {
                    for (index, name) in listed.iter().enumerate() {
                        let name = name.clone();
                        let click_name = name.clone();
                        list = list.child(
                            div()
                                .id(format!("folder-dir-{index}-{name}"))
                                .px_2()
                                .h(px(18.0))
                                .border_1()
                                .border_color(to_gpui_color(tokens.separator))
                                .bg(to_gpui_color(tokens.panel))
                                .truncate()
                                .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                                .cursor(gpui::CursorStyle::PointingHand)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.browse_folder_child(&click_name, cx);
                                }))
                                .child(SharedString::from(name)),
                        );
                    }
                }
                list
            });
        for suggestion in dialog.suggestions(&dialog.path).into_iter().take(5) {
            let path = suggestion.to_owned();
            card = card.child(
                div()
                    .id(format!("folder-hist-{path}"))
                    .px_2()
                    .h(px(18.0))
                    .border_1()
                    .border_color(to_gpui_color(tokens.separator))
                    .bg(to_gpui_color(tokens.panel))
                    .truncate()
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.input_target = InputTarget::FolderChooserPath;
                        this.start_folder_listing(path.clone(), FolderRequestKind::Browse, cx);
                    }))
                    .child(SharedString::from(suggestion.to_owned())),
            );
        }
        card = card.child(
            self.text_button(
                "folder-create-toggle",
                SharedString::from(self.i18n.t("dialog.folder_chooser.create").to_owned()),
                true,
                Some(dialog.creating_folder),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(state) = this.folder_chooser.as_mut() {
                    state.dialog.creating_folder = !state.dialog.creating_folder;
                }
                cx.notify();
            })),
        );
        if dialog.creating_folder {
            card = card.child(self.input_box(
                "folder-new-name",
                self.i18n.t("dialog.folder_chooser.name"),
                &dialog.new_folder_name,
                InputTarget::FolderChooserNewName,
                self.input_target == InputTarget::FolderChooserNewName,
                "",
                cx,
            ));
        }
        if let Some(error) = self.folder_error {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t(error).to_owned())),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_end()
                .gap_2()
                .child(
                    self.text_button(
                        "folder-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(mut state) = this.folder_chooser.take() {
                            state.dialog.close();
                        }
                        this.input_target = InputTarget::None;
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        "folder-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_folder_chooser(cx))),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_new_package(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.new_package.as_ref()?;
        let tokens = &self.theme.tokens;
        let existing: Vec<String> = self
            .state
            .packages
            .iter()
            .map(|pkg| pkg.name.clone())
            .collect();
        let mut card = dialog_card(tokens, 380.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.new_package.title").to_owned(),
                    )),
            )
            .child(self.input_box(
                "new-package-name",
                self.i18n.t("dialog.new_package.name"),
                &dialog.name,
                InputTarget::NewPackageName,
                self.input_target == InputTarget::NewPackageName,
                "",
                cx,
            ));
        if let Some(warning) = dialog.warning(&existing) {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.warning))
                    .child(SharedString::from(self.i18n.t(warning).to_owned())),
            );
        }
        if let Some(error) = self.new_package_error {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t(error).to_owned())),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_end()
                .gap_2()
                .child(
                    self.text_button(
                        "new-package-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.new_package = None;
                        this.input_target = InputTarget::None;
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        "new-package-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_new_package(cx))),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_merge_package(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.merge_dialog.as_ref()?;
        let tokens = &self.theme.tokens;
        let mut card = dialog_card(tokens, 420.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.merge_package.title").to_owned(),
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .child(
                        self.text_button(
                            "merge-mode-existing",
                            SharedString::from(
                                self.i18n
                                    .t(crate::views::dialogs::MergeMode::Existing.label_key())
                                    .to_owned(),
                            ),
                            true,
                            Some(dialog.mode == crate::views::dialogs::MergeMode::Existing),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(dialog) = this.merge_dialog.as_mut() {
                                dialog.mode = crate::views::dialogs::MergeMode::Existing;
                            }
                            this.input_target = InputTarget::None;
                            cx.notify();
                        })),
                    )
                    .child(
                        self.text_button(
                            "merge-mode-new",
                            SharedString::from(
                                self.i18n
                                    .t(crate::views::dialogs::MergeMode::New.label_key())
                                    .to_owned(),
                            ),
                            true,
                            Some(dialog.mode == crate::views::dialogs::MergeMode::New),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(dialog) = this.merge_dialog.as_mut() {
                                dialog.mode = crate::views::dialogs::MergeMode::New;
                            }
                            this.input_target = InputTarget::MergeNewName;
                            cx.notify();
                        })),
                    ),
            );
        match dialog.mode {
            crate::views::dialogs::MergeMode::Existing => {
                for (index, target) in dialog.targets.iter().enumerate() {
                    let selected = dialog.target_index == Some(index);
                    card = card.child(
                        self.text_button(
                            format!("merge-target-{index}"),
                            SharedString::from(target.clone()),
                            true,
                            Some(selected),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(dialog) = this.merge_dialog.as_mut() {
                                dialog.target_index = Some(index);
                            }
                            cx.notify();
                        })),
                    );
                }
            }
            crate::views::dialogs::MergeMode::New => {
                card = card.child(self.input_box(
                    "merge-new-name",
                    self.i18n.t("dialog.merge_package.new_name"),
                    &dialog.new_name,
                    InputTarget::MergeNewName,
                    self.input_target == InputTarget::MergeNewName,
                    "",
                    cx,
                ));
            }
        }
        if let Some(error) = self.merge_error {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t(error).to_owned())),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_end()
                .gap_2()
                .child(
                    self.text_button(
                        "merge-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.merge_dialog = None;
                        this.input_target = InputTarget::None;
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        "merge-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_merge_package(cx))),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_ask_password(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.ask_password.as_ref()?;
        let tokens = &self.theme.tokens;
        let now = now_ms();
        let mut card =
            dialog_card(tokens, 420.0).child(div().font_weight(FontWeight::SEMIBOLD).child(
                SharedString::from(format!(
                    "{}: {}",
                    self.i18n.t("dialog.ask_password.title"),
                    self.i18n.t(dialog.kind.label_key())
                )),
            ));
        if !dialog.hoster.is_empty() {
            card = card.child(SharedString::from(dialog.hoster.clone()));
        }
        if dialog.kind.needs_username() {
            card = card.child(self.input_box(
                "ask-pw-username",
                self.i18n.t("dialog.ask_password.username"),
                &dialog.username,
                InputTarget::AskPasswordUsername,
                self.input_target == InputTarget::AskPasswordUsername,
                "",
                cx,
            ));
        }
        if dialog.kind.needs_link() {
            card = card.child(self.input_box(
                "ask-pw-link",
                self.i18n.t("dialog.ask_password.link"),
                &dialog.link,
                InputTarget::AskPasswordLink,
                self.input_target == InputTarget::AskPasswordLink,
                "",
                cx,
            ));
        }
        if dialog.kind.needs_password() {
            card = card.child(self.input_box(
                "ask-pw-password",
                self.i18n.t("dialog.ask_password.password"),
                &dialog.masked_password(),
                InputTarget::AskPasswordPassword,
                self.input_target == InputTarget::AskPasswordPassword,
                "",
                cx,
            ));
        }
        if let Some(remaining) = dialog.remaining_ms(now) {
            card = card.child(SharedString::from(format!(
                "{}: {}s",
                self.i18n.t("dialog.ask_password.kind.extraction"),
                (remaining + 999) / 1000
            )));
        }
        let scope = dialog.kind.remember_scope();
        let flags = [
            (
                "ask-pw-remember-package",
                "dialog.ask_password.remember_package",
                dialog.remember.package,
                crate::views::dialogs::RememberScope::PackageHosterGlobal,
            ),
            (
                "ask-pw-remember-hoster",
                "dialog.ask_password.remember_hoster",
                dialog.remember.hoster,
                crate::views::dialogs::RememberScope::PackageHosterGlobal,
            ),
            (
                "ask-pw-remember-global",
                "dialog.ask_password.remember_global",
                dialog.remember.global,
                crate::views::dialogs::RememberScope::Global,
            ),
            (
                "ask-pw-remember-archive",
                "dialog.ask_password.remember_archive",
                dialog.remember.package,
                crate::views::dialogs::RememberScope::ArchiveGlobal,
            ),
        ];
        for (id, label_key, value, applies) in flags {
            let show = match applies {
                crate::views::dialogs::RememberScope::PackageHosterGlobal => {
                    scope == crate::views::dialogs::RememberScope::PackageHosterGlobal
                }
                crate::views::dialogs::RememberScope::Global => {
                    scope == crate::views::dialogs::RememberScope::Global
                        || scope == crate::views::dialogs::RememberScope::PackageHosterGlobal
                        || scope == crate::views::dialogs::RememberScope::ArchiveGlobal
                }
                crate::views::dialogs::RememberScope::ArchiveGlobal => {
                    scope == crate::views::dialogs::RememberScope::ArchiveGlobal
                }
            };
            if !show {
                continue;
            }
            let which = id;
            card = card.child(
                self.text_button(
                    id,
                    SharedString::from(self.i18n.t(label_key).to_owned()),
                    true,
                    Some(value),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(dialog) = this.ask_password.as_mut() {
                        match which {
                            "ask-pw-remember-package" => {
                                dialog.remember.package = !dialog.remember.package
                            }
                            "ask-pw-remember-hoster" => {
                                dialog.remember.hoster = !dialog.remember.hoster
                            }
                            "ask-pw-remember-global" => {
                                dialog.remember.global = !dialog.remember.global
                            }
                            _ => dialog.remember.package = !dialog.remember.package,
                        }
                    }
                    cx.notify();
                })),
            );
        }
        if let Some(error) = self.ask_password_error {
            card = card.child(
                div()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t(error).to_owned())),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_end()
                .gap_2()
                .child(
                    self.text_button(
                        "ask-pw-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ask_password = None;
                        this.input_target = InputTarget::None;
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        "ask-pw-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_ask_password(cx))),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_file_exists(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.file_exists.as_ref()?;
        let tokens = &self.theme.tokens;
        let mut card = dialog_card(tokens, 420.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.file_exists.title").to_owned(),
                    )),
            )
            .child(SharedString::from(self.i18n.format(
                "dialog.file_exists.message",
                &[&dialog.file_name, &dialog.destination],
            )));
        let mut choices = div().flex().flex_row().gap_2();
        for choice in [
            FileExistsChoice::Overwrite,
            FileExistsChoice::Rename,
            FileExistsChoice::Skip,
        ] {
            let selected = dialog.choice == Some(choice);
            choices = choices.child(
                self.text_button(
                    format!("file-exists-{choice:?}"),
                    SharedString::from(self.i18n.t(choice.label_key()).to_owned()),
                    true,
                    Some(selected),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(dialog) = this.file_exists.as_mut() {
                        dialog.choice = Some(choice);
                    }
                    cx.notify();
                })),
            );
        }
        card = card.child(choices).child(
            self.text_button(
                "file-exists-apply-all",
                SharedString::from(self.i18n.t("dialog.file_exists.apply_to_all").to_owned()),
                true,
                Some(dialog.apply_to_all),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(dialog) = this.file_exists.as_mut() {
                    dialog.apply_to_all = !dialog.apply_to_all;
                }
                cx.notify();
            })),
        );
        let can_confirm = dialog.choice.is_some();
        card = card.child(
            div()
                .flex()
                .flex_row()
                .justify_end()
                .gap_2()
                .child(
                    self.text_button(
                        "file-exists-cancel",
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.file_exists = None;
                        this.input_target = InputTarget::None;
                        cx.notify();
                    })),
                )
                .child(
                    self.text_button(
                        "file-exists-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        can_confirm,
                        Some(can_confirm),
                    )
                    .when(can_confirm, |this| {
                        this.on_click(cx.listener(|this, _, _, cx| this.submit_file_exists(cx)))
                    }),
                ),
        );
        Some(modal_overlay(tokens, card))
    }

    fn render_confirm_delete(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.confirm_delete.as_ref()?;
        let tokens = &self.theme.tokens;
        let message = self.i18n.format(
            "dialog.confirm_delete.message",
            &[&dialog.link_count.to_string()],
        );
        let mut card = dialog_card(tokens, 440.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.confirm_delete.title").to_owned(),
                    )),
            )
            .child(SharedString::from(message));
        if dialog.trash_available {
            card = card.child(
                self.text_button(
                    "confirm-delete-files",
                    SharedString::from(
                        self.i18n.t("dialog.confirm_delete.delete_files").to_owned(),
                    ),
                    true,
                    Some(dialog.delete_files),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(dialog) = this.confirm_delete.as_mut() {
                        dialog.toggle_delete_files();
                    }
                    cx.notify();
                })),
            );
        }
        card = card
            .child(
                self.text_button(
                    "confirm-delete-final",
                    SharedString::from(
                        self.i18n
                            .t("dialog.confirm_delete.final_selection")
                            .to_owned(),
                    ),
                    true,
                    Some(dialog.final_selection),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(dialog) = this.confirm_delete.as_mut() {
                        dialog.final_selection = !dialog.final_selection;
                    }
                    cx.notify();
                })),
            )
            .child(
                self.text_button(
                    "confirm-delete-dont-ask",
                    SharedString::from(
                        self.i18n
                            .t("dialog.confirm_delete.dont_ask_again")
                            .to_owned(),
                    ),
                    true,
                    Some(dialog.dont_ask_again),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(dialog) = this.confirm_delete.as_mut() {
                        dialog.dont_ask_again = !dialog.dont_ask_again;
                    }
                    cx.notify();
                })),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_end()
                    .gap_2()
                    .child(
                        self.text_button(
                            "confirm-delete-cancel",
                            SharedString::from(self.i18n.t("action.cancel").to_owned()),
                            true,
                            None,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.confirm_delete = None;
                            this.input_target = InputTarget::None;
                            cx.notify();
                        })),
                    )
                    .child(
                        self.text_button(
                            "confirm-delete-ok",
                            SharedString::from(self.i18n.t("action.delete").to_owned()),
                            dialog.link_count > 0 || dialog.package_count > 0,
                            Some(true),
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.accept_confirm_delete(cx))),
                    ),
            );
        Some(modal_overlay(tokens, card))
    }

    fn render_captcha(&self, cx: &mut Context<Self>) -> Option<Div> {
        let dialog = self.captcha.as_ref()?;
        let tokens = &self.theme.tokens;
        let now = now_ms();
        let mut card = dialog_card(tokens, 520.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.captcha.title").to_owned(),
                    )),
            )
            .child(SharedString::from(
                self.i18n.format("dialog.captcha.hoster", &[&dialog.hoster]),
            ))
            .child(SharedString::from(self.i18n.format(
                "dialog.captcha.countdown",
                &[&dialog.countdown_text(now)],
            )));
        let origin = self.captcha_origin.clone();
        let mut image_box = div()
            .relative()
            .w(px(240.0))
            .h(px(80.0))
            .flex_none()
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .bg(to_gpui_color(tokens.table_header))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                    let (ox, oy) = this.captcha_origin.get();
                    let x = event.position.x.as_f32() - ox;
                    let y = event.position.y.as_f32() - oy;
                    if x >= 0.0 && y >= 0.0 && x < 240.0 && y < 80.0 {
                        if let Some(dialog) = this.captcha.as_mut() {
                            dialog.add_click(x as u32, y as u32, 240, 80);
                        }
                    }
                    cx.notify();
                }),
            );
        for (index, (x, y)) in dialog.clicks.iter().enumerate() {
            image_box = image_box.child(
                div()
                    .absolute()
                    .left(px(*x as f32))
                    .top(px(*y as f32))
                    .w(px(12.0))
                    .h(px(12.0))
                    .rounded_sm()
                    .bg(to_gpui_color(tokens.error))
                    .text_color(to_gpui_color(tokens.selection_fg))
                    .text_size(px(8.0))
                    .child(SharedString::from((index + 1).to_string())),
            );
        }
        let canvas_el = gpui::canvas(
            move |bounds: gpui::Bounds<gpui::Pixels>, _window: &mut Window, _cx: &mut gpui::App| {
                origin.set((bounds.origin.x.as_f32(), bounds.origin.y.as_f32()));
            },
            |_bounds: gpui::Bounds<gpui::Pixels>,
             _state: (),
             _window: &mut Window,
             _cx: &mut gpui::App| {},
        )
        .w(px(240.0))
        .h(px(80.0));
        image_box = image_box.child(canvas_el).child(
            div()
                .absolute()
                .top(px(2.0))
                .left(px(2.0))
                .text_color(to_gpui_color(tokens.muted))
                .text_size(px(9.0))
                .child(SharedString::from(if dialog.image_loaded {
                    self.i18n.t("dialog.captcha.image").to_owned()
                } else {
                    self.i18n.t("dialog.captcha.no_image").to_owned()
                })),
        );
        card = card.child(image_box).child(SharedString::from(format!(
            "{} {}",
            self.i18n
                .t("dialog.captcha.rotation")
                .replace("%s1", &dialog.rotation_deg.to_string()),
            if dialog.greyscale {
                self.i18n.t("dialog.captcha.greyscale_on")
            } else {
                self.i18n.t("dialog.captcha.greyscale_off")
            }
        )));
        if dialog.kind == CaptchaDialogKind::MultiClick {
            card = card.child(SharedString::from(
                self.i18n.t("dialog.captcha.image_click_hint").to_owned(),
            ));
            card = card.child(SharedString::from(
                self.i18n
                    .format("dialog.captcha.clicks", &[&dialog.clicks.len().to_string()]),
            ));
        }
        if dialog.kind == CaptchaDialogKind::Image {
            card = card.child(self.input_box(
                "captcha-answer",
                self.i18n.t("dialog.captcha.answer"),
                &dialog.answer,
                InputTarget::CaptchaAnswer,
                self.input_target == InputTarget::CaptchaAnswer,
                "",
                cx,
            ));
        }
        let mut controls = div().flex().flex_row().gap_2();
        for (id, label_key, shortcut) in [
            (
                "captcha-left",
                "action.rotate_left",
                ShortcutAction::CaptchaRotateLeft,
            ),
            (
                "captcha-right",
                "action.rotate_right",
                ShortcutAction::CaptchaRotateRight,
            ),
            (
                "captcha-grey",
                "action.greyscale",
                ShortcutAction::CaptchaGreyscale,
            ),
        ] {
            controls = controls.child(
                self.text_button(
                    id,
                    SharedString::from(self.i18n.t(label_key).to_owned()),
                    true,
                    None,
                )
                .on_click(cx.listener(move |this, _, _, cx| this.handle_action(shortcut, cx))),
            );
        }
        if dialog.kind == CaptchaDialogKind::MultiClick {
            controls = controls.child(
                self.text_button(
                    "captcha-remove-click",
                    SharedString::from(self.i18n.t("action.remove_click").to_owned()),
                    !dialog.clicks.is_empty(),
                    None,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.handle_action(ShortcutAction::CaptchaRemoveClick, cx)
                })),
            );
        }
        card = card.child(controls);
        let mut buttons = div().flex().flex_row().flex_wrap().gap_1();
        for button in dialog.buttons(now) {
            let action = button.action;
            let el = self.text_button(
                ("captcha-action", action as usize),
                SharedString::from(self.i18n.t(button.label_key).to_owned()),
                button.enabled,
                Some(button.default_action),
            );
            buttons = buttons.child(if button.enabled {
                el.on_click(cx.listener(move |this, _, _, cx| {
                    if action == CaptchaAction::Submit {
                        this.submit_captcha(cx);
                    } else if let Some(dialog) = this.captcha.as_ref() {
                        let command = dialog.action_command(action);
                        this.captcha = None;
                        this.input_target = InputTarget::None;
                        this.send(command, cx);
                    }
                }))
                .into_any_element()
            } else {
                el.into_any_element()
            });
        }
        card = card.child(buttons);
        Some(modal_overlay(tokens, card))
    }

    fn render_about(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.about_open {
            return None;
        }
        let tokens = &self.theme.tokens;
        let version = env!("CARGO_PKG_VERSION");
        let card = dialog_card(tokens, 360.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(self.i18n.t("action.about").to_owned())),
            )
            .child(SharedString::from(self.i18n.t("about.product").to_owned()))
            .child(SharedString::from(
                self.i18n.format("about.version", &[version]),
            ))
            .child(
                div().flex().flex_row().justify_end().child(
                    self.text_button(
                        "about-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.about_open = false;
                        cx.notify();
                    })),
                ),
            );
        Some(modal_overlay(tokens, card))
    }

    fn render_comment_prompt(&self, cx: &mut Context<Self>) -> Option<Div> {
        let prompt = self.comment_prompt.as_ref()?;
        let tokens = &self.theme.tokens;
        let card = dialog_card(tokens, 380.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("action.set_comment").to_owned(),
                    )),
            )
            .child(self.input_box(
                "comment-prompt",
                self.i18n.t("dialog.add_links.comment"),
                &prompt.text,
                InputTarget::CommentPrompt,
                self.input_target == InputTarget::CommentPrompt,
                "",
                cx,
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_end()
                    .gap_2()
                    .child(
                        self.text_button(
                            "comment-cancel",
                            SharedString::from(self.i18n.t("action.cancel").to_owned()),
                            true,
                            None,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.comment_prompt = None;
                            this.input_target = InputTarget::None;
                            cx.notify();
                        })),
                    )
                    .child(
                        self.text_button(
                            "comment-ok",
                            SharedString::from(self.i18n.t("action.ok").to_owned()),
                            true,
                            Some(true),
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.submit_comment_prompt(cx))),
                    ),
            );
        Some(modal_overlay(tokens, card))
    }

    fn render_close_prompt(&self, cx: &mut Context<Self>) -> Option<Div> {
        let prompt = self.close_prompt.as_ref()?;
        let tokens = &self.theme.tokens;
        let dont_ask_again = prompt.dont_ask_again;
        let mut card = dialog_card(tokens, 380.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.close.title").to_owned(),
                    )),
            )
            .child(SharedString::from(
                self.i18n.t("dialog.close.message").to_owned(),
            ));
        for (label_key, action) in [
            ("dialog.close.exit", OnCloseAction::Exit),
            ("dialog.close.to_tray", OnCloseAction::ToTray),
            ("dialog.close.to_taskbar", OnCloseAction::ToTaskbar),
        ] {
            card = card.child(
                self.text_button(
                    format!("close-{label_key}"),
                    SharedString::from(self.i18n.t(label_key).to_owned()),
                    true,
                    None,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.apply_close_choice(action, dont_ask_again, cx);
                })),
            );
        }
        card = card
            .child(
                self.text_button(
                    "close-dont-ask",
                    SharedString::from(self.i18n.t("dialog.close.dont_ask").to_owned()),
                    true,
                    Some(dont_ask_again),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(prompt) = this.close_prompt.as_mut() {
                        prompt.dont_ask_again = !prompt.dont_ask_again;
                    }
                    cx.notify();
                })),
            )
            .child(
                self.text_button(
                    "close-cancel",
                    SharedString::from(self.i18n.t("action.cancel").to_owned()),
                    true,
                    None,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.close_prompt = None;
                    cx.notify();
                })),
            );
        Some(modal_overlay(tokens, card))
    }

    fn render_close_notice(&self, cx: &mut Context<Self>) -> Option<Div> {
        let key = self.close_notice?;
        let tokens = &self.theme.tokens;
        let card = dialog_card(tokens, 360.0)
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(SharedString::from(
                        self.i18n.t("dialog.notice.title").to_owned(),
                    )),
            )
            .child(SharedString::from(self.i18n.t(key).to_owned()))
            .child(
                div().flex().flex_row().justify_end().child(
                    self.text_button(
                        "notice-ok",
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        Some(true),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.close_notice = None;
                        cx.quit();
                    })),
                ),
            );
        Some(modal_overlay(tokens, card))
    }

    fn render_bubbles(&self, cx: &mut Context<Self>) -> Option<Div> {
        let now = now_ms();
        let visible: Vec<&Bubble> = self.bubbles.visible(now);
        if visible.is_empty() {
            return None;
        }
        let tokens = &self.theme.tokens;
        let mut stack = div().flex().flex_col().gap_1().items_end();
        for bubble in visible {
            let id = bubble.id;
            let kind = bubble.kind;
            let text = if bubble.args.is_empty() {
                self.i18n.t(bubble.message_key).to_owned()
            } else {
                let args: Vec<&str> = bubble.args.iter().map(String::as_str).collect();
                self.i18n.format(bubble.message_key, &args)
            };
            let card = div()
                .id(format!("bubble-{id}"))
                .w(px(260.0))
                .px_2()
                .py_1()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .border_1()
                .border_color(to_gpui_color(tokens.border))
                .bg(to_gpui_color(tokens.panel))
                .text_color(to_gpui_color(tokens.fg))
                .text_xs()
                .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    let target = kind.click_target();
                    this.bubbles.dismiss(id);
                    this.set_tab(target, cx);
                }))
                .child(div().flex_1().truncate().child(SharedString::from(text)))
                .child(
                    div()
                        .id(format!("bubble-close-{id}"))
                        .px_1()
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.bubbles.dismiss(id);
                            cx.notify();
                        }))
                        .child(icons::icon(&self.theme, icons::keys::CLOSE, 10.0)),
                );
            stack = stack.child(card);
        }
        Some(
            div()
                .absolute()
                .top(px(0.0))
                .left(px(0.0))
                .size_full()
                .flex()
                .flex_col()
                .items_end()
                .justify_end()
                .p_2()
                .child(stack),
        )
    }

    fn on_tray_action(&mut self, action: TrayAction, cx: &mut Context<Self>) {
        self.tray_menu_open = false;
        match action {
            TrayAction::PauseStart => {
                if self.state.status.engine == crate::state::EngineState::Running {
                    self.on_toolbar(ToolbarAction::Pause, cx);
                } else {
                    self.on_toolbar(ToolbarAction::Start, cx);
                }
            }
            TrayAction::Reconnect => self.on_toolbar(ToolbarAction::Reconnect, cx),
            TrayAction::Update => self.on_toolbar(ToolbarAction::UpdateCheck, cx),
            TrayAction::GlobalPremium => self.on_toolbar(ToolbarAction::GlobalPremium, cx),
            TrayAction::OpenDownloadFolder => {
                self.on_toolbar(ToolbarAction::OpenDownloadFolder, cx)
            }
            TrayAction::ClipboardMonitor => self.on_toolbar(ToolbarAction::ClipboardMonitor, cx),
            TrayAction::AutoReconnect => self.on_toolbar(ToolbarAction::AutoReconnect, cx),
            TrayAction::EditorChunks
            | TrayAction::EditorParallelDownloads
            | TrayAction::EditorParallelDownloadsPerHost
            | TrayAction::EditorSpeedLimit => {
                self.selected_section = self.settings_section_index("general");
                self.set_tab(Tab::Settings, cx);
            }
            TrayAction::Exit => cx.quit(),
        }
        cx.notify();
    }

    fn render_tray_menu(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.tray_menu_open || self.state.has_tray {
            return None;
        }
        let tokens = &self.theme.tokens;
        let mut card = div()
            .flex()
            .flex_col()
            .gap(px(1.0))
            .p_1()
            .min_w(px(200.0))
            .bg(to_gpui_color(tokens.panel))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .text_color(to_gpui_color(tokens.fg))
            .text_xs()
            .child(
                div()
                    .px_1()
                    .text_color(to_gpui_color(tokens.muted))
                    .child(SharedString::from(self.i18n.t("tray.menu").to_owned())),
            );
        for entry in &self.tray_model.entries {
            let action = entry.action;
            let label = self.i18n.t(entry.label_key).to_owned();
            let mut row = div()
                .id(format!("tray-{}", entry.action_id))
                .px_1()
                .h(px(20.0))
                .flex()
                .items_center()
                .text_color(to_gpui_color(if entry.enabled {
                    tokens.fg
                } else {
                    tokens.disabled
                }))
                .child(SharedString::from(label));
            if entry.enabled {
                row = row
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.on_tray_action(action, cx);
                    }));
            }
            card = card.child(row);
        }
        let overlay = div()
            .absolute()
            .top(px(0.0))
            .left(px(0.0))
            .size_full()
            .flex()
            .items_end()
            .justify_end()
            .p_1()
            .child(card);
        Some(overlay.on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                this.tray_menu_open = false;
                cx.notify();
            }),
        ))
    }

    fn render_lock_screen(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.password.is_locked() {
            return None;
        }
        let tokens = &self.theme.tokens;
        let masked = mask_secret(&self.unlock_draft);
        let mut card = dialog_card(tokens, 360.0)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(icons::icon(&self.theme, icons::keys::LOCK, 16.0))
                    .child(SharedString::from(self.i18n.t("password.title").to_owned())),
            )
            .child(SharedString::from(
                self.i18n.t("password.prompt").to_owned(),
            ))
            .child(self.input_box(
                "unlock-password",
                self.i18n.t("password.placeholder"),
                &masked,
                InputTarget::UnlockPassword,
                self.input_target == InputTarget::UnlockPassword,
                "",
                cx,
            ));
        if let Some(error) = self.unlock_error {
            card = card.child(div().text_color(to_gpui_color(tokens.error)).child(
                SharedString::from(format!(
                    "{} ({})",
                    self.i18n.t(error),
                    self.password.failed_attempts()
                )),
            ));
        }
        card = card.child(
            div().flex().flex_row().justify_end().child(
                self.text_button(
                    "unlock-button",
                    SharedString::from(self.i18n.t("action.unlock").to_owned()),
                    !self.unlock_draft.is_empty(),
                    Some(true),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.input_target = InputTarget::UnlockPassword;
                    this.try_unlock(cx);
                })),
            ),
        );
        Some(
            div()
                .absolute()
                .top(px(0.0))
                .left(px(0.0))
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(to_gpui_color(tokens.surface))
                .child(card),
        )
    }

    fn render_context_menu(&self, cx: &mut Context<Self>) -> Option<Div> {
        let state = self.context_menu?;
        let tokens = &self.theme.tokens;
        let linkgrabber = self.tab == Tab::Linkgrabber;
        let mut card = div()
            .id("context-menu-card")
            .flex()
            .flex_col()
            .gap(px(1.0))
            .p_1()
            .w(px(300.0))
            .max_h(px(520.0))
            .overflow_y_scroll()
            .bg(to_gpui_color(tokens.panel))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .text_color(to_gpui_color(tokens.fg))
            .text_xs();
        if linkgrabber {
            let items = linkgrabber_context_menu(&self.state, self.linkgrabber.selection());
            card = card.children(self.render_lg_context_items(&items, 0, cx));
        } else {
            let ctx = MenuContext {
                platform: Platform::current(),
                plugin_links: Vec::new(),
            };
            let sections: Vec<ContextMenuSection> =
                downloads_context_menu(&self.downloads, &self.state, &ctx);
            let mut first = true;
            for section in sections {
                if !first {
                    card = card.child(
                        div()
                            .h(px(1.0))
                            .my(px(2.0))
                            .bg(to_gpui_color(tokens.separator)),
                    );
                }
                first = false;
                card =
                    card.children(self.render_downloads_context_entries(&section.entries, 0, cx));
            }
        }
        Some(
            div()
                .absolute()
                .left(px(state.x.max(0.0)))
                .top(px(state.y.max(0.0)))
                .on_mouse_down(MouseButton::Right, |_, _, _| {})
                .child(card),
        )
    }

    fn render_downloads_context_entries(
        &self,
        entries: &[MenuEntry],
        depth: usize,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let tokens = &self.theme.tokens;
        let mut out = Vec::new();
        for entry in entries {
            let has_children = entry.is_submenu();
            let supported = match entry.action {
                Some(action) => downloads_action_supported(action),
                None => {
                    has_children
                        && entry.children.iter().any(|child| {
                            child.action.map(downloads_action_supported).unwrap_or(true)
                        })
                }
            };
            let enabled = entry.state.enabled && supported;
            let reason = if supported {
                entry.state.reason_key
            } else {
                Some("disabled.not_available")
            };
            let expanded = has_children && self.menu_submenu.as_deref() == Some(entry.label_key);
            let label = self.i18n.t(entry.label_key).to_owned();
            let tooltip = if enabled {
                label.clone()
            } else {
                format!(
                    "{label} - {}",
                    self.i18n.t(reason.unwrap_or("disabled.nothing_selected"))
                )
            };
            let mut main = div()
                .id(format!("ctx-{}-{}", entry.label_key, depth))
                .px_1()
                .h(px(21.0))
                .flex_1()
                .min_w(px(0.0))
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .child(
                    div().w(px(16.0)).flex_none().child(
                        entry
                            .icon_key
                            .map(|key| icons::icon(&self.theme, key, 16.0))
                            .unwrap_or_else(|| div().into_any_element()),
                    ),
                );
            if let Some(checked) = entry.checked {
                main = main.child(icons::icon(
                    &self.theme,
                    if checked {
                        icons::keys::CHECKBOX_ON
                    } else {
                        icons::keys::CHECKBOX_OFF
                    },
                    12.0,
                ));
            }
            main = main.child(
                div()
                    .flex_1()
                    .truncate()
                    .child(SharedString::from(label.clone())),
            );
            if let Some(accel) = entry.accelerator {
                main = main.child(
                    div()
                        .flex_none()
                        .text_color(to_gpui_color(tokens.menu_accelerator))
                        .child(SharedString::from(accel.to_owned())),
                );
            }
            if enabled {
                if let Some(action) = entry.action {
                    main = main
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.menu_submenu = None;
                            this.on_downloads_menu_action(action, cx);
                        }));
                } else if has_children {
                    let key = entry.label_key.to_owned();
                    main = main
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.menu_submenu =
                                if this.menu_submenu.as_deref() == Some(key.as_str()) {
                                    None
                                } else {
                                    Some(key.clone())
                                };
                            cx.notify();
                        }));
                }
            }
            let mut row = div()
                .id(format!("ctx-row-{}-{}", entry.label_key, depth))
                .flex()
                .flex_row()
                .items_center()
                .text_color(to_gpui_color(if enabled {
                    tokens.fg
                } else {
                    tokens.disabled
                }))
                .child(main);
            if has_children {
                let key = entry.label_key.to_owned();
                let mut chevron = div()
                    .id(format!("ctx-expand-{}-{}", entry.label_key, depth))
                    .px_1()
                    .h(px(21.0))
                    .flex()
                    .items_center()
                    .child(SharedString::from(if expanded { "▾" } else { "▸" }));
                if enabled {
                    chevron = chevron
                        .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.menu_submenu =
                                if this.menu_submenu.as_deref() == Some(key.as_str()) {
                                    None
                                } else {
                                    Some(key.clone())
                                };
                            cx.notify();
                        }));
                }
                row = row.child(chevron);
            }
            row = with_tooltip(
                row,
                SharedString::from(tooltip),
                to_gpui_color(tokens.tooltip_bg),
                to_gpui_color(tokens.tooltip_fg),
            );
            out.push(row.into_any_element());
            if expanded && enabled {
                let children =
                    self.render_downloads_context_entries(&entry.children, depth + 1, cx);
                let mut nested = div().flex().flex_col().pl(px(12.0));
                for child in children {
                    nested = nested.child(child);
                }
                out.push(nested.into_any_element());
            }
        }
        out
    }

    fn render_lg_context_items(
        &self,
        items: &[LinkGrabberMenuItem],
        depth: usize,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let tokens = &self.theme.tokens;
        let mut out = Vec::new();
        for item in items {
            let has_children = item.action.is_submenu();
            let supported = if has_children {
                item.children.is_empty() || item.children.iter().any(lg_item_supported)
            } else {
                lg_action_supported(&item.action)
            };
            let enabled = item.state.enabled && supported;
            let reason = if supported {
                item.state.reason_key
            } else {
                Some("disabled.not_available")
            };
            let label = self.i18n.t(item.label_key).to_owned();
            let tooltip = if enabled {
                label.clone()
            } else {
                format!(
                    "{label} - {}",
                    self.i18n.t(reason.unwrap_or("disabled.nothing_selected"))
                )
            };
            let icon_key = lg_menu_icon(&item.action);
            let mut row = div()
                .id(format!("lg-ctx-{}-{}", item.label_key, depth))
                .px_1()
                .h(px(21.0))
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .text_color(to_gpui_color(if enabled {
                    tokens.fg
                } else {
                    tokens.disabled
                }))
                .child(icons::icon(&self.theme, icon_key, 16.0));
            if let Some(checked) = item.checked {
                row = row.child(icons::icon(
                    &self.theme,
                    if checked {
                        icons::keys::CHECKBOX_ON
                    } else {
                        icons::keys::CHECKBOX_OFF
                    },
                    12.0,
                ));
            }
            row = row.child(
                div()
                    .flex_1()
                    .truncate()
                    .child(SharedString::from(label.clone())),
            );
            if item.action.is_submenu() {
                let expanded = self.menu_submenu.as_deref() == Some(item.label_key);
                row = row
                    .child(SharedString::from(if expanded { "▾" } else { "▸" }))
                    .when(enabled, |this| {
                        let key = item.label_key.to_owned();
                        this.on_click(cx.listener(move |this, _, _, cx| {
                            this.menu_submenu =
                                if this.menu_submenu.as_deref() == Some(key.as_str()) {
                                    None
                                } else {
                                    Some(key.clone())
                                };
                            cx.notify();
                        }))
                    });
                out.push(row.into_any_element());
                if expanded {
                    let children = self.render_lg_context_items(&item.children, depth + 1, cx);
                    let mut nested = div().flex().flex_col().pl(px(12.0));
                    for child in children {
                        nested = nested.child(child);
                    }
                    out.push(nested.into_any_element());
                }
                continue;
            }
            if enabled {
                let action = item.action.clone();
                row = row
                    .hover(|this| this.bg(to_gpui_color(tokens.hover_row)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.menu_submenu = None;
                        this.on_linkgrabber_menu_action(action.clone(), cx);
                    }));
            }
            row = with_tooltip(
                row,
                SharedString::from(tooltip),
                to_gpui_color(tokens.tooltip_bg),
                to_gpui_color(tokens.tooltip_fg),
            );
            out.push(row.into_any_element());
        }
        out
    }

    fn apply_geometry(&mut self, window: &Window) {
        let bounds = window.window_bounds();
        let rect = bounds.get_bounds();
        let geometry = WindowGeometry {
            x: f32::from(rect.origin.x).round() as i32,
            y: f32::from(rect.origin.y).round() as i32,
            width: f32::from(rect.size.width).round() as i32,
            height: f32::from(rect.size.height).round() as i32,
            maximized: matches!(bounds, WindowBounds::Maximized(_)),
        };
        if geometry.width > 0 && geometry.height > 0 && self.last_geometry != Some(geometry) {
            self.last_geometry = Some(geometry);
            let stored = self
                .state
                .config_value(GUI_NAMESPACE, "window_geometry")
                .and_then(WindowGeometry::from_config_value);
            if stored != Some(geometry) {
                self.persist_config(GUI_NAMESPACE, "window_geometry", geometry.to_config_value());
            }
        }
    }
}

impl Render for MainWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.refresh(cx);
        if !self.close_handler_registered {
            self.close_handler_registered = true;
            let weak = cx.entity().downgrade();
            window.on_window_should_close(cx, move |_window, cx| {
                weak.update(cx, |this, cx| this.handle_window_close(cx))
                    .unwrap_or(true)
            });
        }
        if let Some(action) = self.pending_window_action.take() {
            match action {
                WindowAction::Minimize => window.minimize_window(),
                WindowAction::Activate => window.activate_window(),
            }
        }
        let tokens = self.theme.tokens.clone();
        let avg_speed = if self.status.speed_meter.is_empty() {
            0
        } else {
            let sum: i64 = self.status.speed_meter.iter().sum();
            sum / self.status.speed_meter.len() as i64
        };
        let update_notify = if self.state.status.update_available {
            self.i18n.t("window.update_notify")
        } else {
            ""
        };
        let title = window_title_from_state(&self.state, avg_speed, update_notify);
        window.set_window_title(&title);
        self.apply_geometry(window);
        let mut root = div()
            .id("root")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .size_full()
            .flex()
            .flex_col()
            .bg(to_gpui_color(tokens.surface))
            .text_color(to_gpui_color(tokens.fg))
            .text_size(px(11.0));
        root = root
            .child(self.render_menu_bar(cx))
            .child(self.render_toolbar(cx))
            .child(self.render_tab_bar(cx));
        if self.password.secret_missing() {
            root = root.child(
                div()
                    .px_2()
                    .py(px(2.0))
                    .flex_none()
                    .bg(to_gpui_color(tokens.warning).alpha(0.16))
                    .text_color(to_gpui_color(tokens.fg))
                    .child(SharedString::from(
                        self.i18n.t("password.secret_missing").to_owned(),
                    )),
            );
        }
        if let Some(err) = &self.error_banner {
            root = root.child(
                div()
                    .px_2()
                    .py(px(2.0))
                    .flex_none()
                    .bg(to_gpui_color(tokens.error).alpha(0.12))
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(err.clone())),
            );
        }
        let view = match self.tab {
            Tab::Downloads => self.render_downloads(cx).into_any_element(),
            Tab::Linkgrabber => self.render_linkgrabber(cx).into_any_element(),
            Tab::Settings => self.render_settings(cx).into_any_element(),
            Tab::MyJd => self.render_myjd(cx).into_any_element(),
        };
        root = root.child(view).child(self.render_status_bar(cx));
        if let Some(menu) = self.render_menu_popup(cx) {
            root = root.child(menu);
        }
        if let Some(menu) = self.render_context_menu(cx) {
            root = root.child(menu);
        }
        if let Some(popover) = self.render_column_chooser(cx) {
            root = root.child(popover);
        }
        if let Some(popover) = self.render_status_overflow(cx) {
            root = root.child(popover);
        }
        if let Some(popover) = self.render_quick_filter_popover(cx) {
            root = root.child(popover);
        }
        if let Some(dialog) = self.render_about(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_comment_prompt(cx) {
            root = root.child(dialog);
        }
        if let Some(tray) = self.render_tray_menu(cx) {
            root = root.child(tray);
        }
        if let Some(bubbles) = self.render_bubbles(cx) {
            root = root.child(bubbles);
        }
        if let Some(dialog) = self.render_add_links(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_add_container(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_container_password(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_folder_chooser(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_new_package(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_merge_package(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_ask_password(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_file_exists(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_confirm_delete(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_rule_editor(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_captcha_wizard(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_close_prompt(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_close_notice(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_captcha(cx) {
            root = root.child(dialog);
        }
        if let Some(lock) = self.render_lock_screen(cx) {
            root = root.child(lock);
        }
        root
    }
}

fn sanitize_single_line(text: &str) -> String {
    text.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}

fn clipboard_monitor_step(
    armed: &mut bool,
    last: &mut Option<String>,
    active: bool,
    text: Option<&str>,
) -> Option<String> {
    if !active {
        *armed = false;
        *last = None;
        return None;
    }
    if !*armed {
        *armed = true;
        *last = text.map(str::to_owned);
        return None;
    }
    let text = text?;
    if last.as_deref() == Some(text) {
        return None;
    }
    *last = Some(text.to_owned());
    (!extract_urls(text).is_empty()).then(|| text.to_owned())
}

fn now_ms() -> i64 {
    use rd_core::Clock;
    rd_core::SystemClock.now_ms()
}

fn shortcut_key(key: &str) -> Option<crate::shortcuts::Key> {
    use crate::shortcuts::Key;
    Some(match key {
        "a" => Key::A,
        "c" => Key::C,
        "d" => Key::D,
        "f" => Key::F,
        "g" => Key::G,
        "l" => Key::L,
        "o" => Key::O,
        "r" => Key::R,
        "s" => Key::S,
        "v" => Key::V,
        "w" => Key::W,
        "x" => Key::X,
        "1" => Key::Digit1,
        "2" => Key::Digit2,
        "3" => Key::Digit3,
        "4" => Key::Digit4,
        "f2" => Key::F2,
        "delete" | "del" => Key::Delete,
        "backspace" => Key::Backspace,
        "enter" => Key::Enter,
        "escape" | "esc" => Key::Escape,
        "space" => Key::Space,
        "tab" => Key::Tab,
        "up" => Key::Up,
        "down" => Key::Down,
        "left" => Key::Left,
        "right" => Key::Right,
        "home" => Key::Home,
        "end" => Key::End,
        "pageup" | "pgup" => Key::PageUp,
        "pagedown" | "pgdn" => Key::PageDown,
        _ => return None,
    })
}

fn toolbar_icon_key(action: ToolbarAction) -> &'static str {
    match action {
        ToolbarAction::Start => icons::keys::START,
        ToolbarAction::Pause => icons::keys::PAUSE,
        ToolbarAction::Stop => icons::keys::STOP,
        ToolbarAction::StopMark => icons::keys::STOP_MARK,
        ToolbarAction::SpeedLimiter => icons::keys::SPEED,
        ToolbarAction::ClipboardMonitor => icons::keys::CLIPBOARD,
        ToolbarAction::Reconnect => icons::keys::RECONNECT,
        ToolbarAction::AutoReconnect => icons::keys::AUTO_RECONNECT,
        ToolbarAction::UpdateCheck => icons::keys::UPDATE,
        ToolbarAction::OpenDownloadFolder => icons::keys::FOLDER,
        ToolbarAction::SilentMode => icons::keys::SILENT,
        ToolbarAction::GlobalPremium => icons::keys::PREMIUM,
        ToolbarAction::AlwaysOnTop => icons::keys::PIN,
        ToolbarAction::Settings => icons::keys::SETTINGS,
    }
}

fn bottom_icon_key(action: BottomAction) -> &'static str {
    match action {
        BottomAction::AddLinks => icons::keys::ADD_LINKS,
        BottomAction::Delete => icons::keys::DELETE,
        BottomAction::QuickSettings => icons::keys::QUICK_SETTINGS,
        BottomAction::Search => icons::keys::SEARCH,
        BottomAction::Overview => icons::keys::OVERVIEW,
        BottomAction::QuickFilter => icons::keys::FILTER,
    }
}

fn linkgrabber_bottom_icon_key(action: LinkGrabberBottomAction) -> &'static str {
    match action {
        LinkGrabberBottomAction::AddLinks => icons::keys::ADD_LINKS,
        LinkGrabberBottomAction::AddContainer => icons::keys::ADD_CONTAINER,
        LinkGrabberBottomAction::PasteLinks => icons::keys::PASTE,
        LinkGrabberBottomAction::ConfirmSelection => icons::keys::CONFIRM_SELECTED,
        LinkGrabberBottomAction::ConfirmAll => icons::keys::CONFIRM_ALL,
        LinkGrabberBottomAction::AutoConfirm => icons::keys::CHECKBOX_ON,
        LinkGrabberBottomAction::AutoStart => icons::keys::START,
        LinkGrabberBottomAction::StopAutoConfirm => icons::keys::STOP,
        LinkGrabberBottomAction::LinkFilter => icons::keys::FILTER,
        LinkGrabberBottomAction::ClearList => icons::keys::CLEAR,
        LinkGrabberBottomAction::AddAtTop => icons::keys::PACKAGE_OPEN,
        LinkGrabberBottomAction::QuickSettings => icons::keys::QUICK_SETTINGS,
        LinkGrabberBottomAction::Search => icons::keys::SEARCH,
        LinkGrabberBottomAction::Overview => icons::keys::OVERVIEW,
        LinkGrabberBottomAction::Properties => icons::keys::PROPERTIES,
        LinkGrabberBottomAction::Sidebar => icons::keys::SIDEBAR,
    }
}

fn node_status_icon(proj: &TableProjection, node: NodeId) -> StatusIconModel {
    match node {
        NodeId::Link(id) => link_status_icon(proj, id),
        NodeId::Package(id) => package_status_icon(proj, id),
    }
}

fn inline_field_key(action_id: &str) -> Option<(&'static str, &'static str)> {
    Some(match action_id {
        "inline_chunks" => ("general", "MaxChunksPerFile"),
        "inline_parallel_downloads" => ("general", "MaxSimultaneDownloads"),
        "inline_parallel_downloads_per_host" => ("general", "MaxSimultaneDownloadsPerHost"),
        "inline_speed_limit" => ("general", "DownloadSpeedLimit"),
        _ => return None,
    })
}

fn cycle_enum<T: Copy + PartialEq>(all: &[T], current: T) -> T {
    let index = all.iter().position(|item| *item == current).unwrap_or(0);
    all[(index + 1) % all.len()]
}

fn lg_menu_icon(action: &LinkGrabberMenuAction) -> &'static str {
    match action {
        LinkGrabberMenuAction::AddLinks => icons::keys::ADD_LINKS,
        LinkGrabberMenuAction::Paste => icons::keys::PASTE,
        LinkGrabberMenuAction::AddContainer => icons::keys::ADD_CONTAINER,
        LinkGrabberMenuAction::ConfirmSelection => icons::keys::CONFIRM_SELECTED,
        LinkGrabberMenuAction::ConfirmAll => icons::keys::CONFIRM_ALL,
        LinkGrabberMenuAction::Delete => icons::keys::DELETE,
        LinkGrabberMenuAction::CleanupMenu | LinkGrabberMenuAction::Cleanup(_) => {
            icons::keys::CLEANUP
        }
        LinkGrabberMenuAction::Properties => icons::keys::PROPERTIES,
        LinkGrabberMenuAction::Rename => "rename",
        LinkGrabberMenuAction::UrlEditor => "edit",
        LinkGrabberMenuAction::SetDownloadFolder => icons::keys::FOLDER,
        LinkGrabberMenuAction::SetDownloadPassword => icons::keys::LOCK,
        LinkGrabberMenuAction::SetComment => icons::keys::PROPERTIES,
        _ => icons::keys::FILE,
    }
}

fn menu_action_label_key(action_id: &str) -> &'static str {
    match action_id {
        "backup_create" => "action.backup_create",
        "backup_restore" => "action.backup_restore",
        "restart" => "action.restart",
        "knowledge" => "action.online_help",
        "log_send" => "action.create_log",
        "latest_changes" => "action.changelog",
        "contribute" => "action.contribute",
        "about_app" => "action.about",
        _ => "action.about",
    }
}

fn filter_nodes(nodes: &[NodeId], filter: DeleteFilter, proj: &TableProjection) -> Vec<NodeId> {
    let snapshot = proj.snapshot();
    nodes
        .iter()
        .copied()
        .filter(|node| match node {
            NodeId::Link(id) => {
                let Some(link) = snapshot.links.get(id) else {
                    return false;
                };
                let finished = proj
                    .effective_final_state(*id)
                    .is_some_and(|state| state.is_finished());
                let failed = proj
                    .effective_final_state(*id)
                    .is_some_and(|state| state.is_failed())
                    || proj.effective_status(*id).is_error();
                match filter {
                    DeleteFilter::Disabled => !link.enabled,
                    DeleteFilter::Failed => failed,
                    DeleteFilter::Finished => finished,
                    DeleteFilter::Offline => link.availability == rd_core::Availability::Offline,
                    DeleteFilter::Missing => false,
                }
            }
            NodeId::Package(_) => false,
        })
        .collect()
}

fn column_is_numeric(column: Column) -> bool {
    matches!(
        column,
        Column::Part
            | Column::Size
            | Column::Remaining
            | Column::Duration
            | Column::Speed
            | Column::Eta
            | Column::Loaded
            | Column::Progress
            | Column::Priority
            | Column::CaptchaAttempts
            | Column::FileSize
            | Column::FileCount
            | Column::EnabledFileCount
            | Column::Index
    )
}

fn downloads_action_supported(action: DownloadsMenuAction) -> bool {
    matches!(
        action,
        DownloadsMenuAction::AddLinks
            | DownloadsMenuAction::AddContainer
            | DownloadsMenuAction::Cancel
            | DownloadsMenuAction::Rename
            | DownloadsMenuAction::OpenInBrowser
            | DownloadsMenuAction::OpenFile
            | DownloadsMenuAction::OpenDirectory
            | DownloadsMenuAction::PackageName
            | DownloadsMenuAction::SetDownloadFolder
            | DownloadsMenuAction::SetDownloadPassword
            | DownloadsMenuAction::SetComment
            | DownloadsMenuAction::SetPriority(_)
            | DownloadsMenuAction::SetChunks(_)
            | DownloadsMenuAction::MoveUp
            | DownloadsMenuAction::MoveDown
            | DownloadsMenuAction::MoveTop
            | DownloadsMenuAction::MoveBottom
            | DownloadsMenuAction::ToggleEnabled
            | DownloadsMenuAction::ForceDownload
            | DownloadsMenuAction::SetStopMark
            | DownloadsMenuAction::ClearStopMark
            | DownloadsMenuAction::DeleteSelected
            | DownloadsMenuAction::DeleteRecycle
            | DownloadsMenuAction::DeleteFiltered { .. }
            | DownloadsMenuAction::OpenProperties
            | DownloadsMenuAction::Collapse
            | DownloadsMenuAction::Expand
            | DownloadsMenuAction::Copy
    )
}

fn lg_action_supported(action: &LinkGrabberMenuAction) -> bool {
    matches!(
        action,
        LinkGrabberMenuAction::AddLinks
            | LinkGrabberMenuAction::Paste
            | LinkGrabberMenuAction::AddContainer
            | LinkGrabberMenuAction::ConfirmSelection
            | LinkGrabberMenuAction::ConfirmAll
            | LinkGrabberMenuAction::Rename
            | LinkGrabberMenuAction::SetDownloadFolder
            | LinkGrabberMenuAction::SetDownloadPassword
            | LinkGrabberMenuAction::SetComment
            | LinkGrabberMenuAction::SetPriority(_)
            | LinkGrabberMenuAction::Enabled(_)
            | LinkGrabberMenuAction::OpenInBrowser
            | LinkGrabberMenuAction::Delete
            | LinkGrabberMenuAction::Cleanup(_)
            | LinkGrabberMenuAction::Properties
    )
}

fn lg_item_supported(item: &LinkGrabberMenuItem) -> bool {
    if item.action.is_submenu() {
        !item.children.is_empty() && item.children.iter().any(lg_item_supported)
    } else {
        lg_action_supported(&item.action)
    }
}

fn settings_error_text(i18n: &I18n, err: &SettingsError) -> String {
    match err {
        SettingsError::Invalid { reason_key, .. } => i18n.t(reason_key).to_owned(),
        other => other.to_string(),
    }
}

fn step_settings_value(def: &SettingsFieldDef, current: &Value, up: bool) -> Option<Value> {
    let delta = if up { 1 } else { -1 };
    match def.kind {
        SettingsFieldKind::Bool | SettingsFieldKind::Toggle => {
            Some(Value::Bool(!current.as_bool()?))
        }
        SettingsFieldKind::Int { min, max } => {
            let value = current.as_i64()?;
            Some(Value::from((value + delta).clamp(min, max)))
        }
        SettingsFieldKind::Bytes { min, max } => {
            let value = current.as_i64()?;
            let step = 1024 * 1024;
            Some(Value::from((value + delta * step).clamp(min, max)))
        }
        SettingsFieldKind::BytesPerSec { min, max } => {
            let value = current.as_i64()?;
            let step = 1024;
            Some(Value::from((value + delta * step).clamp(min, max)))
        }
        SettingsFieldKind::Enum(options) => {
            let current = current
                .as_str()
                .filter(|value| options.contains(value))
                .unwrap_or(options.first().copied()?);
            let index = options.iter().position(|o| *o == current)?;
            let len = options.len();
            let next = if up {
                (index + 1) % len
            } else {
                (index + len - 1) % len
            };
            Some(Value::String(options[next].to_owned()))
        }
        SettingsFieldKind::String | SettingsFieldKind::Secret | SettingsFieldKind::Value => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_messages_are_actionable() {
        assert!(DISPLAY_MESSAGE.contains("rd-daemon"));
        assert!(DISPLAY_MESSAGE.contains("Ctrl-C"));
        assert!(LAUNCH_FALLBACK_MESSAGE.contains("headless"));
    }

    #[test]
    fn dense_shell_metrics_match_source() {
        assert_eq!(TAB_HEIGHT, 28.0);
        assert_eq!(TOOLBAR_BUTTON, 32.0);
        assert_eq!(TOOLBAR_ICON, 24.0);
        assert_eq!(BOTTOM_BAR_HEIGHT, 24.0);
        assert_eq!(HEADER_HEIGHT, 24.0);
        assert_eq!(STATUS_BAR_FIXED, 22.0);
        assert_eq!(crate::state::STATUS_BAR_HEIGHT, 22.0);
        assert_eq!(TOOLBAR_SEPARATOR_WIDTH, 2.0);
        assert_eq!(TOOLBAR_SEPARATOR_GAP, 10.0);
        assert_eq!(ROW_HEIGHT, 24.0);
        assert_eq!(STATUS_BAR_HEIGHT_EXPECTED, crate::state::STATUS_BAR_HEIGHT);
    }

    #[test]
    fn shortcut_mapping_covers_navigation_keys() {
        assert_eq!(shortcut_key("l"), Some(crate::shortcuts::Key::L));
        assert_eq!(shortcut_key("escape"), Some(crate::shortcuts::Key::Escape));
        assert_eq!(shortcut_key("home"), Some(crate::shortcuts::Key::Home));
        assert_eq!(shortcut_key("end"), Some(crate::shortcuts::Key::End));
        assert_eq!(shortcut_key("nope"), None);
    }

    #[test]
    fn setting_steps_clamp_and_cycle() {
        let def = field_def("general", "MaxSimultaneDownloads").expect("field");
        let next = step_settings_value(&def, &serde_json::json!(3), true).expect("next");
        assert_eq!(next, serde_json::json!(4));
        let prev = step_settings_value(&def, &serde_json::json!(3), false).expect("prev");
        assert_eq!(prev, serde_json::json!(2));
        let clamped = step_settings_value(&def, &serde_json::json!(20), true).expect("clamp");
        assert_eq!(clamped, serde_json::json!(20));
        let enum_def = field_def("general", "IfFileExistsAction").expect("enum field");
        let next = step_settings_value(&enum_def, &serde_json::json!("ASK_FOR_EACH_FILE"), true)
            .expect("enum next");
        assert_eq!(next, serde_json::json!("OVERWRITE_FILE"));
        let bool_def = field_def("gui", "silent_mode").expect("bool field");
        let next = step_settings_value(&bool_def, &serde_json::json!(false), true).expect("bool");
        assert_eq!(next, serde_json::json!(true));
        assert_eq!(
            step_settings_value(&bool_def, &serde_json::json!(false), false),
            Some(serde_json::json!(true))
        );
    }

    #[test]
    fn password_hash_verifies_without_plaintext_storage() {
        let hash = password_hash("s3cret");
        assert!(hash.starts_with("argon2id$"));
        assert!(!hash.contains("s3cret"));
        assert!(verify_password("s3cret", &hash));
        assert!(!verify_password("wrong", &hash));
        assert_ne!(hash, password_hash("s3cret"), "salt must be random");
        assert!(!verify_password("s3cret", "argon2id$bad$bad"));
        assert!(!verify_password("s3cret", "plaintext"));
    }

    #[test]
    fn legacy_sha256_hash_still_verifies() {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"s3cret");
        let stored = format!("sha256:{}", hex::encode(hasher.finalize()));
        assert!(verify_password("s3cret", &stored));
        assert!(!verify_password("nope", &stored));
    }

    #[test]
    fn password_setting_hashes_raw_input_once() {
        let stored = prepare_config_value(
            "gui",
            "password_protection_hash",
            Value::String("s3cret".into()),
        );
        let stored_text = stored.as_str().expect("string");
        assert!(stored_text.starts_with("argon2id$"));
        assert!(!stored_text.contains("s3cret"));
        assert!(verify_password("s3cret", stored_text));
        assert_eq!(
            prepare_config_value(
                "gui",
                "password_protection_hash",
                Value::String(stored_text.into()),
            ),
            stored,
            "already-hashed values stay unchanged"
        );
        assert_eq!(
            prepare_config_value(
                "gui",
                "password_protection_hash",
                Value::String(String::new()),
            ),
            Value::String(String::new())
        );
        assert_eq!(
            prepare_config_value("gui", "theme", Value::String("dark".into())),
            Value::String("dark".into())
        );
    }

    #[test]
    fn unsupported_menu_actions_and_numeric_columns_are_classified() {
        assert!(column_is_numeric(Column::Size));
        assert!(column_is_numeric(Column::Speed));
        assert!(column_is_numeric(Column::Eta));
        assert!(column_is_numeric(Column::Progress));
        assert!(!column_is_numeric(Column::File));
        assert!(!column_is_numeric(Column::Hoster));
        assert!(downloads_action_supported(DownloadsMenuAction::SetChunks(
            4
        )));
        assert!(downloads_action_supported(DownloadsMenuAction::SetComment));
        assert!(downloads_action_supported(DownloadsMenuAction::Cancel));
        for action in [
            DownloadsMenuAction::CheckStatus,
            DownloadsMenuAction::UrlEditor,
            DownloadsMenuAction::Skip,
            DownloadsMenuAction::Resume,
            DownloadsMenuAction::Reset,
            DownloadsMenuAction::SplitPackagesByHost,
            DownloadsMenuAction::MergeSameNamedPackages,
            DownloadsMenuAction::RunChecksum,
            DownloadsMenuAction::ConfirmHashValues,
            DownloadsMenuAction::CreateDlc,
            DownloadsMenuAction::MarkFinished,
            DownloadsMenuAction::MarkExistingAsFinished,
            DownloadsMenuAction::MenuEditor,
            DownloadsMenuAction::MergeToPackage,
        ] {
            assert!(!downloads_action_supported(action), "{action:?}");
        }
        for action in [
            LinkGrabberMenuAction::UrlEditor,
            LinkGrabberMenuAction::Chunks,
            LinkGrabberMenuAction::Sort,
            LinkGrabberMenuAction::CheckStatus,
            LinkGrabberMenuAction::CreateDlc,
            LinkGrabberMenuAction::MergeToPackage,
            LinkGrabberMenuAction::SplitPackagesByHost,
            LinkGrabberMenuAction::MergeSameNamedPackages,
            LinkGrabberMenuAction::Editor,
        ] {
            assert!(!lg_action_supported(&action), "{action:?}");
        }
        assert!(lg_action_supported(&LinkGrabberMenuAction::SetComment));
    }

    #[test]
    fn icon_mappings_and_inline_fields_resolve() {
        for action in [
            ToolbarAction::Start,
            ToolbarAction::Pause,
            ToolbarAction::Stop,
            ToolbarAction::StopMark,
            ToolbarAction::SpeedLimiter,
            ToolbarAction::ClipboardMonitor,
            ToolbarAction::Reconnect,
            ToolbarAction::AutoReconnect,
            ToolbarAction::UpdateCheck,
            ToolbarAction::OpenDownloadFolder,
            ToolbarAction::SilentMode,
            ToolbarAction::GlobalPremium,
            ToolbarAction::AlwaysOnTop,
            ToolbarAction::Settings,
        ] {
            assert!(!toolbar_icon_key(action).is_empty());
        }
        assert!(inline_field_key("inline_chunks").is_some());
        assert!(inline_field_key("inline_speed_limit").is_some());
        assert!(inline_field_key("missing").is_none());
        let conditions = RuleConditionField::ALL;
        assert_eq!(
            cycle_enum(&conditions, RuleConditionField::FileName),
            RuleConditionField::PackageName
        );
    }

    #[test]
    fn every_rendered_extra_key_resolves_without_echo() {
        let i18n = i18n_keys::i18n();
        for key in [
            "action.analyse_links",
            "action.myjdownloader",
            "action.online_help",
            "action.create_log",
            "action.find_updates",
            "action.contribute",
            "action.about",
            "menu.tools",
            "menu.help",
            "dialog.close.title",
            "password.title",
            "settings.advanced.matches",
            "rule.condition_field.filename",
        ] {
            assert_ne!(i18n.t(key), key, "missing translation for {key}");
        }
    }

    #[test]
    fn clipboard_monitor_primes_then_reports_changed_links() {
        let mut armed = false;
        let mut last = None;
        assert_eq!(
            clipboard_monitor_step(&mut armed, &mut last, true, Some("https://a.example/x")),
            None
        );
        assert!(armed);
        assert_eq!(last.as_deref(), Some("https://a.example/x"));
        assert_eq!(
            clipboard_monitor_step(&mut armed, &mut last, true, Some("https://a.example/x")),
            None
        );
        assert_eq!(
            clipboard_monitor_step(&mut armed, &mut last, true, Some("plain text")),
            None
        );
        assert_eq!(last.as_deref(), Some("plain text"));
        assert_eq!(
            clipboard_monitor_step(&mut armed, &mut last, true, Some("https://b.example/y")),
            Some("https://b.example/y".to_owned())
        );
        assert_eq!(
            clipboard_monitor_step(&mut armed, &mut last, false, Some("https://c.example/z")),
            None
        );
        assert!(!armed);
        assert_eq!(last, None);
        assert_eq!(
            clipboard_monitor_step(&mut armed, &mut last, true, Some("https://c.example/z")),
            None
        );
        assert_eq!(
            clipboard_monitor_step(&mut armed, &mut last, true, Some("https://d.example/w")),
            Some("https://d.example/w".to_owned())
        );
    }

    #[test]
    fn sanitize_single_line_flattens_line_breaks() {
        assert_eq!(sanitize_single_line("a\nb\r\nc"), "a b  c");
    }
}
