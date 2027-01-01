//! GPUI 0.3 desktop shell (feature `gpui-ui`).
//!
//! `MainWindow` is the real GPUI entity: tab bar, toolbar, virtualized
//! table via `uniform_list`, 22 px status bar, bottom action bars, Add Links
//! dialog overlay, captcha dialog overlay, confirm-delete dialog, context menu
//! and keyboard shortcut dispatch through `on_key_down`.
//!
//! [`run_desktop`] parses the shared `rd-host` CLI, acquires the single-instance
//! guard, starts the host runtime and opens the main window over
//! [`crate::host_backend::HostBackend`]. Without a display server (or with
//! `--headless`) it runs the host headless until Ctrl-C so CLI/forwarded
//! commands keep working.

use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use gpui::{
    div, prelude::*, px, rgba, size, uniform_list, Context, Div, ElementId, FocusHandle,
    KeyDownEvent, MouseButton, MouseDownEvent, Render, SharedString, Stateful, TitlebarOptions,
    UniformListScrollHandle, Window, WindowBounds, WindowOptions,
};
use rd_core::units::{format_bytes, format_speed};
use rd_core::Priority;
use rd_host::cli::apply_config;
use rd_i18n::I18n;

use crate::bridge::{AppBackend, InMemoryBackend, UiBridge, UiCommand};
use crate::i18n_keys;
use crate::search::{PopupDirection, SearchField, SearchKey, SearchOutcome};
use crate::shortcuts::{
    dispatch_action, FocusTarget, Key as ShortcutKey, KeyChord, LocalAction, Modifiers,
    ShortcutAction, ShortcutTable,
};
use crate::state::{AppState, Tab, ROW_HEIGHT};
use crate::table::{Column, NodeId, SelectMode, TableProjection};
use crate::theme::UiTheme;
use crate::views::dialogs::{
    captcha_dialog_from_state, AddLinksDialog, CaptchaDialog, CaptchaDialogKind,
    ConfirmDeleteDialog, CAPTCHA_DEFAULT_ACTION,
};
use crate::views::downloads::{
    downloads_bottom_bar, downloads_empty_state, format_cell, quick_filter_presets,
    status_preset_filter, BottomAction, ColumnState, DownloadsEmptyState, StatusBarModel,
    ToolbarAction, ToolbarModel, DOWNLOAD_COLUMNS,
};
use crate::views::linkgrabber::{
    crawling_text, derive_quick_filters, linkgrabber_empty_state, toggle_quick_filter_value,
    LinkGrabberActions, LinkGrabberBottomAction, LinkGrabberEmptyState, QuickFilterGroup,
    LINKGRABBER_COLUMNS,
};
use crate::views::myjd::{MyJdConnectForm, MyJdViewModel};
use crate::views::settings::GeneralSettingsModel;
use crate::views::settings::{general_field, SETTINGS_SECTIONS};

const DISPLAY_MESSAGE: &str =
    "rdownloader: no display server found (DISPLAY/WAYLAND_DISPLAY unset); running headless until Ctrl-C so CLI add-links still work; use rd-daemon for a dedicated headless host";
const LAUNCH_FALLBACK_MESSAGE: &str =
    "rdownloader: GPUI window could not be opened; keeping the host running headless until Ctrl-C";

/// Entry point for the `gpui-ui` binary (no arguments parameter; uses `std::env::args`).
///
/// Returns the process exit code. Never panics when no display or platform
/// backend is available: it falls back to a headless host.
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
///
/// `home` provides a default home when `--home` is absent from the command
/// line. `headless` forces the headless host even when a display is available;
/// `--headless` on the command line has the same effect.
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
    let mode = if use_headless {
        rd_host::HostMode::Headless
    } else {
        rd_host::HostMode::Desktop
    };
    let host = match runtime.block_on(
        rd_host::RuntimeBuilder::new()
            .home(&home_path)
            .mode(mode)
            .build(),
    ) {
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
            gpui_platform::application().run(|cx: &mut gpui::App| {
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
                                .update(cx, |view, _window, cx| view.refresh(cx))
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
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(gpui::Bounds::centered(
                None,
                size(px(1024.0), px(700.0)),
                cx,
            ))),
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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum InputTarget {
    #[default]
    None,
    AddLinksText,
    AddLinksDestination,
    AddLinksPackage,
    AddLinksComment,
    SearchDownloads,
    SearchLinkgrabber,
    MyJdEmail,
    MyJdPassword,
    MyJdDevice,
    CaptchaAnswer,
}

#[derive(Clone, Copy, Debug)]
struct ContextMenuState {
    node: NodeId,
}

struct RowRenderSpec<'a> {
    projection: &'a TableProjection,
    columns: &'a ColumnState,
    defs: &'a [crate::views::downloads::ColumnDef],
    node: NodeId,
    ix: usize,
    selected: bool,
    linkgrabber: bool,
}

/// Main window view entity.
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
    add_links: AddLinksDialog,
    add_links_error: Option<&'static str>,
    myjd_draft: MyJdConnectForm,
    captcha: Option<CaptchaDialog>,
    confirm_delete: Option<ConfirmDeleteDialog>,
    context_menu: Option<ContextMenuState>,
    input_target: InputTarget,
    focus: FocusHandle,
    downloads_scroll: UniformListScrollHandle,
    linkgrabber_scroll: UniformListScrollHandle,
    selected_section: usize,
    show_overview: bool,
    show_sidebar: bool,
    error_banner: Option<String>,
}

impl MainWindow {
    fn new(backend: Arc<dyn AppBackend>, cx: &mut Context<Self>) -> Self {
        let bridge = UiBridge::new(backend);
        let state = bridge.snapshot();
        let i18n = i18n_keys::i18n();
        let theme = UiTheme::from_state(&state);
        let downloads = TableProjection::build(Arc::new(
            crate::table::TableSnapshot::from_downloads(&state),
        ));
        let linkgrabber = TableProjection::build(Arc::new(
            crate::table::TableSnapshot::from_linkgrabber(&state),
        ));
        let toolbar = ToolbarModel::derive(&state);
        let status = StatusBarModel::derive(&state);
        let myjd_draft = MyJdConnectForm::new(String::new());
        let mut downloads_search = SearchField::new(PopupDirection::Up);
        downloads_search.set_history_capacity(25);
        let mut linkgrabber_search = SearchField::new(PopupDirection::Up);
        linkgrabber_search.set_history_capacity(25);
        let captcha = captcha_dialog_from_state(&state, now_ms());
        Self {
            bridge,
            state,
            theme,
            i18n,
            tab: Tab::Downloads,
            shortcuts: ShortcutTable::host_default(),
            downloads,
            linkgrabber,
            downloads_columns: ColumnState::default_for(DOWNLOAD_COLUMNS),
            linkgrabber_columns: ColumnState::default_for(LINKGRABBER_COLUMNS),
            toolbar,
            status,
            downloads_search,
            linkgrabber_search,
            add_links: AddLinksDialog::new(),
            add_links_error: None,
            myjd_draft,
            captcha,
            confirm_delete: None,
            context_menu: None,
            input_target: InputTarget::None,
            focus: cx.focus_handle(),
            downloads_scroll: UniformListScrollHandle::new(),
            linkgrabber_scroll: UniformListScrollHandle::new(),
            selected_section: 0,
            show_overview: false,
            show_sidebar: true,
            error_banner: None,
        }
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        if let Some(state) = self.bridge.sync_snapshot() {
            self.state = state.clone();
            self.theme = UiTheme::from_state(&state);
            self.toolbar = ToolbarModel::derive(&state);
            self.status.tick(&state, now_ms());
            let downloads_snapshot = Arc::new(crate::table::TableSnapshot::from_downloads(&state));
            self.downloads.apply_structural(downloads_snapshot);
            let lg_snapshot = Arc::new(crate::table::TableSnapshot::from_linkgrabber(&state));
            self.linkgrabber.apply_structural(lg_snapshot);
            if self.captcha.is_none() {
                self.captcha = captcha_dialog_from_state(&state, now_ms());
            }
            cx.notify();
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

    fn set_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        self.tab = tab;
        self.context_menu = None;
        self.input_target = InputTarget::None;
        cx.notify();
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
        self.add_links_error = None;
        self.input_target = InputTarget::AddLinksText;
        cx.notify();
    }

    fn submit_add_links(&mut self, cx: &mut Context<Self>) {
        match self.add_links.command() {
            Ok(command) => {
                self.add_links.close();
                self.add_links_error = None;
                self.input_target = InputTarget::None;
                self.send(command, cx);
            }
            Err(errors) => {
                self.add_links_error = errors.first().copied();
                cx.notify();
            }
        }
    }

    fn selection_nodes(&self, linkgrabber: bool) -> Vec<NodeId> {
        let proj = if linkgrabber {
            &self.linkgrabber
        } else {
            &self.downloads
        };
        proj.selection().to_vec()
    }

    fn dispatch_local(&mut self, local: LocalAction, cx: &mut Context<Self>) {
        match local {
            LocalAction::OpenAddLinksDialog => self.open_add_links(cx),
            LocalAction::OpenAddContainerDialog => {
                self.error_banner = None;
            }
            LocalAction::FocusSearch => {
                self.input_target = match self.tab {
                    Tab::Linkgrabber => InputTarget::SearchLinkgrabber,
                    _ => InputTarget::SearchDownloads,
                };
                cx.notify();
            }
            LocalAction::ClosePopupOrClearSearch => {
                if self.context_menu.take().is_some()
                    || self.add_links.open
                    || self.confirm_delete.take().is_some()
                {
                    if self.add_links.open {
                        self.add_links.close();
                        self.add_links_error = None;
                        self.input_target = InputTarget::None;
                    }
                    cx.notify();
                    return;
                }
                match self.input_target {
                    InputTarget::SearchDownloads => {
                        let query = self.downloads_search.clear(now_ms());
                        let _ = self.downloads.set_search(query);
                        let _ = self.downloads_search.due_query(now_ms());
                        cx.notify();
                    }
                    InputTarget::SearchLinkgrabber => {
                        let query = self.linkgrabber_search.clear(now_ms());
                        let _ = self.linkgrabber.set_search(query);
                        cx.notify();
                    }
                    _ => {
                        self.input_target = InputTarget::None;
                        cx.notify();
                    }
                }
            }
            LocalAction::SwitchTab(tab) => self.set_tab(tab, cx),
            LocalAction::CloseWindow => cx.quit(),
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
            LocalAction::CopySelection | LocalAction::CutSelection => {
                let urls: Vec<String> = self
                    .selection_nodes(self.tab == Tab::Linkgrabber)
                    .into_iter()
                    .filter_map(|node| match node {
                        NodeId::Link(id) => self
                            .downloads
                            .snapshot()
                            .links
                            .get(&id)
                            .map(|l| l.url.to_string()),
                        NodeId::Package(_) => None,
                    })
                    .collect();
                if !urls.is_empty() {
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(urls.join("\n")));
                }
                cx.notify();
            }
            LocalAction::AcceptDefault => {
                if self.add_links.open {
                    self.submit_add_links(cx);
                } else if let Some(dialog) = self.captcha.as_mut() {
                    let command = dialog.action_command(CAPTCHA_DEFAULT_ACTION);
                    self.send(command, cx);
                }
            }
            LocalAction::ToggleEnabled => {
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
            LocalAction::BeginRename | LocalAction::ResetWindowGeometry => {
                cx.notify();
            }
        }
    }

    fn all_selected_enabled(&self, nodes: &[NodeId]) -> bool {
        let snapshot = self.downloads.snapshot();
        nodes.iter().all(|node| match node {
            NodeId::Link(id) => snapshot.links.get(id).is_some_and(|l| l.enabled),
            NodeId::Package(id) => snapshot.package(*id).map(|p| p.enabled).unwrap_or(false),
        })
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
        self.input_target = InputTarget::None;
        self.context_menu = None;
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
        cx.notify();
    }

    fn open_context_menu(&mut self, linkgrabber: bool, node: NodeId, cx: &mut Context<Self>) {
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
        self.context_menu = Some(ContextMenuState { node });
        cx.notify();
    }

    fn on_toolbar(&mut self, action: ToolbarAction, cx: &mut Context<Self>) {
        match action {
            ToolbarAction::Start => self.send(UiCommand::StartDownloads, cx),
            ToolbarAction::Pause => self.send(UiCommand::PauseDownloads, cx),
            ToolbarAction::Stop => self.send(UiCommand::StopDownloads, cx),
            ToolbarAction::StopMark => {
                let nodes = self.selection_nodes(false);
                if !nodes.is_empty() {
                    self.send(UiCommand::SetStopMark(nodes), cx);
                }
            }
            ToolbarAction::SpeedLimiter => {
                let active = self.toolbar.speed_limiter.active;
                self.send(
                    UiCommand::SetConfig {
                        namespace: "general".into(),
                        key: "SpeedLimiterEnabled".into(),
                        value: serde_json::Value::from(!active),
                    },
                    cx,
                );
            }
            ToolbarAction::ClipboardMonitor => {
                let active = self.toolbar.clipboard_monitor.active;
                self.send(
                    UiCommand::SetConfig {
                        namespace: "gui".into(),
                        key: "clipboard_monitor_enabled".into(),
                        value: serde_json::Value::from(!active),
                    },
                    cx,
                );
            }
            ToolbarAction::Reconnect => self.send(UiCommand::Reconnect, cx),
            ToolbarAction::AutoReconnect => {
                let active = self.toolbar.auto_reconnect.active;
                self.send(
                    UiCommand::SetConfig {
                        namespace: "reconnect".into(),
                        key: "auto_reconnect".into(),
                        value: serde_json::Value::from(!active),
                    },
                    cx,
                );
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
                self.send(
                    UiCommand::SetConfig {
                        namespace: "gui".into(),
                        key: "silent_mode".into(),
                        value: serde_json::Value::from(!active),
                    },
                    cx,
                );
            }
            ToolbarAction::GlobalPremium => {
                let active = self.toolbar.global_premium.active;
                self.send(
                    UiCommand::SetConfig {
                        namespace: "accounts".into(),
                        key: "use_available_accounts".into(),
                        value: serde_json::Value::from(!active),
                    },
                    cx,
                );
            }
            ToolbarAction::AlwaysOnTop => {
                let active = self.toolbar.always_on_top.active;
                self.send(
                    UiCommand::SetConfig {
                        namespace: "gui".into(),
                        key: "always_on_top".into(),
                        value: serde_json::Value::from(!active),
                    },
                    cx,
                );
            }
            ToolbarAction::Settings => {
                self.selected_section = 0;
                self.set_tab(Tab::Settings, cx);
            }
        }
    }

    fn on_downloads_bottom(&mut self, action: BottomAction, cx: &mut Context<Self>) {
        match action {
            BottomAction::AddLinks => self.open_add_links(cx),
            BottomAction::Delete => {
                let nodes = self.selection_nodes(false);
                if nodes.is_empty() {
                    return;
                }
                self.confirm_delete = Some(ConfirmDeleteDialog::new(
                    nodes.len(),
                    0,
                    self.state.trash_available,
                ));
                cx.notify();
            }
            BottomAction::QuickSettings => {
                self.selected_section = 0;
                self.set_tab(Tab::Settings, cx);
            }
            BottomAction::Search => {
                self.input_target = InputTarget::SearchDownloads;
                cx.notify();
            }
            BottomAction::Overview => {
                self.show_overview = !self.show_overview;
                cx.notify();
            }
            BottomAction::QuickFilter => {
                let presets = quick_filter_presets();
                let current = self.downloads.quick_filter().status;
                let index = presets
                    .iter()
                    .position(|(preset, _)| *preset == current)
                    .unwrap_or(0);
                let next = presets[(index + 1) % presets.len()].0;
                self.downloads.set_quick_filter(status_preset_filter(next));
                cx.notify();
            }
        }
    }

    fn apply_downloads_search(&mut self, cx: &mut Context<Self>) {
        let query = self
            .downloads_search
            .due_query(now_ms() + self.downloads_search.debounce_ms())
            .or_else(|| Some(self.downloads_search.query()));
        if let Some(query) = query {
            if let Err(err) = self.downloads.set_search(query) {
                self.error_banner = Some(err.to_string());
            }
        }
        cx.notify();
    }

    fn apply_linkgrabber_search(&mut self, cx: &mut Context<Self>) {
        let query = self
            .linkgrabber_search
            .due_query(now_ms() + self.linkgrabber_search.debounce_ms())
            .or_else(|| Some(self.linkgrabber_search.query()));
        if let Some(query) = query {
            if let Err(err) = self.linkgrabber.set_search(query) {
                self.error_banner = Some(err.to_string());
            }
        }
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

        // Text input targets consume typing and stay inert for shortcuts.
        if self.input_target != InputTarget::None
            && self.handle_input_key(key, text.as_deref(), chord_mods.ctrl, cx)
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

        // Fallback navigation keys on tables when no input is focused.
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

    fn handle_input_key(
        &mut self,
        key: &str,
        text: Option<&str>,
        ctrl: bool,
        cx: &mut Context<Self>,
    ) -> bool {
        let now = now_ms();
        if self.input_target == InputTarget::SearchDownloads {
            let outcome = match key {
                "up" => Some(self.downloads_search.handle_key(SearchKey::Up, now)),
                "down" => Some(self.downloads_search.handle_key(SearchKey::Down, now)),
                "enter" => Some(self.downloads_search.handle_key(SearchKey::Enter, now)),
                "escape" => Some(self.downloads_search.handle_key(SearchKey::Escape, now)),
                "delete" => Some(self.downloads_search.handle_key(SearchKey::Delete, now)),
                "backspace" => {
                    self.downloads_search.delete_back(now);
                    Some(SearchOutcome::TextChanged)
                }
                _ => {
                    if !ctrl {
                        if let Some(text) = text {
                            let next = format!("{}{}", self.downloads_search.text(), text);
                            self.downloads_search.set_text(next, now);
                            Some(SearchOutcome::TextChanged)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            };
            match outcome {
                Some(SearchOutcome::Cleared(query)) | Some(SearchOutcome::QueryApplied(query)) => {
                    let _ = self.downloads.set_search(query);
                }
                Some(SearchOutcome::TextChanged) => {
                    self.apply_downloads_search(cx);
                    return true;
                }
                Some(SearchOutcome::PopupClosed) if self.downloads_search.text().is_empty() => {
                    self.input_target = InputTarget::None;
                }
                _ => {}
            }
            cx.notify();
            return true;
        }
        if self.input_target == InputTarget::SearchLinkgrabber {
            let outcome = match key {
                "up" => Some(self.linkgrabber_search.handle_key(SearchKey::Up, now)),
                "down" => Some(self.linkgrabber_search.handle_key(SearchKey::Down, now)),
                "enter" => Some(self.linkgrabber_search.handle_key(SearchKey::Enter, now)),
                "escape" => Some(self.linkgrabber_search.handle_key(SearchKey::Escape, now)),
                "delete" => Some(self.linkgrabber_search.handle_key(SearchKey::Delete, now)),
                "backspace" => {
                    self.linkgrabber_search.delete_back(now);
                    Some(SearchOutcome::TextChanged)
                }
                _ => {
                    if !ctrl {
                        if let Some(text) = text {
                            let next = format!("{}{}", self.linkgrabber_search.text(), text);
                            self.linkgrabber_search.set_text(next, now);
                            Some(SearchOutcome::TextChanged)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            };
            match outcome {
                Some(SearchOutcome::Cleared(query)) | Some(SearchOutcome::QueryApplied(query)) => {
                    let _ = self.linkgrabber.set_search(query);
                }
                Some(SearchOutcome::TextChanged) => {
                    self.apply_linkgrabber_search(cx);
                    return true;
                }
                _ => {}
            }
            cx.notify();
            return true;
        }
        if key == "escape" {
            match self.input_target {
                InputTarget::AddLinksText
                | InputTarget::AddLinksDestination
                | InputTarget::AddLinksPackage
                | InputTarget::AddLinksComment => {
                    if self.add_links.open {
                        self.add_links.close();
                        self.add_links_error = None;
                    }
                }
                InputTarget::CaptchaAnswer => {
                    if let Some(dialog) = self.captcha.as_mut() {
                        if dialog.kind == CaptchaDialogKind::Image {
                            dialog.answer.clear();
                        }
                    }
                }
                _ => {}
            }
            self.input_target = InputTarget::None;
            cx.notify();
            return true;
        }
        if key == "enter" {
            match self.input_target {
                InputTarget::AddLinksText
                | InputTarget::AddLinksDestination
                | InputTarget::AddLinksPackage
                | InputTarget::AddLinksComment => self.submit_add_links(cx),
                InputTarget::CaptchaAnswer => self.submit_captcha(cx),
                InputTarget::MyJdEmail | InputTarget::MyJdPassword | InputTarget::MyJdDevice => {
                    self.submit_myjd(cx)
                }
                _ => {}
            }
            return true;
        }
        if key == "backspace" {
            let target: Option<&mut String> = match self.input_target {
                InputTarget::AddLinksText => Some(&mut self.add_links.text),
                InputTarget::AddLinksDestination => Some(&mut self.add_links.destination),
                InputTarget::AddLinksPackage => Some(&mut self.add_links.package_name),
                InputTarget::AddLinksComment => Some(&mut self.add_links.comment),
                InputTarget::MyJdEmail => Some(&mut self.myjd_draft.email),
                InputTarget::MyJdPassword => Some(&mut self.myjd_draft.password),
                InputTarget::MyJdDevice => Some(&mut self.myjd_draft.device_name),
                InputTarget::CaptchaAnswer => {
                    self.captcha.as_mut().map(|dialog| &mut dialog.answer)
                }
                _ => None,
            };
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
        match self.input_target {
            InputTarget::AddLinksText => self.add_links.text.push_str(text),
            InputTarget::AddLinksDestination => self.add_links.destination.push_str(text),
            InputTarget::AddLinksPackage => self.add_links.package_name.push_str(text),
            InputTarget::AddLinksComment => self.add_links.comment.push_str(text),
            InputTarget::MyJdEmail => self.myjd_draft.email.push_str(text),
            InputTarget::MyJdPassword => self.myjd_draft.password.push_str(text),
            InputTarget::MyJdDevice => self.myjd_draft.device_name.push_str(text),
            InputTarget::CaptchaAnswer => {
                if let Some(dialog) = self.captcha.as_mut() {
                    dialog.answer.push_str(text);
                }
            }
            _ => {}
        }
        cx.notify();
        true
    }

    fn submit_myjd(&mut self, cx: &mut Context<Self>) {
        let form = self.myjd_draft.clone();
        let vm = MyJdViewModel::from_state(&self.state, form);
        match vm.connect() {
            Ok(command) => self.send(command, cx),
            Err(fields) => {
                self.error_banner = Some(
                    fields
                        .iter()
                        .map(|f| self.i18n.t(f.error_key()).to_owned())
                        .collect::<Vec<_>>()
                        .join(" "),
                );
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
        if self.add_links.open {
            match action {
                ShortcutAction::Enter => {
                    self.submit_add_links(cx);
                    return;
                }
                ShortcutAction::Escape => {
                    self.add_links.close();
                    self.add_links_error = None;
                    self.input_target = InputTarget::None;
                    cx.notify();
                    return;
                }
                _ => {}
            }
        }
        let linkgrabber_tab = self.tab == Tab::Linkgrabber;
        let selection = self.selection_nodes(linkgrabber_tab);
        let ctx = crate::shortcuts::DispatchContext {
            tab: self.tab,
            selection_all_enabled: self.all_selected_enabled(&selection),
            selection,
            clipboard_text: cx.read_from_clipboard().and_then(|item| item.text()),
        };
        let output = dispatch_action(action, &ctx);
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
            InputTarget::None => {
                if let Some(dialog) = &self.captcha {
                    match dialog.kind {
                        CaptchaDialogKind::Image => FocusTarget::CaptchaImage,
                        CaptchaDialogKind::MultiClick => FocusTarget::CaptchaMultiClick,
                    }
                } else if self.add_links.open {
                    FocusTarget::TextInput
                } else if self.tab == Tab::Downloads || self.tab == Tab::Linkgrabber {
                    FocusTarget::Table
                } else {
                    FocusTarget::None
                }
            }
            _ => FocusTarget::TextInput,
        }
    }

    fn render_tab_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(32.0))
            .border_b_1()
            .border_color(to_gpui_color(tokens.border))
            .bg(to_gpui_color(tokens.surface));
        for tab in Tab::ALL {
            let active = self.tab == tab;
            row = row.child(
                div()
                    .id(("tab", tab.index()))
                    .px_3()
                    .h_full()
                    .flex()
                    .items_center()
                    .text_color(if active {
                        to_gpui_color(tokens.accent)
                    } else {
                        to_gpui_color(tokens.fg)
                    })
                    .when(active, |this| {
                        this.border_b_2().border_color(to_gpui_color(tokens.accent))
                    })
                    .hover(|this| this.bg(to_gpui_color(tokens.border).alpha(0.15)))
                    .on_click(cx.listener(move |this, _, _, cx| this.set_tab(tab, cx)))
                    .child(SharedString::from(self.i18n.t(tab.label_key()).to_owned())),
            );
        }
        row
    }

    fn action_button(
        theme: &UiTheme,
        id: ElementId,
        label: SharedString,
        enabled: bool,
        active: Option<bool>,
    ) -> Stateful<Div> {
        let tokens = &theme.tokens;
        div()
            .id(id)
            .px_2()
            .py_1()
            .rounded_sm()
            .border_1()
            .border_color(to_gpui_color(if active == Some(true) {
                tokens.accent
            } else {
                tokens.border
            }))
            .bg(to_gpui_color(if active == Some(true) {
                tokens.row_highlight
            } else {
                tokens.surface
            }))
            .text_color(if enabled {
                to_gpui_color(tokens.fg)
            } else {
                to_gpui_color(tokens.muted)
            })
            .when(enabled, |this| {
                this.hover(|this| this.bg(to_gpui_color(tokens.border).alpha(0.2)))
            })
            .child(label)
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_2()
            .h(px(36.0))
            .border_b_1()
            .border_color(to_gpui_color(tokens.border))
            .bg(to_gpui_color(tokens.surface));
        for item in self.toolbar.items() {
            let action = item.action;
            let label = SharedString::from(self.i18n.t(item.label_key).to_owned());
            let enabled = item.state.enabled;
            let button = Self::action_button(
                &self.theme,
                ("toolbar", action as usize).into(),
                label,
                enabled,
                item.active,
            );
            row = row.child(if enabled {
                button
                    .on_click(cx.listener(move |this, _, _, cx| this.on_toolbar(action, cx)))
                    .into_any_element()
            } else {
                button.into_any_element()
            });
        }
        row
    }

    fn render_status_bar(&self) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let (visible, overflow) = self.status.layout_indicators(&self.i18n, 1000.0);
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .px_2()
            .h(px(StatusBarModel::HEIGHT_PX))
            .border_t_1()
            .border_color(to_gpui_color(tokens.border))
            .bg(to_gpui_color(tokens.surface))
            .text_color(to_gpui_color(tokens.muted))
            .text_xs();
        for indicator in visible {
            row = row.child(SharedString::from(indicator.text));
        }
        if overflow > 0 {
            row = row.child(SharedString::from(format!("+{overflow}")));
        }
        row
    }

    fn render_header(
        &self,
        defs: &[crate::views::downloads::ColumnDef],
        columns: &ColumnState,
    ) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(24.0))
            .px_2()
            .border_b_1()
            .border_color(to_gpui_color(tokens.border))
            .bg(to_gpui_color(tokens.row_alternate))
            .text_color(to_gpui_color(tokens.muted))
            .text_xs();
        for column in columns.visible_columns() {
            let width = columns.width(column, defs);
            row = row.child(
                div()
                    .w(px(width))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(SharedString::from(
                        self.i18n.t(column.label_key()).to_owned(),
                    )),
            );
        }
        row
    }

    fn render_cell_row(&self, spec: RowRenderSpec<'_>, cx: &mut Context<Self>) -> Stateful<Div> {
        let RowRenderSpec {
            projection,
            columns,
            defs,
            node,
            ix,
            selected,
            linkgrabber,
        } = spec;
        let tokens = &self.theme.tokens;
        let is_package = matches!(node, NodeId::Package(_));
        let bg = if selected {
            to_gpui_color(tokens.row_highlight)
        } else if ix % 2 == 1 {
            to_gpui_color(tokens.row_alternate)
        } else {
            to_gpui_color(tokens.surface)
        };
        let visible_columns = columns.visible_columns();
        let mut cells = Vec::with_capacity(visible_columns.len());
        for (ci, column) in visible_columns.iter().enumerate() {
            let width = columns.width(*column, defs);
            let mut text = format_cell(projection, node, *column, &self.i18n);
            if ci == 0 {
                let prefix = if is_package {
                    let expanded = match node {
                        NodeId::Package(pkg) => projection.is_expanded(pkg),
                        NodeId::Link(_) => false,
                    };
                    if expanded {
                        "v "
                    } else {
                        "> "
                    }
                } else {
                    "  "
                };
                text = format!("{prefix}{text}");
            }
            cells.push(
                div()
                    .w(px(width))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .truncate()
                    .px(px(2.0))
                    .when(is_package && *column == Column::File, |this| {
                        this.text_color(to_gpui_color(tokens.fg))
                    })
                    .child(SharedString::from(text)),
            );
        }
        div()
            .id(("row", ix))
            .h(px(ROW_HEIGHT))
            .flex()
            .flex_row()
            .items_center()
            .bg(bg)
            .text_color(to_gpui_color(tokens.fg))
            .text_xs()
            .hover(|this| this.bg(to_gpui_color(tokens.border).alpha(0.2)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event, _, cx| {
                    this.on_row_click(linkgrabber, node, event, cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, _, _, cx| {
                    this.open_context_menu(linkgrabber, node, cx);
                }),
            )
            .children(cells)
    }

    fn render_downloads(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let empty = downloads_empty_state(&self.state, self.downloads.visible_len());
        let mut view = div().flex().flex_col().flex_1().min_h(px(0.0));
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
                    .bg(to_gpui_color(tokens.row_alternate))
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
        view = view.child(self.render_header(DOWNLOAD_COLUMNS, &self.downloads_columns));
        let content =
            match empty {
                DownloadsEmptyState::Loading => div()
                    .p_4()
                    .text_color(to_gpui_color(tokens.muted))
                    .child(SharedString::from(self.i18n.t("state.loading").to_owned()))
                    .into_any_element(),
                DownloadsEmptyState::Error => div()
                    .p_4()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .text_color(to_gpui_color(tokens.error))
                    .child(SharedString::from(self.i18n.t("state.error").to_owned()))
                    .child(
                        Self::action_button(
                            &self.theme,
                            "retry".into(),
                            SharedString::from(self.i18n.t("action.retry").to_owned()),
                            true,
                            None,
                        )
                        .on_click(
                            cx.listener(|this, _, _, cx| this.send(UiCommand::RequestSnapshot, cx)),
                        ),
                    )
                    .into_any_element(),
                DownloadsEmptyState::Empty => {
                    div()
                        .p_4()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(div().text_color(to_gpui_color(tokens.fg)).child(
                            SharedString::from(self.i18n.t("empty.downloads.title").to_owned()),
                        ))
                        .child(div().text_color(to_gpui_color(tokens.muted)).child(
                            SharedString::from(self.i18n.t("empty.downloads.hint").to_owned()),
                        ))
                        .into_any_element()
                }
                DownloadsEmptyState::NoMatches => div()
                    .p_4()
                    .text_color(to_gpui_color(tokens.muted))
                    .child(SharedString::from(self.i18n.t("empty.search").to_owned()))
                    .into_any_element(),
                DownloadsEmptyState::Populated => div()
                    .flex_1()
                    .min_h(px(0.0))
                    .child(
                        uniform_list(
                            "downloads-rows",
                            self.downloads.visible_len(),
                            cx.processor(move |this, range: Range<usize>, _, cx| {
                                let columns = this.downloads_columns.clone();
                                let mut rows = Vec::with_capacity(range.end - range.start);
                                for ix in range {
                                    let Some(node) = this.downloads.node_at(ix) else {
                                        continue;
                                    };
                                    let selected = this.downloads.selection().contains(node);
                                    rows.push(this.render_cell_row(
                                        RowRenderSpec {
                                            projection: &this.downloads,
                                            columns: &columns,
                                            defs: DOWNLOAD_COLUMNS,
                                            node,
                                            ix,
                                            selected,
                                            linkgrabber: false,
                                        },
                                        cx,
                                    ));
                                }
                                rows
                            }),
                        )
                        .size_full()
                        .track_scroll(&self.downloads_scroll),
                    )
                    .into_any_element(),
            };
        view = view.child(content);

        // Search field row.
        let search_text = self.downloads_search.text();
        let completion = self.downloads_search.completion();
        let input_border = if self.input_target == InputTarget::SearchDownloads {
            tokens.accent
        } else {
            tokens.border
        };
        view = view.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .border_t_1()
                .border_color(to_gpui_color(tokens.border))
                .child(
                    div()
                        .id("downloads-search")
                        .flex_1()
                        .px_2()
                        .py_1()
                        .border_1()
                        .border_color(to_gpui_color(input_border))
                        .rounded_sm()
                        .text_color(to_gpui_color(if self.downloads_search.text().is_empty() {
                            tokens.muted
                        } else {
                            tokens.fg
                        }))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.input_target = InputTarget::SearchDownloads;
                            cx.notify();
                        }))
                        .child(SharedString::from(if search_text.is_empty() {
                            self.i18n.t("search.placeholder").to_owned()
                        } else {
                            format!("{search_text}{completion}")
                        })),
                )
                .when(!search_text.is_empty(), |this| {
                    this.child(
                        Self::action_button(
                            &self.theme,
                            "clear-search".into(),
                            SharedString::from("x"),
                            true,
                            None,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            let query = this.downloads_search.clear(now_ms());
                            let _ = this.downloads.set_search(query);
                            cx.notify();
                        })),
                    )
                }),
        );

        // Bottom action bar.
        let mut bar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_2()
            .py_1()
            .border_t_1()
            .border_color(to_gpui_color(tokens.border))
            .bg(to_gpui_color(tokens.surface));
        for item in downloads_bottom_bar(self.downloads.selection()) {
            let action = item.action;
            let enabled = item.state.enabled;
            let button = Self::action_button(
                &self.theme,
                ("dl-bottom", action as usize).into(),
                SharedString::from(self.i18n.t(item.label_key).to_owned()),
                enabled,
                None,
            );
            bar = bar.child(if enabled {
                button
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.on_downloads_bottom(action, cx)),
                    )
                    .into_any_element()
            } else {
                button.into_any_element()
            });
        }
        view.child(bar)
    }

    fn render_linkgrabber(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let mut view = div().flex().flex_col().flex_1().min_h(px(0.0));
        let counts = derive_quick_filters(&self.state, self.linkgrabber.quick_filter());
        let empty = linkgrabber_empty_state(&self.state, self.linkgrabber.visible_len());
        let mut body = div().flex().flex_row().flex_1().min_h(px(0.0));
        if self.show_sidebar {
            let mut sidebar = div()
                .flex()
                .flex_col()
                .w(px(220.0))
                .flex_shrink_0()
                .border_r_1()
                .border_color(to_gpui_color(tokens.border))
                .p_2()
                .gap_1()
                .overflow_hidden()
                .bg(to_gpui_color(tokens.surface))
                .text_xs();
            let groups = [
                (QuickFilterGroup::Extensions, &counts.extensions),
                (QuickFilterGroup::Hosters, &counts.hosters),
                (QuickFilterGroup::Exceptions, &counts.exceptions),
            ];
            let mut has_any = false;
            for (group, items) in groups {
                sidebar =
                    sidebar.child(div().pt_1().text_color(to_gpui_color(tokens.muted)).child(
                        SharedString::from(self.i18n.t(group.title_key()).to_owned()),
                    ));
                for item in items.iter() {
                    has_any = true;
                    let name = item.name.clone();
                    let label = format!(
                        "[{}] {} ({})",
                        if item.enabled { "x" } else { " " },
                        item.name,
                        item.count
                    );
                    sidebar = sidebar.child(
                        div()
                            .id(format!("qf-{}", item.name))
                            .px_1()
                            .py(px(2.0))
                            .rounded_sm()
                            .text_color(to_gpui_color(if item.enabled {
                                tokens.fg
                            } else {
                                tokens.muted
                            }))
                            .when(item.enabled, |this| {
                                this.bg(to_gpui_color(tokens.row_highlight))
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let active = this.linkgrabber.quick_filter().clone();
                                let next = toggle_quick_filter_value(&active, group, &name);
                                this.linkgrabber.set_quick_filter(next);
                                cx.notify();
                            }))
                            .child(SharedString::from(label)),
                    );
                }
            }
            if !has_any {
                sidebar = sidebar.child(SharedString::from(
                    self.i18n.t("linkgrabber.sidebar.empty").to_owned(),
                ));
            }
            body = body.child(sidebar);
        }

        let mut table = div().flex().flex_col().flex_1().min_h(px(0.0));
        table = table.child(self.render_header(LINKGRABBER_COLUMNS, &self.linkgrabber_columns));
        let content =
            match empty {
                LinkGrabberEmptyState::Populated => div()
                    .flex_1()
                    .min_h(px(0.0))
                    .child(
                        uniform_list(
                            "linkgrabber-rows",
                            self.linkgrabber.visible_len(),
                            cx.processor(move |this, range: Range<usize>, _, cx| {
                                let columns = this.linkgrabber_columns.clone();
                                let mut rows = Vec::with_capacity(range.end - range.start);
                                for ix in range {
                                    let Some(node) = this.linkgrabber.node_at(ix) else {
                                        continue;
                                    };
                                    let selected = this.linkgrabber.selection().contains(node);
                                    rows.push(this.render_cell_row(
                                        RowRenderSpec {
                                            projection: &this.linkgrabber,
                                            columns: &columns,
                                            defs: LINKGRABBER_COLUMNS,
                                            node,
                                            ix,
                                            selected,
                                            linkgrabber: true,
                                        },
                                        cx,
                                    ));
                                }
                                rows
                            }),
                        )
                        .size_full()
                        .track_scroll(&self.linkgrabber_scroll),
                    )
                    .into_any_element(),
                LinkGrabberEmptyState::Crawling => div()
                    .p_4()
                    .text_color(to_gpui_color(tokens.muted))
                    .child(SharedString::from(crawling_text(
                        &self.i18n,
                        self.state.linkgrabber.active_jobs,
                    )))
                    .into_any_element(),
                LinkGrabberEmptyState::Empty => {
                    div()
                        .p_4()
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
        view = view.child(body);

        // Search field row for linkgrabber.
        let search_text = self.linkgrabber_search.text();
        let input_border = if self.input_target == InputTarget::SearchLinkgrabber {
            tokens.accent
        } else {
            tokens.border
        };
        view = view.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .border_t_1()
                .border_color(to_gpui_color(tokens.border))
                .child(
                    div()
                        .id("linkgrabber-search")
                        .flex_1()
                        .px_2()
                        .py_1()
                        .border_1()
                        .border_color(to_gpui_color(input_border))
                        .rounded_sm()
                        .text_color(to_gpui_color(if search_text.is_empty() {
                            tokens.muted
                        } else {
                            tokens.fg
                        }))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.input_target = InputTarget::SearchLinkgrabber;
                            cx.notify();
                        }))
                        .child(SharedString::from(if search_text.is_empty() {
                            self.i18n.t("search.placeholder").to_owned()
                        } else {
                            search_text.to_owned()
                        })),
                ),
        );

        let actions = LinkGrabberActions::derive(&self.state, self.linkgrabber.selection());
        let (left, right) = actions.items();
        let mut bar = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_3()
            .px_2()
            .py_1()
            .border_t_1()
            .border_color(to_gpui_color(tokens.border))
            .bg(to_gpui_color(tokens.surface));
        let mut left_row = div().flex().flex_row().items_center().gap_2();
        for item in left {
            let action = item.action;
            let enabled = item.state.enabled;
            let label = SharedString::from(self.i18n.t(item.label_key).to_owned());
            let button = Self::action_button(
                &self.theme,
                ("lg-left", action as usize).into(),
                label,
                enabled,
                item.active,
            );
            left_row = left_row.child(if enabled {
                button
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.on_linkgrabber_bottom(action, cx)),
                    )
                    .into_any_element()
            } else {
                button.into_any_element()
            });
        }
        let mut right_row = div().flex().flex_row().items_center().gap_2();
        for item in right {
            let action = item.action;
            let enabled = item.state.enabled;
            let label = SharedString::from(self.i18n.t(item.label_key).to_owned());
            let button = Self::action_button(
                &self.theme,
                ("lg-right", action as usize).into(),
                label,
                enabled,
                item.active,
            );
            right_row = right_row.child(if enabled {
                button
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.on_linkgrabber_bottom(action, cx)),
                    )
                    .into_any_element()
            } else {
                button.into_any_element()
            });
        }
        bar = bar.child(left_row).child(right_row);
        view.child(bar)
    }

    fn on_linkgrabber_bottom(&mut self, action: LinkGrabberBottomAction, cx: &mut Context<Self>) {
        let actions = LinkGrabberActions::derive(&self.state, self.linkgrabber.selection());
        match action {
            LinkGrabberBottomAction::AddLinks => self.open_add_links(cx),
            LinkGrabberBottomAction::AddContainer => self.error_banner = None,
            LinkGrabberBottomAction::PasteLinks => {
                if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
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
            LinkGrabberBottomAction::LinkFilter => {
                self.send(UiCommand::SetLinkFilter(!actions.link_filter.active), cx);
            }
            LinkGrabberBottomAction::ClearList => {
                self.send(UiCommand::ClearLinkgrabber, cx);
            }
            LinkGrabberBottomAction::AddAtTop => {
                self.send(
                    UiCommand::SetConfig {
                        namespace: "linkgrabber".into(),
                        key: "add_at_top".into(),
                        value: serde_json::Value::from(!actions.add_at_top.active),
                    },
                    cx,
                );
            }
            LinkGrabberBottomAction::QuickSettings => {
                self.selected_section = 5;
                self.set_tab(Tab::Settings, cx);
            }
            LinkGrabberBottomAction::Search => {
                self.input_target = InputTarget::SearchLinkgrabber;
                cx.notify();
            }
            LinkGrabberBottomAction::Overview => {
                self.show_overview = !self.show_overview;
                cx.notify();
            }
            LinkGrabberBottomAction::Properties => {
                self.show_overview = !self.show_overview;
                cx.notify();
            }
            LinkGrabberBottomAction::Sidebar => {
                self.show_sidebar = !self.show_sidebar;
                cx.notify();
            }
        }
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let mut sidebar = div()
            .flex()
            .flex_col()
            .w(px(200.0))
            .flex_shrink_0()
            .border_r_1()
            .border_color(to_gpui_color(tokens.border))
            .p_2()
            .gap_1()
            .bg(to_gpui_color(tokens.surface));
        for (ix, section) in SETTINGS_SECTIONS.iter().enumerate() {
            let active = ix == self.selected_section;
            sidebar = sidebar.child(
                div()
                    .id(("settings-section", ix))
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .text_color(to_gpui_color(if active { tokens.fg } else { tokens.muted }))
                    .when(active, |this| this.bg(to_gpui_color(tokens.row_highlight)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected_section = ix;
                        cx.notify();
                    }))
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
            .p_4()
            .gap_2()
            .overflow_hidden()
            .text_color(to_gpui_color(tokens.fg))
            .child(
                div()
                    .text_color(to_gpui_color(tokens.fg))
                    .child(SharedString::from(
                        self.i18n.t(section.title_key).to_owned(),
                    )),
            );
        if section.id == "general" {
            let model = GeneralSettingsModel::from_state(&self.state);
            for def in crate::views::settings::GENERAL_FIELDS {
                let value = model.value(def.key).cloned().unwrap_or_default();
                let display = match &value {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                let mut row = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .py_1()
                    .border_b_1()
                    .border_color(to_gpui_color(tokens.border))
                    .child(SharedString::from(self.i18n.t(def.title_key).to_owned()))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(SharedString::from(display)),
                    );
                match def.kind {
                    crate::views::settings::ConfigFieldKind::String => {}
                    crate::views::settings::ConfigFieldKind::Enum(_)
                    | crate::views::settings::ConfigFieldKind::Bool => {
                        row = row.child(
                            Self::action_button(
                                &self.theme,
                                format!("settings-toggle-{}", def.key).into(),
                                SharedString::from("+"),
                                true,
                                None,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| this.adjust_setting(def.key, true, cx),
                            )),
                        );
                    }
                    _ => {
                        row = row
                            .child(
                                Self::action_button(
                                    &self.theme,
                                    format!("settings-dec-{}", def.key).into(),
                                    SharedString::from("-"),
                                    true,
                                    None,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| this.adjust_setting(def.key, false, cx),
                                )),
                            )
                            .child(
                                Self::action_button(
                                    &self.theme,
                                    format!("settings-inc-{}", def.key).into(),
                                    SharedString::from("+"),
                                    true,
                                    None,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| this.adjust_setting(def.key, true, cx),
                                )),
                            );
                    }
                }
                row = row.child(
                    Self::action_button(
                        &self.theme,
                        format!("settings-reset-{}", def.key).into(),
                        SharedString::from(self.i18n.t("action.reset_default").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        match GeneralSettingsModel::reset(this.bridge.backend().as_ref(), def.key) {
                            Ok(()) => {
                                this.error_banner = None;
                                this.send(UiCommand::RequestSnapshot, cx);
                            }
                            Err(err) => {
                                this.error_banner = Some(err.to_string());
                                cx.notify();
                            }
                        }
                    })),
                );
                panel = panel.child(row);
            }
        }
        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_h(px(0.0))
            .child(sidebar)
            .child(panel)
    }

    fn adjust_setting(&mut self, key: &'static str, up: bool, cx: &mut Context<Self>) {
        let Some(def) = general_field(key) else {
            return;
        };
        let model = GeneralSettingsModel::from_state(&self.state);
        let current = model.value(key).cloned().unwrap_or_default();
        let Some(next) = step_setting_value(def, &current, up) else {
            return;
        };
        match GeneralSettingsModel::set(self.bridge.backend().as_ref(), def.key, next) {
            Ok(()) => {
                self.error_banner = None;
                self.send(UiCommand::RequestSnapshot, cx);
            }
            Err(err) => {
                self.error_banner = Some(err.to_string());
                cx.notify();
            }
        }
    }

    fn render_myjd(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = &self.theme.tokens;
        let vm = MyJdViewModel::from_state(&self.state, self.myjd_draft.clone());
        let field = |label_key: &'static str, value: String, target: InputTarget| {
            let active = self.input_target == target;
            div()
                .id(format!("myjd-field-{label_key}"))
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .border_1()
                .border_color(to_gpui_color(if active {
                    tokens.accent
                } else {
                    tokens.border
                }))
                .rounded_sm()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.input_target = target;
                    cx.notify();
                }))
                .child(SharedString::from(self.i18n.t(label_key).to_owned()))
                .child(SharedString::from(value))
        };
        let masked: String = "*".repeat(self.myjd_draft.password.chars().count());
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_4()
            .flex_1()
            .text_color(to_gpui_color(tokens.fg))
            .child(field(
                "myjd.email",
                self.myjd_draft.email.clone(),
                InputTarget::MyJdEmail,
            ))
            .child(field("myjd.password", masked, InputTarget::MyJdPassword))
            .child(field(
                "myjd.device_name",
                self.myjd_draft.device_name.clone(),
                InputTarget::MyJdDevice,
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        Self::action_button(
                            &self.theme,
                            "myjd-auto".into(),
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
                        Self::action_button(
                            &self.theme,
                            "myjd-mode".into(),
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
        let connect_enabled = vm.can_connect();
        let disconnect_enabled = vm.can_disconnect();
        panel = panel.child(
            div()
                .flex()
                .flex_row()
                .gap_2()
                .child(
                    Self::action_button(
                        &self.theme,
                        "myjd-connect".into(),
                        SharedString::from(self.i18n.t("action.connect").to_owned()),
                        connect_enabled,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_myjd(cx))),
                )
                .child(
                    Self::action_button(
                        &self.theme,
                        "myjd-disconnect".into(),
                        SharedString::from(self.i18n.t("action.disconnect").to_owned()),
                        disconnect_enabled,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.send(UiCommand::MyJdDisconnect, cx);
                    })),
                ),
        );
        panel
    }

    fn render_confirm_delete(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let dialog = self.confirm_delete.as_ref()?;
        let tokens = &self.theme.tokens;
        let nodes = self.selection_nodes(self.tab == Tab::Linkgrabber);
        let message = self.i18n.format(
            "dialog.confirm_delete.message",
            &[&dialog.link_count.to_string()],
        );
        let card = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_4()
            .w(px(440.0))
            .bg(to_gpui_color(tokens.surface))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .rounded_md()
            .text_color(to_gpui_color(tokens.fg))
            .child(SharedString::from(
                self.i18n.t("dialog.confirm_delete.title").to_owned(),
            ))
            .child(SharedString::from(message))
            .when(dialog.trash_available, |this| {
                this.child(
                    Self::action_button(
                        &self.theme,
                        "confirm-delete-files".into(),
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
                )
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .child(
                        Self::action_button(
                            &self.theme,
                            "confirm-delete-ok".into(),
                            SharedString::from(self.i18n.t("action.delete").to_owned()),
                            !nodes.is_empty(),
                            None,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let Some(dialog) = this.confirm_delete.clone() else {
                                return;
                            };
                            match dialog.command(&nodes) {
                                Ok(command) => {
                                    this.confirm_delete = None;
                                    this.send(command, cx);
                                }
                                Err(err) => {
                                    this.error_banner =
                                        Some(this.i18n.t(err.message_key()).to_owned());
                                    cx.notify();
                                }
                            }
                        })),
                    )
                    .child(
                        Self::action_button(
                            &self.theme,
                            "confirm-delete-cancel".into(),
                            SharedString::from(self.i18n.t("action.cancel").to_owned()),
                            true,
                            None,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.confirm_delete = None;
                            cx.notify();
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
                .bg(to_gpui_color(tokens.fg).alpha(0.4))
                .child(card),
        )
    }

    fn render_add_links(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        if !self.add_links.open {
            return None;
        }
        let tokens = &self.theme.tokens;
        let input_row = |id: &'static str,
                         label_key: &'static str,
                         value: &str,
                         target: InputTarget,
                         ctx: &mut Context<Self>| {
            let active = self.input_target == target;
            div()
                .id(id)
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_color(to_gpui_color(tokens.muted))
                        .child(SharedString::from(self.i18n.t(label_key).to_owned())),
                )
                .child(
                    div()
                        .id(format!("{id}-field"))
                        .min_h(px(28.0))
                        .px_2()
                        .py_1()
                        .border_1()
                        .border_color(to_gpui_color(if active {
                            tokens.accent
                        } else {
                            tokens.border
                        }))
                        .rounded_sm()
                        .text_color(to_gpui_color(tokens.fg))
                        .on_click(ctx.listener(move |this, _, _, cx| {
                            this.input_target = target;
                            cx.notify();
                        }))
                        .child(SharedString::from(if value.is_empty() {
                            self.i18n.t("dialog.add_links.input_placeholder").to_owned()
                        } else {
                            value.to_owned()
                        })),
                )
        };
        let mut card = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_4()
            .w(px(620.0))
            .bg(to_gpui_color(tokens.surface))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .rounded_md()
            .text_color(to_gpui_color(tokens.fg))
            .child(SharedString::from(
                self.i18n.t("dialog.add_links.title").to_owned(),
            ))
            .child(SharedString::from(
                self.i18n.t("dialog.add_links.description").to_owned(),
            ))
            .child(input_row(
                "add-links-text",
                "dialog.add_links.input_placeholder",
                &self.add_links.text,
                InputTarget::AddLinksText,
                cx,
            ))
            .child(input_row(
                "add-links-destination",
                "dialog.add_links.destination",
                &self.add_links.destination,
                InputTarget::AddLinksDestination,
                cx,
            ))
            .child(input_row(
                "add-links-package",
                "dialog.add_links.packagename",
                &self.add_links.package_name,
                InputTarget::AddLinksPackage,
                cx,
            ))
            .child(input_row(
                "add-links-comment",
                "dialog.add_links.comment",
                &self.add_links.comment,
                InputTarget::AddLinksComment,
                cx,
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .child(
                        Self::action_button(
                            &self.theme,
                            "add-links-extract".into(),
                            SharedString::from(self.i18n.t("dialog.add_links.extract").to_owned()),
                            true,
                            Some(self.add_links.extract),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.add_links.extract = !this.add_links.extract;
                            cx.notify();
                        })),
                    )
                    .child(
                        Self::action_button(
                            &self.theme,
                            "add-links-deep".into(),
                            SharedString::from(
                                self.i18n.t("dialog.add_links.deep_analyse").to_owned(),
                            ),
                            true,
                            Some(self.add_links.deep_analyse),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.add_links.deep_analyse = !this.add_links.deep_analyse;
                            cx.notify();
                        })),
                    )
                    .child(
                        Self::action_button(
                            &self.theme,
                            "add-links-packagizer".into(),
                            SharedString::from(
                                self.i18n
                                    .t("dialog.add_links.overwrite_packagizer")
                                    .to_owned(),
                            ),
                            true,
                            Some(self.add_links.overwrite_packagizer),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.add_links.overwrite_packagizer =
                                !this.add_links.overwrite_packagizer;
                            cx.notify();
                        })),
                    )
                    .child(
                        Self::action_button(
                            &self.theme,
                            "add-links-priority".into(),
                            SharedString::from(format!(
                                "{}: {}",
                                self.i18n.t("dialog.add_links.priority"),
                                self.i18n.t(crate::views::downloads::priority_label_key(
                                    self.add_links.priority
                                ))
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
        if let Some(error_key) = self.add_links_error {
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
                .justify_end()
                .gap_2()
                .child(
                    Self::action_button(
                        &self.theme,
                        "add-links-cancel".into(),
                        SharedString::from(self.i18n.t("action.cancel").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.add_links.close();
                        this.add_links_error = None;
                        this.input_target = InputTarget::None;
                        cx.notify();
                    })),
                )
                .child(
                    Self::action_button(
                        &self.theme,
                        "add-links-ok".into(),
                        SharedString::from(self.i18n.t("action.ok").to_owned()),
                        true,
                        None,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.submit_add_links(cx))),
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
                .bg(to_gpui_color(tokens.fg).alpha(0.4))
                .child(card),
        )
    }

    fn render_captcha(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let dialog = self.captcha.as_ref()?;
        let tokens = &self.theme.tokens;
        let now = now_ms();
        let kind = dialog.kind;
        let mut card = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_4()
            .w(px(480.0))
            .bg(to_gpui_color(tokens.surface))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .rounded_md()
            .text_color(to_gpui_color(tokens.fg))
            .child(SharedString::from(
                self.i18n.t("dialog.captcha.title").to_owned(),
            ))
            .child(SharedString::from(
                self.i18n.format("dialog.captcha.hoster", &[&dialog.hoster]),
            ))
            .child(SharedString::from(self.i18n.format(
                "dialog.captcha.countdown",
                &[&dialog.countdown_text(now)],
            )));
        if !dialog.image_loaded {
            card = card.child(SharedString::from(
                self.i18n.t("dialog.captcha.no_image").to_owned(),
            ));
        }
        match kind {
            CaptchaDialogKind::Image => {
                let active = self.input_target == InputTarget::CaptchaAnswer;
                card = card.child(
                    div()
                        .id("captcha-answer")
                        .px_2()
                        .py_1()
                        .border_1()
                        .border_color(to_gpui_color(if active {
                            tokens.accent
                        } else {
                            tokens.border
                        }))
                        .rounded_sm()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.input_target = InputTarget::CaptchaAnswer;
                            cx.notify();
                        }))
                        .child(SharedString::from(if dialog.answer.is_empty() {
                            self.i18n.t("dialog.captcha.answer").to_owned()
                        } else {
                            dialog.answer.clone()
                        })),
                );
            }
            CaptchaDialogKind::MultiClick => {
                card = card.child(SharedString::from(
                    self.i18n
                        .format("dialog.captcha.clicks", &[&dialog.clicks.len().to_string()]),
                ));
            }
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
                Self::action_button(
                    &self.theme,
                    id.into(),
                    SharedString::from(self.i18n.t(label_key).to_owned()),
                    true,
                    None,
                )
                .on_click(cx.listener(move |this, _, _, cx| this.handle_action(shortcut, cx))),
            );
        }
        if kind == CaptchaDialogKind::MultiClick {
            controls = controls.child(
                Self::action_button(
                    &self.theme,
                    "captcha-remove-click".into(),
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
        let mut buttons = div().flex().flex_row().gap_2();
        for button in dialog.buttons(now) {
            let action = button.action;
            buttons = buttons.child(
                Self::action_button(
                    &self.theme,
                    ("captcha-action", action as usize).into(),
                    SharedString::from(self.i18n.t(button.label_key).to_owned()),
                    button.enabled,
                    Some(button.default_action),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if action == crate::bridge::CaptchaAction::Submit {
                        this.submit_captcha(cx);
                    } else if let Some(dialog) = this.captcha.as_ref() {
                        let command = dialog.action_command(action);
                        this.captcha = None;
                        this.input_target = InputTarget::None;
                        this.send(command, cx);
                    }
                })),
            );
        }
        card = card.child(buttons);
        Some(
            div()
                .absolute()
                .top(px(0.0))
                .left(px(0.0))
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(to_gpui_color(tokens.fg).alpha(0.4))
                .child(card),
        )
    }

    fn render_context_menu(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let state = self.context_menu?;
        let tokens = &self.theme.tokens;
        let linkgrabber = self.tab == Tab::Linkgrabber;
        let node = state.node;
        let projection = if linkgrabber {
            &self.linkgrabber
        } else {
            &self.downloads
        };
        let node_ref = match node {
            NodeId::Package(id) => projection
                .snapshot()
                .package(id)
                .map(|p| p.name.to_string())
                .unwrap_or_default(),
            NodeId::Link(id) => projection
                .snapshot()
                .links
                .get(&id)
                .map(|l| l.name.to_string())
                .unwrap_or_default(),
        };
        let mut card = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .w(px(220.0))
            .bg(to_gpui_color(tokens.surface))
            .border_1()
            .border_color(to_gpui_color(tokens.border))
            .rounded_md()
            .text_color(to_gpui_color(tokens.fg))
            .text_sm()
            .child(SharedString::from(node_ref));
        let items: Vec<&'static str> = vec![
            "action.add_links",
            "menu.force_download",
            "menu.set_stop_mark",
            "action.delete",
            "action.select_all",
        ];
        for label_key in items {
            let button = Self::action_button(
                &self.theme,
                format!("ctx-{label_key}").into(),
                SharedString::from(self.i18n.t(label_key).to_owned()),
                true,
                None,
            );
            let button = button.on_click(cx.listener(move |this, _, _, cx| {
                this.context_menu = None;
                match label_key {
                    "action.add_links" => this.open_add_links(cx),
                    "menu.force_download" => this.send(UiCommand::ForceDownload(vec![node]), cx),
                    "menu.set_stop_mark" => this.send(UiCommand::SetStopMark(vec![node]), cx),
                    "action.delete" => this.send(
                        UiCommand::DeleteSelection {
                            nodes: vec![node],
                            delete_files: false,
                            final_selection: false,
                        },
                        cx,
                    ),
                    "action.select_all" => {
                        if linkgrabber {
                            this.linkgrabber.select_all_visible();
                        } else {
                            this.downloads.select_all_visible();
                        }
                        cx.notify();
                    }
                    _ => cx.notify(),
                }
            }));
            card = card.child(button);
        }
        card = card.child(
            Self::action_button(
                &self.theme,
                "ctx-close".into(),
                SharedString::from(self.i18n.t("action.close").to_owned()),
                true,
                None,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.context_menu = None;
                cx.notify();
            })),
        );
        Some(div().absolute().left(px(320.0)).top(px(140.0)).child(card))
    }
}

fn now_ms() -> i64 {
    use rd_core::Clock;
    rd_core::SystemClock.now_ms()
}

fn shortcut_key(key: &str) -> Option<ShortcutKey> {
    Some(match key {
        "a" => ShortcutKey::A,
        "c" => ShortcutKey::C,
        "d" => ShortcutKey::D,
        "f" => ShortcutKey::F,
        "g" => ShortcutKey::G,
        "l" => ShortcutKey::L,
        "o" => ShortcutKey::O,
        "r" => ShortcutKey::R,
        "s" => ShortcutKey::S,
        "v" => ShortcutKey::V,
        "w" => ShortcutKey::W,
        "x" => ShortcutKey::X,
        "1" => ShortcutKey::Digit1,
        "2" => ShortcutKey::Digit2,
        "3" => ShortcutKey::Digit3,
        "4" => ShortcutKey::Digit4,
        "f2" => ShortcutKey::F2,
        "delete" | "del" => ShortcutKey::Delete,
        "backspace" => ShortcutKey::Backspace,
        "enter" => ShortcutKey::Enter,
        "escape" | "esc" => ShortcutKey::Escape,
        "space" => ShortcutKey::Space,
        "tab" => ShortcutKey::Tab,
        "up" => ShortcutKey::Up,
        "down" => ShortcutKey::Down,
        "left" => ShortcutKey::Left,
        "right" => ShortcutKey::Right,
        "home" => ShortcutKey::Home,
        "end" => ShortcutKey::End,
        _ => return None,
    })
}

fn step_setting_value(
    def: &crate::views::settings::ConfigFieldDef,
    current: &serde_json::Value,
    up: bool,
) -> Option<serde_json::Value> {
    use crate::views::settings::ConfigFieldKind;
    match def.kind {
        ConfigFieldKind::Bool => Some(serde_json::Value::from(!current.as_bool()?)),
        ConfigFieldKind::Enum(options) => {
            let current = current
                .as_str()
                .unwrap_or(options.first().copied().unwrap_or(""));
            let index = options.iter().position(|o| *o == current).unwrap_or(0);
            let next = if up {
                (index + 1) % options.len()
            } else {
                (index + options.len() - 1) % options.len()
            };
            Some(serde_json::Value::from(options[next]))
        }
        ConfigFieldKind::Int { .. } => {
            let value = current.as_i64()?;
            Some(serde_json::Value::from(value + if up { 1 } else { -1 }))
        }
        ConfigFieldKind::Bytes { .. } => {
            let value = current.as_i64()?;
            let step = 1024 * 1024;
            Some(serde_json::Value::from(
                value + if up { step } else { -step },
            ))
        }
        ConfigFieldKind::BytesPerSec { .. } => {
            let value = current.as_i64()?;
            let step = 1024;
            Some(serde_json::Value::from(
                value + if up { step } else { -step },
            ))
        }
        ConfigFieldKind::String => None,
    }
}

impl Render for MainWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        window.set_window_title(self.i18n.t("window.title"));
        self.refresh(cx);
        let tokens = self.theme.tokens.clone();
        let mut root = div()
            .id("root")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .size_full()
            .flex()
            .flex_col()
            .bg(to_gpui_color(tokens.surface))
            .text_color(to_gpui_color(tokens.fg))
            .text_sm();
        root = root.child(self.render_tab_bar(cx));
        root = root.child(self.render_toolbar(cx));
        if let Some(err) = &self.error_banner {
            root = root.child(
                div()
                    .px_2()
                    .py_1()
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
        root = root.child(view);
        root = root.child(self.render_status_bar());
        if let Some(menu) = self.render_context_menu(cx) {
            root = root.child(menu);
        }
        if let Some(dialog) = self.render_add_links(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_captcha(cx) {
            root = root.child(dialog);
        }
        if let Some(dialog) = self.render_confirm_delete(cx) {
            root = root.child(dialog);
        }
        root
    }
}

/// Keeps the provisional backend wiring visible for wave 5.
pub fn demo_backend() -> Arc<dyn AppBackend> {
    Arc::new(InMemoryBackend::new(AppState::empty()))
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
    fn setting_steps_and_key_mapping() {
        let def = general_field("MaxSimultaneDownloads").unwrap();
        let next = step_setting_value(def, &serde_json::json!(3), true).unwrap();
        assert_eq!(next, serde_json::json!(4));
        let prev = step_setting_value(def, &serde_json::json!(3), false).unwrap();
        assert_eq!(prev, serde_json::json!(2));
        let enum_def = general_field("IfFileExistsAction").unwrap();
        let next =
            step_setting_value(enum_def, &serde_json::json!("ASK_FOR_EACH_FILE"), true).unwrap();
        assert_eq!(next, serde_json::json!("OVERWRITE_FILE"));
        assert_eq!(shortcut_key("l"), Some(ShortcutKey::L));
        assert_eq!(shortcut_key("escape"), Some(ShortcutKey::Escape));
        assert_eq!(shortcut_key("nope"), None);
    }
}
