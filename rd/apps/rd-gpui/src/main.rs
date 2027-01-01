//! Entry point for the `rdownloader` binary.
//!
//! The `gpui-ui` build delegates to [`rd_gpui::gpui_app::run_desktop`], which
//! parses the shared `rd-host` CLI, starts the host runtime and opens the GPUI
//! window. The default build prints a headless-mode hint.

fn print_version() {
    println!(
        "{} (RustDownloader) {}",
        rd_core::PRODUCT_NAME,
        rd_core::VERSION
    );
    println!("core {}", rd_core::VERSION);
}

fn print_help() {
    println!("{} desktop UI", rd_core::PRODUCT_NAME);
    println!("Usage: rdownloader [--version] [--help] [--headless]");
    println!(
        "Build: {}",
        if cfg!(feature = "gpui-ui") {
            "gpui-ui"
        } else {
            "headless"
        }
    );
    println!("UI requires gpui-ui feature; use rd-daemon for headless mode");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version" | "-v") => print_version(),
        Some("--help" | "-h") => print_help(),
        _ => {
            #[cfg(feature = "gpui-ui")]
            {
                let code = rd_gpui::gpui_app::run_desktop(None, false);
                std::process::exit(code);
            }
            #[cfg(not(feature = "gpui-ui"))]
            println!("UI requires gpui-ui feature; use rd-daemon for headless mode");
        }
    }
}
