#![cfg_attr(
    all(windows, feature = "gui", not(debug_assertions)),
    windows_subsystem = "windows"
)]

fn main() {
    waldo::platform::windows_entry::configure_windows_gpui_defaults();
    waldo::platform::windows_entry::attach_windows_parent_console_if_cli();
    waldo::platform::windows_entry::install_windows_gui_panic_hook();

    if let Err(err) = waldo::cli::run() {
        waldo::platform::windows_entry::report_fatal_startup_error(&err);
        std::process::exit(1);
    }
}
