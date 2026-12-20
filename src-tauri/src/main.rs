// Release builds are GUI programs, so Windows does not open a console next to the window (and closing
// that console would end the app). Debug builds keep the console for logs during `cargo tauri dev`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    containerdesktop_lib::run();
}
