//! The egui user interface.
mod app;
mod apps_view;
pub mod bidi;
mod charts;
mod connections_view;
mod devices_detail;
mod devices_map;
mod devices_view;
mod firewall_view;
mod overview;
mod saved_view;
mod settings_view;
mod speed_view;
mod theme;
mod thispc_view;
mod tools_view;
mod widgets;
mod wifi_view;

pub use app::{run, Options};
