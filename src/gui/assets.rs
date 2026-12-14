//! Embedded Waldo brand assets bridged onto `perch-ui`'s unified `PerchAssets` SVG catalog.

pub use perch_ui::icons::{IconName, PerchAssets, svg_icon, svg_icon_path};

pub const APP_ICON_PATH: &str = "icon.png";
pub const APP_ICON_PNG: &[u8] = include_bytes!("../../assets/icon.png");

/// Builds a `PerchAssets` source containing all shared `perch-ui` vector icons plus Waldo's embedded `icon.png`.
pub fn waldo_assets() -> PerchAssets {
    PerchAssets::new().with_extra_asset(APP_ICON_PATH, APP_ICON_PNG)
}
