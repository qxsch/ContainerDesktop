mod api;
mod app;
mod charts;
mod components;
mod credentials;
mod data;
mod demo;
mod demo_azure;
mod demo_conns;
mod demo_create;
mod demo_credentials;
mod demo_extra;
mod demo_gpu;
mod demo_identity;
mod demo_image_ops;
mod demo_images;
mod demo_logs;
mod demo_mcp;
mod demo_netlogs;
mod demo_registry;
mod demo_sandboxes;
mod demo_ops;
mod demo_tools;
mod demo_updates;
mod demo_volumes;
mod editor;
mod fmt;
mod gpu;
mod graph;
mod icons;
mod logparse;
mod markdown;
mod pages;
mod palette;
mod platform;
mod recipe;
mod store;

use leptos::prelude::*;

fn main() {
    console_error_panic_hook::set_once();
    mount_to_body(app::App);
}
