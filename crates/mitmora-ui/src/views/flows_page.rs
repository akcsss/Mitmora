//! Layout of the Flows page.

use egui::{Frame, Margin};

use crate::model::AppViewModel;
use crate::theme::DesignTokens;
use crate::views;

/// Smallest height of the detail panel below the flow table.
const DETAIL_MIN_HEIGHT: f32 = 180.0;
/// Window width from which the detail sits right of the table instead of below it.
pub(crate) const DETAIL_BESIDE_WIDTH: f32 = 1100.0;
/// Smallest width of the detail panel beside the table.
const DETAIL_MIN_WIDTH: f32 = 380.0;

/// Flows workspace: toolbar on top, the host list on the left, the flow table in the center
/// and the selected flow's detail on the right, so the table keeps its full height while a
/// flow is inspected. Below [`DETAIL_BESIDE_WIDTH`] the detail moves under the table. It is
/// resizable or maximized over the list. Panels touch edge to edge, separated by hairlines.
pub(crate) fn show_flows_page(ctx: &egui::Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    egui::TopBottomPanel::top("mitmora_toolbar")
        .frame(
            Frame::new()
                .fill(tokens.bg_surface)
                .inner_margin(Margin::symmetric(12, 10)),
        )
        .show(ctx, |ui| {
            views::toolbar::show_toolbar(ui, vm, tokens);
            views::system::show_upstream_banner(ui, vm, tokens);
        });

    let detail_frame = Frame::new()
        .fill(tokens.bg_canvas)
        .inner_margin(Margin::symmetric(14, 10));
    let has_detail = vm.selected_flow.is_some();
    if !has_detail {
        vm.detail_maximized = false;
    }
    if vm.detail_maximized {
        egui::CentralPanel::default()
            .frame(detail_frame)
            .show(ctx, |ui| views::detail::show_detail(ui, vm, tokens));
        return;
    }
    let window = ctx.content_rect();
    if has_detail && window.width() >= DETAIL_BESIDE_WIDTH {
        let width = window.width();
        egui::SidePanel::right("mitmora_detail_side")
            .resizable(true)
            .default_width((width * 0.38).max(DETAIL_MIN_WIDTH))
            .width_range(DETAIL_MIN_WIDTH..=(width * 0.65).max(DETAIL_MIN_WIDTH))
            .frame(detail_frame)
            .show(ctx, |ui| views::detail::show_detail(ui, vm, tokens));
    } else if has_detail {
        let height = window.height();
        egui::TopBottomPanel::bottom("mitmora_detail_panel")
            .resizable(true)
            .default_height((height * 0.45).max(DETAIL_MIN_HEIGHT))
            .min_height(DETAIL_MIN_HEIGHT)
            .max_height((height * 0.8).max(DETAIL_MIN_HEIGHT))
            .frame(detail_frame)
            .show(ctx, |ui| views::detail::show_detail(ui, vm, tokens));
    }
    if !vm.rows.is_empty() {
        egui::SidePanel::left("mitmora_host_panel")
            .resizable(true)
            .default_width(220.0)
            .width_range(160.0..=380.0)
            .frame(
                Frame::new()
                    .fill(tokens.bg_surface)
                    .inner_margin(Margin::symmetric(8, 8)),
            )
            .show(ctx, |ui| views::hosts::show_host_list(ui, vm, tokens));
    }
    egui::CentralPanel::default()
        .frame(Frame::new().fill(tokens.bg_surface).inner_margin(Margin {
            left: 8,
            right: 8,
            top: 4,
            bottom: 0,
        }))
        .show(ctx, |ui| {
            if vm.quick_filter == crate::model::QuickFilter::Image
                && views::images::gallery(ui, vm, tokens)
            {
                return;
            }
            if vm.quick_filter == crate::model::QuickFilter::WebSocket
                && ui
                    .checkbox(&mut vm.active_sockets_only, vm.i18n.t("ws-active-only"))
                    .changed()
            {
                vm.rebuild_visible();
            }
            views::flow_table::show_flow_table(ui, vm, tokens);
        });
}
