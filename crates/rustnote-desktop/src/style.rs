use eframe::egui::{
    self, Color32, CornerRadius, FontId, Frame, Id, Margin, Stroke, TextStyle, Visuals,
};

#[derive(Clone, Copy)]
struct Palette {
    canvas: Color32,
    sidebar: Color32,
    toolbar: Color32,
    button: Color32,
    hover: Color32,
    border: Color32,
    ink: Color32,
    accent: Color32,
    selected: Color32,
}

fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            canvas: Color32::from_rgb(24, 25, 27),
            sidebar: Color32::from_rgb(30, 31, 34),
            toolbar: Color32::from_rgb(27, 28, 30),
            button: Color32::from_rgb(45, 46, 50),
            hover: Color32::from_rgb(56, 56, 60),
            border: Color32::from_rgb(59, 58, 61),
            ink: Color32::from_rgb(237, 232, 225),
            accent: Color32::from_rgb(243, 159, 132),
            selected: Color32::from_rgb(80, 53, 45),
        }
    } else {
        Palette {
            canvas: Color32::from_rgb(253, 251, 246),
            sidebar: Color32::from_rgb(244, 241, 234),
            toolbar: Color32::from_rgb(249, 247, 241),
            button: Color32::from_rgb(244, 239, 231),
            hover: Color32::from_rgb(237, 230, 220),
            border: Color32::from_rgb(220, 212, 200),
            ink: Color32::from_rgb(40, 36, 34),
            accent: Color32::from_rgb(150, 59, 40),
            selected: Color32::from_rgb(243, 221, 208),
        }
    }
}

pub fn sidebar(dark: bool) -> Frame {
    Frame::new()
        .fill(palette(dark).sidebar)
        .inner_margin(Margin::symmetric(15, 17))
}

pub fn toolbar(dark: bool) -> Frame {
    Frame::new()
        .fill(palette(dark).toolbar)
        .inner_margin(Margin::symmetric(17, 10))
}

pub fn editor(dark: bool) -> Frame {
    Frame::new()
        .fill(palette(dark).canvas)
        .inner_margin(Margin::symmetric(36, 14))
}

pub fn accent(dark: bool) -> Color32 {
    palette(dark).accent
}

pub fn apply(ctx: &egui::Context, dark: bool) {
    let key = Id::new("rustnote.appearance");
    let changed = ctx.data_mut(|data| {
        if data.get_temp::<bool>(key) == Some(dark) {
            return false;
        }
        data.insert_temp(key, dark);
        true
    });
    if !changed {
        return;
    }

    let colors = palette(dark);
    let mut visuals = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    visuals.panel_fill = colors.canvas;
    visuals.window_fill = colors.toolbar;
    visuals.window_stroke = Stroke::new(1.0, colors.border);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.extreme_bg_color = colors.canvas;
    visuals.faint_bg_color = colors.sidebar;
    visuals.code_bg_color = colors.sidebar;
    visuals.hyperlink_color = colors.accent;
    visuals.selection.bg_fill = colors.selected;
    visuals.selection.stroke = Stroke::new(1.0, colors.ink);
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = CornerRadius::same(7);
        widget.fg_stroke.color = colors.ink;
        widget.bg_stroke = Stroke::new(1.0, colors.border);
        widget.expansion = 0.0;
    }
    visuals.widgets.noninteractive.bg_fill = colors.sidebar;
    visuals.widgets.inactive.bg_fill = colors.button;
    visuals.widgets.inactive.weak_bg_fill = colors.button;
    visuals.widgets.hovered.bg_fill = colors.hover;
    visuals.widgets.hovered.weak_bg_fill = colors.hover;
    visuals.widgets.active.bg_fill = colors.selected;
    visuals.widgets.active.weak_bg_fill = colors.selected;
    visuals.widgets.open.bg_fill = colors.hover;
    visuals.widgets.open.weak_bg_fill = colors.hover;

    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    ctx.all_styles_mut(|style| {
        style.visuals = visuals.clone();
        style.spacing.item_spacing = egui::vec2(8.0, 7.0);
        style.spacing.button_padding = egui::vec2(9.0, 5.0);
        style.spacing.interact_size.y = 26.0;
        for (text_style, size) in [
            (TextStyle::Small, 12.0),
            (TextStyle::Body, 15.0),
            (TextStyle::Button, 14.0),
            (TextStyle::Heading, 21.0),
        ] {
            style
                .text_styles
                .insert(text_style, FontId::proportional(size));
        }
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(14.0));
    });
}
