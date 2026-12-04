use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{self, Tree, Widget};
use iced::advanced::{Clipboard, Shell};
use iced::alignment::Vertical;
use iced::border::Radius;
use iced::gradient::Linear;
use iced::widget::{button, canvas, column, container, row, scrollable, text, text_input, Space};
use iced::{
    mouse, Background, Border, Color, Element, Event, Gradient, Length, Point, Rectangle, Renderer,
    Shadow, Size, Theme,
};

use crate::assets::{FONT_REGULAR, FONT_SEMIBOLD};
use crate::globe::ToggleSwitchCanvas;
use crate::icons::{phosphor, PhosphorIcon};
use crate::theme::OrbsiPalette;

/// Rigid-layout horizontal reveal clip widget (`SlideClip`).
///
/// Unlike `container(...).width(Fixed(reveal_w)).clip(true)` — which shrinks the layout limit of
/// its children every frame, crushing inner `row!` buttons and causing visible subpixel text
/// jitter — `SlideClip` ALWAYS lays out its child at a fixed constant `full_width`, translates it
/// cleanly along integer logical pixels from the right edge (`x = visible_w - full_width`), and
/// hardware-clips it to `visible_w`. Zero reflow, zero text jitter, silky smooth glide!
pub struct SlideClip<'a, Message> {
    content: Element<'a, Message>,
    full_width: f32,
    height: f32,
    /// Linear `0.0..=1.0` progress (internally shaped with smooth cubic ease-out).
    progress: f32,
}

impl<'a, Message> SlideClip<'a, Message> {
    pub fn new(
        content: impl Into<Element<'a, Message>>,
        full_width: f32,
        height: f32,
        progress: f32,
    ) -> Self {
        Self {
            content: content.into(),
            full_width,
            height,
            progress: progress.clamp(0.0, 1.0),
        }
    }

    fn visible_width(&self) -> f32 {
        let t = self.progress;
        let eased = 1.0 - (1.0 - t).powi(3);
        (self.full_width * eased).round()
    }
}

pub fn slide_clip<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
    full_width: f32,
    height: f32,
    progress: f32,
) -> Element<'a, Message> {
    Element::new(SlideClip::new(content, full_width, height, progress))
}

impl<'a, Message> Widget<Message, Theme, Renderer> for SlideClip<'a, Message> {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fixed(self.visible_width()), Length::Fixed(self.height))
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        _limits: &layout::Limits,
    ) -> layout::Node {
        let vis_w = self.visible_width();
        let child_limits = layout::Limits::new(
            Size::new(self.full_width, self.height),
            Size::new(self.full_width, self.height),
        );
        // Anchor child's right edge flush with `vis_w` so inner items glide rigidly without resizing
        let child_node = self
            .content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, &child_limits)
            .move_to(Point::new(vis_w - self.full_width, 0.0));
        layout::Node::with_children(Size::new(vis_w, self.height), vec![child_node])
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        if bounds.width < 1.0 {
            return;
        }
        let Some(clip_bounds) = bounds.intersection(viewport) else {
            return;
        };
        let child_layout = layout.children().next().unwrap();
        let child_cursor = if cursor.is_over(clip_bounds) && self.progress >= 0.45 {
            cursor
        } else {
            mouse::Cursor::Unavailable
        };
        use iced::advanced::Renderer as _;
        renderer.with_layer(clip_bounds, |renderer| {
            self.content.as_widget().draw(
                &tree.children[0],
                renderer,
                theme,
                style,
                child_layout,
                child_cursor,
                &clip_bounds,
            );
        });
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        if bounds.width < 1.0 {
            return;
        }
        let child_layout = layout.children().next().unwrap();
        let clipped_cursor = if cursor.is_over(bounds) && self.progress >= 0.45 {
            cursor
        } else {
            mouse::Cursor::Unavailable
        };
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            child_layout,
            clipped_cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        let bounds = layout.bounds();
        if bounds.width < 1.0 || self.progress < 0.45 || !cursor.is_over(bounds) {
            return mouse::Interaction::None;
        }
        let child_layout = layout.children().next().unwrap();
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            child_layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let child_layout = layout.children().next().unwrap();
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], child_layout, renderer, operation);
    }
}

/// Rigid-layout upward reveal clip widget (`SlideUpClip`).
///
/// Lays out its child at a fixed constant `full_width × full_height` so inner menu items NEVER
/// squish, reflow, or jitter during open/close. Anchored flush at the footer hairline via
/// `align_y(Bottom)`, its clip height glides along integer logical pixels from `0` up to
/// `full_height + lift_gap` so the card emerges seamlessly from behind the footer bar and settles
/// cleanly with `lift_gap` clearance above it.
pub struct SlideUpClip<'a, Message> {
    content: Element<'a, Message>,
    full_width: f32,
    full_height: f32,
    lift_gap: f32,
    /// Visual reveal fraction `0.0..=1.0` (e.g. exponentially smoothed ease-out).
    progress: f32,
    interactive: bool,
}

impl<'a, Message> SlideUpClip<'a, Message> {
    pub fn new(
        content: impl Into<Element<'a, Message>>,
        full_width: f32,
        full_height: f32,
        lift_gap: f32,
        progress: f32,
        interactive: bool,
    ) -> Self {
        Self {
            content: content.into(),
            full_width,
            full_height,
            lift_gap,
            progress: progress.clamp(0.0, 1.0),
            interactive,
        }
    }

    fn visible_height(&self) -> f32 {
        let t = self.progress;
        // Direction-aware cubic ease-out: opening (`interactive`) uses `1-(1-t)^3`, closing uses the
        // mirrored `t^3`, so the card leaves at full speed in BOTH directions (an ease-in start reads
        // as input lag) and decelerates into its resting position. Snapped to whole logical pixels.
        let eased = if self.interactive {
            1.0 - (1.0 - t).powi(3)
        } else {
            t * t * t
        };
        let total = self.full_height + self.lift_gap;
        (total * eased).round()
    }
}

pub fn slide_up_clip<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
    full_width: f32,
    full_height: f32,
    lift_gap: f32,
    progress: f32,
    interactive: bool,
) -> Element<'a, Message> {
    Element::new(SlideUpClip::new(
        content,
        full_width,
        full_height,
        lift_gap,
        progress,
        interactive,
    ))
}

impl<'a, Message> Widget<Message, Theme, Renderer> for SlideUpClip<'a, Message> {
    fn size(&self) -> Size<Length> {
        Size::new(
            Length::Fixed(self.full_width),
            Length::Fixed(self.visible_height()),
        )
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        _limits: &layout::Limits,
    ) -> layout::Node {
        let vis_h = self.visible_height();
        let child_limits = layout::Limits::new(
            Size::new(self.full_width, self.full_height),
            Size::new(self.full_width, self.full_height),
        );
        // Child top stays flush at y = 0 inside the bottom-anchored clip box:
        // as vis_h grows 0 -> full_height, the card rises rigidly from behind the footer hairline;
        // from full_height -> full_height + lift_gap, its bottom clears the hairline cleanly.
        let child_node = self
            .content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, &child_limits)
            .move_to(Point::ORIGIN);
        layout::Node::with_children(Size::new(self.full_width, vis_h), vec![child_node])
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        if bounds.height < 1.0 {
            return;
        }
        let Some(clip_bounds) = bounds.intersection(viewport) else {
            return;
        };
        let child_layout = layout.children().next().unwrap();
        let child_cursor = if self.interactive && self.progress >= 0.45 && cursor.is_over(clip_bounds) {
            cursor
        } else {
            mouse::Cursor::Unavailable
        };
        use iced::advanced::Renderer as _;
        renderer.with_layer(clip_bounds, |renderer| {
            self.content.as_widget().draw(
                &tree.children[0],
                renderer,
                theme,
                style,
                child_layout,
                child_cursor,
                &clip_bounds,
            );
        });
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        if !self.interactive || bounds.height < 1.0 {
            return;
        }
        let child_layout = layout.children().next().unwrap();
        let clipped_cursor = if self.progress >= 0.45 && cursor.is_over(bounds) {
            cursor
        } else {
            mouse::Cursor::Unavailable
        };
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            child_layout,
            clipped_cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        let bounds = layout.bounds();
        if !self.interactive || bounds.height < 1.0 || self.progress < 0.45 || !cursor.is_over(bounds)
        {
            return mouse::Interaction::None;
        }
        let child_layout = layout.children().next().unwrap();
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            child_layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let child_layout = layout.children().next().unwrap();
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], child_layout, renderer, operation);
    }
}

/// Height of the top/bottom scroll-edge fade strip in logical pixels (matching Tokline's `scroll_fade.rs`).
pub const SCROLL_FADE_HEIGHT: f32 = 22.0;

/// Linear edge fade strength (`0.0` at the end of content, `1.0` once `SCROLL_FADE_HEIGHT` is
/// scrolled out of view) so edge fades emerge smoothly instead of popping on the first pixel.
pub fn scroll_fade_strength(beyond_px: f32) -> f32 {
    (beyond_px / SCROLL_FADE_HEIGHT).clamp(0.0, 1.0)
}

/// Non-interactive vertical edge fade overlay for scrollable lists (matching Tokline `scroll_fade`).
///
/// Paints a 22px gradient from `bg` (at `alpha = strength`) to transparent along the top and/or
/// bottom edges. Captures ZERO pointer/wheel input so clicks and scrolling pass straight through.
pub struct ScrollFadeOverlay {
    bg: Color,
    top_strength: f32,
    bottom_strength: f32,
}

pub fn scroll_fade_overlay<'a, Message: 'a>(
    bg: Color,
    top_strength: f32,
    bottom_strength: f32,
) -> Element<'a, Message> {
    Element::new(ScrollFadeOverlay {
        bg,
        top_strength: top_strength.clamp(0.0, 1.0),
        bottom_strength: bottom_strength.clamp(0.0, 1.0),
    })
}

impl<Message> Widget<Message, Theme, Renderer> for ScrollFadeOverlay {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        _tree: &mut Tree,
        _renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn draw(
        &self,
        _tree: &Tree,
        renderer: &mut Renderer,
        _theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let h = SCROLL_FADE_HEIGHT.min(bounds.height * 0.5);
        if h < 1.0 || bounds.width < 1.0 {
            return;
        }
        use iced::advanced::Renderer as _;

        if self.top_strength > 0.005 {
            let top_rect = Rectangle {
                x: bounds.x,
                y: bounds.y,
                width: bounds.width,
                height: h,
            };
            let grad = Gradient::Linear(
                Linear::new(std::f32::consts::PI)
                    .add_stop(
                        0.0,
                        Color {
                            a: self.top_strength,
                            ..self.bg
                        },
                    )
                    .add_stop(0.65, Color { a: self.top_strength * 0.35, ..self.bg })
                    .add_stop(1.0, Color { a: 0.0, ..self.bg }),
            );
            renderer.fill_quad(
                renderer::Quad {
                    bounds: top_rect,
                    border: Border::default(),
                    shadow: Shadow::default(),
                    snap: true,
                },
                Background::Gradient(grad),
            );
        }

        if self.bottom_strength > 0.005 {
            let bot_rect = Rectangle {
                x: bounds.x,
                y: bounds.y + bounds.height - h,
                width: bounds.width,
                height: h,
            };
            let grad = Gradient::Linear(
                Linear::new(0.0)
                    .add_stop(
                        0.0,
                        Color {
                            a: self.bottom_strength,
                            ..self.bg
                        },
                    )
                    .add_stop(0.65, Color { a: self.bottom_strength * 0.35, ..self.bg })
                    .add_stop(1.0, Color { a: 0.0, ..self.bg }),
            );
            renderer.fill_quad(
                renderer::Quad {
                    bounds: bot_rect,
                    border: Border::default(),
                    shadow: Shadow::default(),
                    snap: true,
                },
                Background::Gradient(grad),
            );
        }
    }
}

/// Formats an integer with ASCII thousands separators (e.g. `5302` -> `"5,302"`).
pub fn format_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn hairline<'a, M: 'a>(col: Color) -> Element<'a, M> {
    container(Space::new().width(Length::Fill).height(1.0))
        .style(move |_| container::Style {
            background: Some(Background::Color(col)),
            ..Default::default()
        })
        .into()
}

pub fn vline<'a, M: 'a>(col: Color) -> Element<'a, M> {
    container(Space::new().width(1.0).height(Length::Fill))
        .style(move |_| container::Style {
            background: Some(Background::Color(col)),
            ..Default::default()
        })
        .into()
}

pub fn card_style(pal: OrbsiPalette) -> container::Style {
    container::Style {
        background: Some(Background::Color(pal.surface_card)),
        border: Border {
            width: 1.0,
            color: pal.border,
            radius: Radius::from(8.0),
        },
        ..Default::default()
    }
}

pub fn banner_box<'a, M: Clone + 'a>(
    is_err: bool,
    msg: impl AsRef<str>,
    pal: OrbsiPalette,
    effective_scale: f32,
    on_dismiss: Option<M>,
) -> Element<'a, M> {
    let fg = if is_err { pal.danger } else { pal.success };
    let lead_icon = if is_err {
        PhosphorIcon::WarningCircleFill
    } else {
        PhosphorIcon::CheckCircleFill
    };
    let mut content = row![
        phosphor(lead_icon, 14.0, effective_scale, fg),
        text(msg.as_ref().to_owned())
            .font(FONT_REGULAR)
            .size(12)
            .line_height(text::LineHeight::Relative(1.5))
            .color(fg)
            .wrapping(text::Wrapping::WordOrGlyph)
            .width(Length::Fill),
    ]
    .spacing(6)
    .align_y(Vertical::Center);

    if let Some(dismiss_msg) = on_dismiss {
        let close_btn = button(
            container(phosphor(PhosphorIcon::XRegular, 12.0, effective_scale, fg))
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(iced::alignment::Horizontal::Center)
                .align_y(Vertical::Center),
        )
        .width(18)
        .height(18)
        .padding(0)
        .style(move |_, status| {
            let bg = match status {
                button::Status::Hovered | button::Status::Pressed => {
                    Some(Background::Color(Color { a: 0.14, ..fg }))
                }
                _ => None,
            };
            button::Style {
                background: bg,
                text_color: fg,
                border: Border {
                    radius: Radius::from(4.0),
                    ..Default::default()
                },
                shadow: Shadow::default(),
                snap: true,
            }
        })
        .on_press(dismiss_msg);
        content = content.push(close_btn);
    }

    container(content)
        .padding([5, 9])
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(Background::Color(if is_err {
                pal.danger_soft
            } else {
                pal.success_soft
            })),
            border: Border {
                radius: Radius::from(6.0),
                ..Default::default()
            },
            ..Default::default()
        })
        .into()
}

pub fn toggle_card<'a, M: Clone + 'a>(
    icon: PhosphorIcon,
    title: &'a str,
    subtitle: &'a str,
    on: bool,
    anim_t: f32,
    pal: OrbsiPalette,
    effective_scale: f32,
    msg: M,
) -> Element<'a, M> {
    let icon_col = if on { pal.accent } else { pal.text_secondary };
    let switch_pill = canvas(ToggleSwitchCanvas {
        progress: anim_t,
        off_bg: pal.toggle_off_bg,
        on_bg: pal.accent,
        is_dark: pal.is_dark,
    })
    .width(36)
    .height(20);

    button(
        row![
            column![
                row![
                    phosphor(icon, 16.0, effective_scale, icon_col),
                    text(title)
                        .font(FONT_SEMIBOLD)
                        .size(14)
                        .color(pal.text_primary),
                ]
                .spacing(6)
                .align_y(Vertical::Center),
                text(subtitle)
                    .font(FONT_REGULAR)
                    .size(12)
                    .color(pal.text_muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(1)
            .width(Length::Fill),
            switch_pill,
        ]
        .spacing(10)
        .align_y(Vertical::Center),
    )
    .padding([5, 10])
    .width(Length::Fill)
    .style(move |_, status| {
        let (bg, bcol) = match status {
            button::Status::Pressed => (
                pal.surface_hover,
                Color { a: 0.72, ..pal.accent },
            ),
            button::Status::Hovered => (
                pal.surface_hover,
                Color {
                    a: if pal.is_dark { 0.55 } else { 0.48 },
                    ..pal.accent
                },
            ),
            _ => (pal.surface_card, pal.border),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: pal.text_primary,
            border: Border {
                width: 1.0,
                color: bcol,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    })
    .on_press(msg)
    .into()
}

pub fn flat_icon_btn_style(
    pal: OrbsiPalette,
    status: button::Status,
    danger_hover: bool,
) -> button::Style {
    let (bg, fg) = match status {
        button::Status::Pressed => {
            if danger_hover {
                (
                    Some(Background::Color(Color {
                        a: if pal.is_dark { 0.34 } else { 0.22 },
                        ..pal.danger
                    })),
                    pal.danger,
                )
            } else {
                (Some(Background::Color(pal.accent_soft)), pal.text_primary)
            }
        }
        button::Status::Hovered => {
            if danger_hover {
                (
                    Some(Background::Color(if pal.is_dark {
                        Color::from_rgba(239.0 / 255.0, 68.0 / 255.0, 68.0 / 255.0, 0.24)
                    } else {
                        Color::from_rgb8(254, 226, 226)
                    })),
                    pal.danger,
                )
            } else {
                (Some(Background::Color(pal.surface_hover)), pal.text_primary)
            }
        }
        button::Status::Disabled => (None, pal.text_muted),
        button::Status::Active => (None, pal.text_secondary),
    };
    button::Style {
        background: bg,
        text_color: fg,
        border: Border {
            radius: Radius::from(6.0),
            ..Default::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn seg_btn_style(pal: OrbsiPalette, active: bool, status: button::Status) -> button::Style {
    let (bg, fg) = if active {
        (
            Some(Background::Color(pal.seg_active_bg)),
            pal.seg_active_text,
        )
    } else {
        match status {
            button::Status::Pressed => (
                Some(Background::Color(if pal.is_dark {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.16)
                } else {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.88)
                })),
                pal.text_primary,
            ),
            button::Status::Hovered => (
                Some(Background::Color(if pal.is_dark {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.11)
                } else {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.72)
                })),
                pal.text_primary,
            ),
            button::Status::Disabled => (None, pal.text_muted),
            button::Status::Active => (None, pal.text_secondary),
        }
    };
    button::Style {
        background: bg,
        text_color: fg,
        border: Border {
            radius: Radius::from(4.5),
            ..Default::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Transparent-active button style paired with `ModeSliderCanvas` (which glides the active pill underneath).
pub fn mode_slider_btn_style(
    pal: OrbsiPalette,
    active: bool,
    status: button::Status,
) -> button::Style {
    let (bg, fg) = if active {
        (None, pal.seg_active_text)
    } else {
        match status {
            button::Status::Pressed => (
                Some(Background::Color(if pal.is_dark {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.16)
                } else {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.85)
                })),
                pal.text_primary,
            ),
            button::Status::Hovered => (
                Some(Background::Color(if pal.is_dark {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.11)
                } else {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.68)
                })),
                pal.text_primary,
            ),
            button::Status::Disabled => (None, pal.text_muted),
            button::Status::Active => (None, pal.text_secondary),
        }
    };
    button::Style {
        background: bg,
        text_color: fg,
        border: Border {
            radius: Radius::from(4.5),
            ..Default::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn small_outline_btn_style(
    pal: OrbsiPalette,
    status: button::Status,
    highlighted: bool,
) -> button::Style {
    let (bg, border_col, fg) = match status {
        button::Status::Disabled => (pal.surface_card, pal.border_subtle, pal.text_muted),
        button::Status::Pressed => (pal.accent_soft, pal.accent, pal.text_primary),
        button::Status::Hovered => (pal.surface_hover, pal.accent, pal.text_primary),
        button::Status::Active => {
            if highlighted {
                (pal.row_selected_bg, pal.accent, pal.accent)
            } else {
                (pal.surface_card, pal.border, pal.text_secondary)
            }
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            width: 1.0,
            color: border_col,
            radius: Radius::from(5.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn primary_btn_style(pal: OrbsiPalette, status: button::Status) -> button::Style {
    let (bg, fg) = match status {
        button::Status::Disabled => (
            Color {
                a: 0.45,
                ..pal.accent
            },
            Color {
                a: 0.85,
                ..Color::WHITE
            },
        ),
        button::Status::Pressed => (
            if pal.is_dark {
                Color::from_rgb8(216, 56, 26)
            } else {
                Color::from_rgb8(24, 65, 184)
            },
            Color::WHITE,
        ),
        button::Status::Hovered => (pal.accent_hover, Color::WHITE),
        button::Status::Active => (pal.accent, Color::WHITE),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            radius: Radius::from(6.0),
            ..Default::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn secondary_btn_style(pal: OrbsiPalette, status: button::Status) -> button::Style {
    let (bg, bcol, fg) = match status {
        button::Status::Disabled => (pal.surface_card, pal.border_subtle, pal.text_muted),
        button::Status::Pressed => (pal.accent_soft, pal.accent, pal.text_primary),
        button::Status::Hovered => (pal.surface_hover, pal.accent, pal.text_primary),
        button::Status::Active => (pal.window_bg, pal.border, pal.text_primary),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            width: 1.0,
            color: bcol,
            radius: Radius::from(6.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn node_row_style(pal: OrbsiPalette, active: bool, status: button::Status) -> button::Style {
    let bg = if active {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if pal.is_dark {
                    Color::from_rgb8(42, 26, 26)
                } else {
                    Color::from_rgb8(224, 236, 255)
                }
            }
            _ => pal.row_selected_bg,
        }
    } else {
        match status {
            button::Status::Pressed => pal.accent_soft,
            button::Status::Hovered => pal.surface_hover,
            _ => pal.window_bg,
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: pal.text_primary,
        border: Border::default(),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn tokline_segment_style(
    pal: OrbsiPalette,
    radius: Radius,
    active: bool,
    enabled: bool,
    status: button::Status,
) -> button::Style {
    let (bg, fg) = if !enabled {
        (
            None,
            Color {
                a: if pal.is_dark { 0.36 } else { 0.42 },
                ..pal.text_muted
            },
        )
    } else if active {
        (
            Some(Background::Color(Color {
                a: if pal.is_dark { 0.22 } else { 0.14 },
                ..pal.accent
            })),
            pal.accent,
        )
    } else {
        match status {
            button::Status::Pressed => (
                Some(Background::Color(Color {
                    a: if pal.is_dark { 0.28 } else { 0.19 },
                    ..pal.accent
                })),
                pal.text_primary,
            ),
            button::Status::Hovered => (
                Some(Background::Color(if pal.is_dark {
                    Color::from_rgb8(38, 46, 64)
                } else {
                    Color::from_rgb8(232, 240, 252)
                })),
                pal.text_primary,
            ),
            _ => (None, pal.text_primary),
        }
    };
    button::Style {
        background: bg,
        text_color: fg,
        border: Border {
            width: 0.0,
            color: Color::TRANSPARENT,
            radius,
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn custom_input_style(pal: OrbsiPalette, status: text_input::Status) -> text_input::Style {
    let (bg, border_col, value_col) = match status {
        text_input::Status::Disabled => (pal.surface_card, pal.border_subtle, pal.text_muted),
        text_input::Status::Focused { .. } => (pal.input_bg, pal.accent, pal.text_primary),
        text_input::Status::Hovered => (pal.input_bg, pal.text_muted, pal.text_primary),
        text_input::Status::Active => (pal.input_bg, pal.border, pal.text_primary),
    };
    text_input::Style {
        background: Background::Color(bg),
        border: Border {
            width: 1.0,
            color: border_col,
            radius: Radius::from(6.0),
        },
        icon: pal.text_muted,
        placeholder: pal.text_muted,
        value: value_col,
        selection: pal.accent_soft,
    }
}

pub fn thin_v_scroll() -> scrollable::Direction {
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(4)
            .scroller_width(4)
            .margin(1),
    )
}

pub fn thin_scrollbar_style(pal: OrbsiPalette) -> scrollable::Style {
    let rail = scrollable::Rail {
        background: None,
        border: Border::default(),
        scroller: scrollable::Scroller {
            background: Background::Color(Color {
                a: 0.35,
                ..pal.text_muted
            }),
            border: Border {
                radius: Radius::from(99.0),
                ..Default::default()
            },
        },
    };
    scrollable::Style {
        container: container::Style::default(),
        vertical_rail: rail,
        horizontal_rail: rail,
        gap: None,
        auto_scroll: scrollable::AutoScroll {
            background: Background::Color(pal.surface_card),
            border: Border {
                width: 1.0,
                color: pal.border,
                radius: Radius::from(99.0),
            },
            shadow: Shadow::default(),
            icon: pal.text_secondary,
        },
    }
}

pub fn infer_name_from_url(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            return host.to_string();
        }
    }
    "远程订阅".to_string()
}

pub fn format_speed(bps: u64) -> String {
    let (num, unit) = format_speed_parts(bps);
    format!("{num} {unit}")
}

/// Splits throughput into a compact figure (`<= 4` chars, e.g. `"0"`, `"17"`, `"12.4"`, `"512"`)
/// and unit (`"B/s"`, `"KB/s"`, `"MB/s"`, `"GB/s"`) for two-tone typography in the compact mini bar.
pub fn format_speed_parts(bps: u64) -> (String, &'static str) {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;
    if bps < KB {
        (bps.to_string(), "B/s")
    } else if bps < 100 * KB {
        let kb = bps as f64 / KB as f64;
        if kb < 10.0 {
            (format!("{kb:.1}"), "KB/s")
        } else {
            (format!("{}", kb.round() as u64), "KB/s")
        }
    } else if bps < MB {
        (format!("{}", bps / KB), "KB/s")
    } else if bps < 100 * MB {
        (format!("{:.1}", bps as f64 / MB as f64), "MB/s")
    } else if bps < GB {
        (format!("{}", bps / MB), "MB/s")
    } else {
        (format!("{:.1}", bps as f64 / GB as f64), "GB/s")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Visual-width truncation calibrated for proportional `Microsoft YaHei UI` (in tenths of a
/// lowercase ASCII width so wide uppercase letters like `W`/`M`/`S` never overflow narrow slots).
/// `max_units` keeps the familiar half-CJK scale (e.g. `20` ≈ 10 CJK, ~15 uppercase, ~20 lowercase).
pub fn truncate_visual(s: &str, max_units: usize) -> String {
    let limit = max_units * 10;
    let total: usize = s.chars().map(char_visual_tenths).sum();
    if total <= limit {
        return s.to_string();
    }
    let budget = limit.saturating_sub(14);
    let mut used = 0usize;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let w = char_visual_tenths(ch);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

fn char_visual_tenths(ch: char) -> usize {
    let cp = ch as u32;
    if ch.is_ascii_uppercase() {
        13
    } else if matches!(ch, ' ' | '.' | ',' | ':' | ';' | '\'' | '!' | '|' | 'i' | 'l' | 'I' | '·' | '•')
    {
        6
    } else if ch.is_ascii() || matches!(ch, '—' | '–' | '…') {
        10
    } else if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0x1F300..=0x1FAFF).contains(&cp)
        || (0x20000..=0x2FFFD).contains(&cp)
    {
        20
    } else {
        10
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_visual_respects_cjk_and_ascii_widths() {
        assert_eq!(truncate_visual("Singapore 01", 22), "Singapore 01");
        assert_eq!(truncate_visual("US · Silicon Valley 01", 22), "US · Silicon Valley 01");
        assert_eq!(truncate_visual("日本 · 东京高速节点 01", 22), "日本 · 东京高速节点 01");
        let upper = truncate_visual("US-SILICON-VALLEY-PREMIUM-GIA-02", 20);
        assert!(upper.ends_with('…'));
        assert!(upper.chars().map(char_visual_tenths).sum::<usize>() <= 200);
        let clipped = truncate_visual("超长中文节点名称测试一下会不会越界", 16);
        assert!(clipped.ends_with('…'));
        assert!(clipped.chars().map(char_visual_tenths).sum::<usize>() <= 160);
    }
}
