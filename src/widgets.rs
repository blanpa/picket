//! Building blocks of the window and their style.
//!
//! The rule behind them: colour is for what needs attention. A page starts with its answer
//! (`StatusCard`), then comes what there is to do, then everything else.

use crate::i18n::tr;
use adw::prelude::*;
use std::cell::Cell;

pub const CSS: &str = "
.fw-status { padding: 18px 20px; }
.fw-status .fw-title { font-size: 1.45em; font-weight: 800; }
.fw-symbol { min-width: 52px; min-height: 52px; border-radius: 99px; -gtk-icon-size: 26px; }
.fw-status.fw-good { background-image: linear-gradient(alpha(@success_color, 0.07), alpha(@success_color, 0.07)); }
.fw-status.fw-warn { background-image: linear-gradient(alpha(@warning_color, 0.09), alpha(@warning_color, 0.09)); }
.fw-status.fw-bad { background-image: linear-gradient(alpha(@error_color, 0.11), alpha(@error_color, 0.11)); }
.fw-calm .fw-symbol { background: alpha(currentColor, 0.10); }
.fw-good .fw-symbol { color: @success_color; background: alpha(@success_color, 0.16); }
.fw-warn .fw-symbol { color: @warning_color; background: alpha(@warning_color, 0.18); }
.fw-bad .fw-symbol { color: @error_color; background: alpha(@error_color, 0.18); }
.fw-zone { padding: 10px 14px; }
.fw-zone .fw-number { font-size: 1.5em; font-weight: 800; }
.fw-cards > flowboxchild { padding: 0; border-radius: 12px; }
.fw-cards > flowboxchild:hover { background: none; }
.fw-cards > flowboxchild:hover .card { background-color: alpha(currentColor, 0.09); }
.fw-zone.fw-selected { box-shadow: inset 0 0 0 2px @accent_color; }
.fw-tag { padding: 2px 10px; border-radius: 99px; font-size: 0.82em; font-weight: 700; }
.fw-tag.error { color: @error_color; background: alpha(@error_color, 0.14); }
.fw-tag.warning { color: @warning_color; background: alpha(@warning_color, 0.16); }
.fw-tag.success { color: @success_color; background: alpha(@success_color, 0.14); }
.fw-quiet { color: alpha(currentColor, 0.65); }
.fw-tag.fw-quiet { background: alpha(currentColor, 0.10); }
.fw-unknown, .fw-z-internet { color: #9141ac; }
.fw-tag.fw-unknown, .fw-tag.fw-z-internet { background: alpha(#9141ac, 0.16); }
.fw-z-lan { color: #1c8f96; }
.fw-tag.fw-z-lan { background: alpha(#1c8f96, 0.16); }
.fw-z-vpn { color: #3584e4; }
.fw-tag.fw-z-vpn { background: alpha(#3584e4, 0.16); }
.fw-z-container { color: #a5732a; }
.fw-tag.fw-z-container { background: alpha(#a5732a, 0.18); }
.fw-dark .fw-unknown, .fw-dark .fw-z-internet { color: #dc8add; }
.fw-dark .fw-tag.fw-unknown, .fw-dark .fw-tag.fw-z-internet { background: alpha(#dc8add, 0.18); }
.fw-dark .fw-z-lan { color: #5fd3d9; }
.fw-dark .fw-tag.fw-z-lan { background: alpha(#5fd3d9, 0.16); }
.fw-dark .fw-z-vpn { color: #99c1f1; }
.fw-dark .fw-tag.fw-z-vpn { background: alpha(#99c1f1, 0.16); }
.fw-dark .fw-z-container { color: #e6c07b; }
.fw-dark .fw-tag.fw-z-container { background: alpha(#e6c07b, 0.16); }
.fw-badge { min-width: 18px; padding: 1px 6px; border-radius: 99px; font-size: 0.8em; font-weight: 700; }
.fw-badge.error { color: white; background: @error_bg_color; }
.fw-badge.warning { color: @warning_color; background: alpha(@warning_color, 0.18); }
";

pub fn tag(text: &str, css: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(tr(text).as_str()));
    l.add_css_class("fw-tag");
    l.add_css_class(css);
    l.set_valign(gtk::Align::Center);
    l
}

/// A coloured symbol in front of a row. The colour alone says nothing to a screen reader,
/// or to somebody who cannot tell the colours apart: `meaning` puts it into words.
pub fn symbol(icon: &str, css: &str, meaning: &str) -> gtk::Image {
    let img = gtk::Image::from_icon_name(icon);
    img.add_css_class(css);
    if !meaning.is_empty() {
        let meaning = tr(meaning);
        img.set_tooltip_text(Some(meaning.as_str()));
        img.update_property(&[gtk::accessible::Property::Label(meaning.as_str())]);
    }
    img
}

pub fn info_row(title: &str, subtitle: &str) -> adw::ActionRow {
    let row = adw::ActionRow::new();
    row.set_use_markup(false);
    row.set_title(tr(title).as_str());
    row.set_subtitle(tr(subtitle).as_str());
    row
}

/// One paragraph of an opened row.
pub struct Block<'a> {
    pub heading: &'a str,
    pub text: &'a str,
    /// Output of a tool: fixed-width, and can be selected to copy it.
    pub raw: bool,
}

/// Paragraphs with small headings, as one row inside an expander row.
pub fn blocks_row(blocks: &[Block]) -> gtk::ListBoxRow {
    let column = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(14).margin_top(14).margin_bottom(14).margin_start(14).margin_end(14).build();
    for b in blocks {
        let part = gtk::Box::new(gtk::Orientation::Vertical, 4);
        if !b.heading.is_empty() {
            let heading = gtk::Label::builder().label(tr(b.heading).as_str()).xalign(0.0).build();
            heading.add_css_class("caption-heading");
            heading.add_css_class("dim-label");
            part.append(&heading);
        }
        let text = gtk::Label::builder()
            .label(tr(b.text).as_str())
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .xalign(0.0)
            .selectable(b.raw)
            .build();
        if b.raw {
            text.add_css_class("monospace");
            text.add_css_class("caption");
        }
        part.append(&text);
        column.append(&part);
    }
    gtk::ListBoxRow::builder().child(&column).activatable(false).selectable(false).build()
}

pub fn command_row(cmd: &str, toasts: &adw::ToastOverlay) -> adw::ActionRow {
    let row = adw::ActionRow::new();
    row.set_use_markup(false);
    row.set_title(tr(cmd).as_str());
    row.set_title_lines(0);
    row.add_css_class("monospace");
    let btn = icon_button("edit-copy-symbolic", "Befehl kopieren");
    let (cmd, toasts) = (cmd.to_string(), toasts.clone());
    btn.connect_clicked(move |b| {
        b.clipboard().set_text(&cmd);
        toasts.add_toast(adw::Toast::new(tr("Befehl in die Zwischenablage kopiert").as_str()));
    });
    row.add_suffix(&btn);
    row.set_activatable_widget(Some(&btn));
    row
}

pub fn icon_button(icon: &str, tooltip: &str) -> gtk::Button {
    let btn = gtk::Button::from_icon_name(icon);
    btn.add_css_class("flat");
    btn.set_valign(gtk::Align::Center);
    btn.set_tooltip_text(Some(tr(tooltip).as_str()));
    btn
}

/// A button at the end of a row or in the corner of a group.
pub fn button(label: &str) -> gtk::Button {
    gtk::Button::builder().label(tr(label).as_str()).valign(gtk::Align::Center).build()
}

/// "?" that opens the long explanation. The page itself keeps one line.
pub fn help(text: &str) -> gtk::MenuButton {
    let label = gtk::Label::builder().label(tr(text).as_str()).wrap(true).max_width_chars(46).xalign(0.0).margin_top(8).margin_bottom(8).margin_start(8).margin_end(8).build();
    let popover = gtk::Popover::new();
    popover.set_child(Some(&label));
    let button = gtk::MenuButton::builder().icon_name("help-about-symbolic").popover(&popover).valign(gtk::Align::Center).tooltip_text(tr("Erklärung").as_str()).build();
    button.add_css_class("flat");
    button.add_css_class("circular");
    button
}

pub fn group(title: &str, description: Option<&str>) -> adw::PreferencesGroup {
    let g = adw::PreferencesGroup::new();
    g.set_title(tr(title).as_str());
    g.set_description(description.map(tr).as_deref());
    g
}

// ------------------------------------------------------------ status card

#[derive(Clone, Copy, PartialEq)]
pub enum Tone {
    /// Nothing to judge: ready, running, not known yet.
    Calm,
    Good,
    Warn,
    Bad,
}

impl Tone {
    fn css(self) -> &'static str {
        match self {
            Tone::Calm => "fw-calm",
            Tone::Good => "fw-good",
            Tone::Warn => "fw-warn",
            Tone::Bad => "fw-bad",
        }
    }
}

/// The answer at the top of a page: a symbol, one sentence, and what can be done about it.
#[derive(Clone)]
pub struct StatusCard {
    pub root: gtk::Box,
    icon: gtk::Image,
    spinner: gtk::Spinner,
    title: gtk::Label,
    subtitle: gtk::Label,
    actions: gtk::Box,
    tone: std::rc::Rc<Cell<Tone>>,
}

impl StatusCard {
    pub fn new(icon: &str, title: &str, subtitle: &str) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Horizontal, 16);
        for class in ["card", "fw-status", Tone::Calm.css()] {
            root.add_css_class(class);
        }
        let image = gtk::Image::from_icon_name(icon);
        let spinner = gtk::Spinner::new();
        for w in [image.upcast_ref::<gtk::Widget>(), spinner.upcast_ref()] {
            w.add_css_class("fw-symbol");
            w.set_valign(gtk::Align::Center);
            w.set_halign(gtk::Align::Start);
            root.append(w);
        }
        spinner.set_visible(false);
        let label = |text: &str| gtk::Label::builder().label(tr(text).as_str()).xalign(0.0).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).build();
        let (title, subtitle) = (label(title), label(subtitle));
        title.add_css_class("fw-title");
        subtitle.add_css_class("dim-label");
        let text = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(2).hexpand(true).valign(gtk::Align::Center).build();
        text.append(&title);
        text.append(&subtitle);
        root.append(&text);
        let actions = gtk::Box::builder().orientation(gtk::Orientation::Horizontal).spacing(8).valign(gtk::Align::Center).visible(false).build();
        root.append(&actions);
        StatusCard { root, icon: image, spinner, title, subtitle, actions, tone: std::rc::Rc::new(Cell::new(Tone::Calm)) }
    }

    pub fn add_action(&self, widget: &impl IsA<gtk::Widget>) {
        self.actions.append(widget);
        self.actions.set_visible(true);
    }

    pub fn set_title(&self, text: &str) {
        self.title.set_label(tr(text).as_str());
    }

    pub fn set_subtitle(&self, text: &str) {
        self.subtitle.set_label(tr(text).as_str());
        self.subtitle.set_visible(!text.is_empty());
    }

    pub fn set_icon(&self, icon: &str) {
        self.icon.set_icon_name(Some(icon));
    }

    pub fn set_tone(&self, tone: Tone) {
        self.root.remove_css_class(self.tone.replace(tone).css());
        self.root.add_css_class(tone.css());
    }

    /// While something runs, the symbol gives way to a spinner.
    pub fn set_busy(&self, busy: bool) {
        self.spinner.set_visible(busy);
        self.spinner.set_spinning(busy);
        self.icon.set_visible(!busy);
    }
}

// ------------------------------------------------------------- zone cards

/// A number with its caption that can be clicked to filter by it.
pub struct ZoneCard {
    pub root: gtk::Box,
    pub number: gtk::Label,
}

pub fn zone_card(caption: &str, css: &str) -> ZoneCard {
    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    root.add_css_class("card");
    root.add_css_class("fw-zone");
    let number = gtk::Label::builder().label("–").xalign(0.0).build();
    number.add_css_class("fw-number");
    number.add_css_class(css);
    let caption = gtk::Label::builder().label(tr(caption).as_str()).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).build();
    caption.add_css_class("caption");
    root.append(&number);
    root.append(&caption);
    ZoneCard { root, number }
}

/// A row of cards that wraps onto several lines in a narrow window.
pub fn card_flow() -> gtk::FlowBox {
    let flow = gtk::FlowBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .homogeneous(true)
        .column_spacing(8)
        .row_spacing(8)
        .min_children_per_line(2)
        .max_children_per_line(5)
        .activate_on_single_click(true)
        .build();
    flow.add_css_class("fw-cards");
    flow
}

// ------------------------------------------------------------------ pages

/// A scrolling page of groups.
pub struct Page {
    pub scroller: gtk::ScrolledWindow,
    pub body: gtk::Box,
}

/// `wide` is for diagrams and tables. Lists stay narrower: in a long line the eye loses the
/// way from the title on the left to the button on the right.
pub fn page(wide: bool) -> Page {
    let body = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(24).margin_top(24).margin_bottom(32).margin_start(16).margin_end(16).build();
    let width = if wide { 1240 } else { 880 };
    let clamp = adw::Clamp::builder().maximum_size(width).tightening_threshold(width - 200).child(&body).build();
    let scroller = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&clamp).build();
    Page { scroller, body }
}

/// A box for groups that come and go. Hidden while empty, so it leaves no gap.
pub fn slot() -> gtk::Box {
    gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(24).visible(false).build()
}

pub fn fill(slot: &gtk::Box, groups: &[adw::PreferencesGroup]) {
    while let Some(child) = slot.first_child() {
        slot.remove(&child);
    }
    for g in groups {
        slot.append(g);
    }
    slot.set_visible(!groups.is_empty());
}

/// Tabs for a stack. Scrolls sideways where the window is too narrow for all of them.
pub fn tabs(stack: &gtk::Stack) -> gtk::ScrolledWindow {
    let switcher = gtk::StackSwitcher::builder().stack(stack).halign(gtk::Align::Center).build();
    gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::External)
        .vscrollbar_policy(gtk::PolicyType::Never)
        .propagate_natural_width(true)
        .propagate_natural_height(true)
        .halign(gtk::Align::Center)
        .child(&switcher)
        .build()
}
