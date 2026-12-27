use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use trans_state::extract_repo_with_registry;
use trans_state::frontend::{FrontendRegistry, LanguageFrontend};
use trans_state::frontends::gui_gtk::GuiGtkFrontend;
use trans_state::schema::{
    ConditionGuard, EffectOp, Outcome, Reversibility, Surface, TransitionLibrary,
};
use trans_state::vocab::validate_predicate;
use trans_state::yaml::to_canonical_yaml;

static NEXT_TMP_ID: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "trans_state_gui_gtk_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write fixture file");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn gtk_registry() -> FrontendRegistry {
    let mut reg = FrontendRegistry::empty();
    reg.register(Box::new(GuiGtkFrontend));
    reg
}

fn extract_gtk(root: &Path, app: &str) -> TransitionLibrary {
    let reg = gtk_registry();
    extract_repo_with_registry(&reg, root, None, Some(app)).expect("gui-gtk extraction succeeds")
}

fn assert_all_guards_valid(lib: &TransitionLibrary) {
    for action in &lib.actions {
        for br in &action.branches {
            for g in &br.guards {
                assert!(
                    validate_predicate(&g.predicate, &g.value),
                    "invalid guard in {}:{} -> {} = {}",
                    action.action,
                    br.id,
                    g.predicate,
                    g.value
                );
            }
        }
    }
}

fn has_guard(guards: &[ConditionGuard], pred: &str, val: serde_json::Value) -> bool {
    guards.iter().any(|g| g.predicate == pred && g.value == val)
}

#[test]
fn gtk4_libadwaita_c_app_extracts_ui_actions_guards_dbus_and_not_mapped() {
    let tmp = TempDir::new("gtk4_c_app");
    tmp.write(
        "data/window.ui",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<interface>
  <template class="FilesWindow" parent="AdwApplicationWindow">
    <property name="title">Files</property>
    <child>
      <object class="GtkBox">
        <child>
          <object class="GtkButton" id="delete_btn">
            <property name="label">_Delete Permanently</property>
            <signal name="clicked" handler="on_delete_clicked"/>
          </object>
        </child>
        <child>
          <object class="AdwActionRow" id="trash_row">
            <property name="title">Move to _Trash</property>
            <property name="action-name">win.trash</property>
          </object>
        </child>
        <child>
          <object class="AdwSwitchRow" id="dark_mode_switch">
            <property name="title">_Dark Mode</property>
            <signal name="notify::active" handler="on_dark_mode_toggled"/>
          </object>
        </child>
        <child>
          <object class="GtkButton" id="ghost_btn">
            <property name="label">_Missing Handler</property>
            <signal name="clicked" handler="on_nonexistent_clicked"/>
          </object>
        </child>
      </object>
    </child>
  </template>
</interface>
"#,
    );

    tmp.write(
        "src/window.c",
        r#"#include <adwaita.h>
#include <gtk/gtk.h>

static void on_delete_response(GObject *src, GAsyncResult *res, gpointer user_data) {
    const char *resp = adw_alert_dialog_choose_finish(ADW_ALERT_DIALOG(src), res);
    if (g_strcmp0(resp, "delete") != 0)
        return;
    g_file_delete(self->selected_file, NULL, NULL);
}

static void on_delete_clicked(GtkButton *btn, FilesWindow *self) {
    AdwAlertDialog *dialog = ADW_ALERT_DIALOG(adw_alert_dialog_new("Delete permanently?", NULL));
    adw_alert_dialog_choose(dialog, GTK_WIDGET(self), NULL, on_delete_response, self);
}

static void on_trash_action(GSimpleAction *action, GVariant *param, gpointer user_data) {
    FilesWindow *self = user_data;
    g_file_trash(self->selected_file, NULL, NULL);
    adw_toast_overlay_add_toast(self->toast_overlay, adw_toast_new("Moved to trash"));
}

static void on_dark_mode_toggled(GObject *obj, GParamSpec *pspec, gpointer user_data) {
    FilesWindow *self = user_data;
    g_settings_set_boolean(self->settings, "dark-mode", TRUE);
    g_dbus_proxy_call(self->proxy, "org.freedesktop.systemd1", "RestartUnit", NULL, G_DBUS_CALL_FLAGS_NONE, -1, NULL, NULL, NULL);
}

static const GActionEntry win_entries[] = {
    { "trash", on_trash_action, NULL, NULL, NULL },
};
"#,
    );

    let fe = GuiGtkFrontend;
    assert!(fe.supports(tmp.path()));

    let lib = extract_gtk(tmp.path(), "gnome-files-fixture");
    assert_eq!(lib.frontends, vec!["gui-gtk".to_string()]);
    assert_all_guards_valid(&lib);

    // 1. Delete Permanently button: mnemonic stripped, confirm_cancelled noop, accepted irreversible DELETE fs:...
    let del_act = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.selector == "delete_btn"))
        .expect("delete_btn action extracted");
    let del_trig = &del_act.triggers[0];
    assert_eq!(del_trig.surface, Surface::Ui);
    assert_eq!(del_trig.role.as_deref(), Some("button"));
    assert_eq!(del_trig.label.as_deref(), Some("Delete Permanently"));
    assert_eq!(del_trig.context.as_deref(), Some("FilesWindow"));
    assert_eq!(del_trig.event, "clicked");

    assert!(
        del_act.branches.iter().any(|b| {
            b.id == "confirm_cancelled"
                && has_guard(&b.guards, "user.confirm_dialog", json!("cancelled"))
                && b.outcome == Outcome::Noop
                && b.effects.is_empty()
        }),
        "expected confirm_cancelled noop branch, got {:?}",
        del_act.branches
    );

    assert!(
        del_act.branches.iter().any(|b| {
            has_guard(&b.guards, "user.confirm_dialog", json!("accepted"))
                && b.effects.iter().any(|e| {
                    e.op == EffectOp::Delete
                        && e.target.starts_with("fs:")
                        && e.reversible == Reversibility::No
                        && e.evidence.iter().any(|ev| ev == "src/window.c:8")
                })
        }),
        "expected accepted irreversible DELETE fs:... branch, got {:?}",
        del_act.branches
    );

    // 2. Move to Trash action via GActionEntry -> UPDATE fs:trash/... + UI_NOTIFY
    let trash_act = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.selector == "trash_row"))
        .expect("trash_row action extracted");
    let trash_trig = &trash_act.triggers[0];
    assert_eq!(trash_trig.role.as_deref(), Some("menuitem"));
    assert_eq!(trash_trig.label.as_deref(), Some("Move to Trash"));
    assert!(
        trash_act.branches.iter().any(|b| {
            b.effects.iter().any(|e| {
                e.op == EffectOp::Update
                    && e.target.starts_with("fs:trash/")
                    && e.reversible == Reversibility::Yes
            }) && b.effects.iter().any(|e| e.op == EffectOp::UiNotify)
        }),
        "expected trash UPDATE + UI_NOTIFY, got {:?}",
        trash_act.branches
    );

    // 3. Settings switch -> GSettings write + D-Bus PUBLISH
    let sw_act = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.selector == "dark_mode_switch"))
        .expect("dark_mode_switch action extracted");
    assert_eq!(sw_act.triggers[0].role.as_deref(), Some("switch"));
    assert_eq!(sw_act.triggers[0].label.as_deref(), Some("Dark Mode"));
    assert!(
        sw_act.branches.iter().any(|b| {
            b.effects.iter().any(|e| {
                e.op == EffectOp::Update && e.target == "config:gsettings/dark-mode"
            }) && b.effects.iter().any(|e| {
                e.op == EffectOp::Publish
                    && e.target == "dbus:org.freedesktop.systemd1/RestartUnit"
            })
        }),
        "expected GSettings write + D-Bus PUBLISH, got {:?}",
        sw_act.branches
    );

    // 4. Unresolved .ui signal handler -> explicit not_mapped
    assert!(
        lib.not_mapped.iter().any(|nm| {
            nm.selector == "ghost_btn"
                && nm.evidence == "data/window.ui:28"
                && nm.reason.contains("on_nonexistent_clicked")
        }),
        "expected unresolved ghost_btn in not_mapped, got {:?}",
        lib.not_mapped
    );
}

#[test]
fn blueprint_and_pygobject_fixture_extracts_file_dialog_and_simple_action() {
    let tmp = TempDir::new("blp_py");
    tmp.write(
        "data/window.blp",
        r#"using Gtk 4.0;
using Adw 1;

template $NotesWindow : Adw.ApplicationWindow {
  Gtk.Button export_btn {
    label: _("_Export Notes");
    clicked => $on_export_clicked();
  }

  Adw.ActionRow trash_note_row {
    title: _("Move Note to _Trash");
    action-name: "win.trash-note";
  }

  Adw.SwitchRow autosave_row {
    title: _("_Autosave");
    notify::active => $on_autosave_changed();
  }
}
"#,
    );

    tmp.write(
        "src/window.py",
        r#"import gi
from gi.repository import (
    Adw,
    Gio,
    Gtk,
)

class NotesWindow(Adw.ApplicationWindow):
    def __init__(self):
        self.settings = Gio.Settings.new("org.example.Notes")
        trash_action = Gio.SimpleAction.new("trash-note", None)
        trash_action.connect("activate", self.on_trash_note)
        save_btn = Gtk.Button(label="_Quick Save")
        save_btn.connect("clicked", self.on_quick_save)

    def on_export_clicked(self, button):
        dialog = Gtk.FileDialog()
        dialog.save(self, None, self.on_export_finish)

    def on_export_finish(self, dialog, result):
        path = "/tmp/notes-export.txt"
        write_text(path)

    def on_trash_note(self, action, param):
        self.active_file.trash(None)

    def on_autosave_changed(self, row, pspec):
        self.settings.set_boolean("autosave", True)

    def on_quick_save(self, button):
        if not self.buffer.is_modified():
            return
        self.active_file.write_text("content")
"#,
    );

    let fe = GuiGtkFrontend;
    assert!(fe.supports(tmp.path()));

    let lib = extract_gtk(tmp.path(), "notes-py");
    assert_all_guards_valid(&lib);

    // Export button -> file_dialog_guard + fs write
    let export_act = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.selector == "export_btn"))
        .expect("export_btn action extracted");
    assert_eq!(export_act.triggers[0].label.as_deref(), Some("Export Notes"));
    assert_eq!(export_act.triggers[0].context.as_deref(), Some("NotesWindow"));
    assert!(export_act.branches.iter().any(|b| {
        b.id == "file_dialog_cancelled"
            && has_guard(&b.guards, "user.file_dialog", json!("cancelled"))
            && b.outcome == Outcome::Noop
    }));
    assert!(export_act.branches.iter().any(|b| {
        has_guard(&b.guards, "user.file_dialog", json!("selected"))
            && b.effects.iter().any(|e| {
                e.op == EffectOp::Update && e.target.starts_with("fs:")
            })
    }));

    // SimpleAction linked to Blueprint Adw.ActionRow
    let trash_act = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.selector == "trash_note_row"))
        .expect("trash_note_row action extracted");
    assert_eq!(trash_act.triggers[0].role.as_deref(), Some("menuitem"));
    assert_eq!(
        trash_act.triggers[0].label.as_deref(),
        Some("Move Note to Trash")
    );
    assert!(trash_act.branches.iter().any(|b| {
        b.effects.iter().any(|e| {
            e.op == EffectOp::Update
                && e.target.starts_with("fs:trash/")
                && e.reversible == Reversibility::Yes
        })
    }));

    // Blueprint Adw.SwitchRow -> GSettings write
    let auto_act = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.selector == "autosave_row"))
        .expect("autosave_row action extracted");
    assert_eq!(auto_act.triggers[0].role.as_deref(), Some("switch"));
    assert!(auto_act.branches.iter().any(|b| {
        b.effects
            .iter()
            .any(|e| e.target == "config:gsettings/autosave")
    }));

    // Programmatic Python Gtk.Button -> ui.document_modified guard
    let save_act = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.selector == "save_btn"))
        .expect("save_btn action extracted");
    assert_eq!(save_act.triggers[0].label.as_deref(), Some("Quick Save"));
    assert!(save_act.branches.iter().any(|b| {
        has_guard(&b.guards, "ui.document_modified", json!(false)) && b.outcome == Outcome::Noop
    }));
}

#[test]
fn supports_rejects_qt_ui_trans_state_itself_and_commented_gtk_headers() {
    let fe = GuiGtkFrontend;

    // 1. Qt Designer .ui file must NOT match
    let qt_tmp = TempDir::new("qt_ui");
    qt_tmp.write(
        "ui/mainwindow.ui",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ui version="4.0">
  <class>MainWindow</class>
  <widget class="QMainWindow" name="MainWindow">
    <widget class="QPushButton" name="deleteButton">
      <property name="text"><string>&amp;Delete</string></property>
    </widget>
  </widget>
</ui>
"#,
    );
    assert!(!fe.supports(qt_tmp.path()), "Qt .ui file must not match gui-gtk");

    // 2. trans-state repo itself must NOT match
    let self_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!fe.supports(self_root), "trans-state itself must not match gui-gtk");

    // 3. Commented-out #include <gtk/gtk.h> and string literals must NOT match
    let commented = TempDir::new("commented_gtk");
    commented.write(
        "src/main.c",
        r##"// #include <gtk/gtk.h>
/*
 * #include <adwaita.h>
 * GActionEntry fake[] = { { "x", NULL } };
 * gtk_widget_class_install_action(cls, "win.x", NULL, fn);
 */
int main(void) {
    const char *s = "#include <gtk/gtk.h>";
    (void)s;
    return 0;
}
"##,
    );
    assert!(
        !fe.supports(commented.path()),
        "commented-out GTK headers must not match gui-gtk"
    );
}

#[test]
fn install_action_unknown_condition_subprocess_and_determinism() {
    let tmp = TempDir::new("extra_c");
    tmp.write(
        "src/app.c",
        r#"#include <gtk/gtk.h>

static void on_launch(GtkWidget *w, const char *action, GVariant *param) {
    if (custom_policy_check(w)) {
        return;
    }
    g_subprocess_new(G_SUBPROCESS_FLAGS_NONE, NULL, "notify-send", "Done", NULL);
}

static void on_purge(GtkWidget *w, const char *action, GVariant *param) {
    if (g_file_delete(target_file, NULL, NULL)) {
        gdk_clipboard_set_text(clip, "deleted");
    }
}

static void my_win_class_init(MyWinClass *klass) {
    GtkWidgetClass *wc = GTK_WIDGET_CLASS(klass);
    gtk_widget_class_install_action(wc, "win.launch", NULL, on_launch);
    gtk_widget_class_install_action(wc, "win.purge", NULL, on_purge);
    g_signal_connect(btn, "clicked", G_CALLBACK(missing_cb), NULL);
}
"#,
    );

    let lib1 = extract_gtk(tmp.path(), "det-app");
    let lib2 = extract_gtk(tmp.path(), "det-app");
    assert_all_guards_valid(&lib1);

    let launch = lib1
        .actions
        .iter()
        .find(|a| a.action == "ui.win_launch")
        .expect("win.launch action extracted");
    assert!(launch.branches.iter().any(|b| {
        b.guards.iter().any(|g| g.predicate == "UNKNOWN_CONDITION")
    }));
    assert!(launch.branches.iter().any(|b| {
        b.effects
            .iter()
            .any(|e| e.op == EffectOp::Create && e.target == "proc:notify-send")
    }));

    assert!(lib1
        .not_mapped
        .iter()
        .any(|nm| nm.selector == "btn" && nm.reason.contains("missing_cb")));

    let yaml1 = to_canonical_yaml(&lib1);
    let yaml2 = to_canonical_yaml(&lib2);
    assert_eq!(yaml1, yaml2, "canonical YAML must be byte-identical across runs");
}
