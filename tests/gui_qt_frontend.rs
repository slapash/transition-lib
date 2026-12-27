use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use trans_state::extract_repo_with_registry;
use trans_state::frontend::{FrontendRegistry, LanguageFrontend};
use trans_state::frontends::gui_qt::GuiQtFrontend;
use trans_state::schema::{EffectOp, Reversibility, Scope, Surface, TimingPhase, TransitionLibrary};
use trans_state::vocab::validate_predicate;

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trans_state_gui_qt_{label}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn qt_registry() -> FrontendRegistry {
    let mut reg = FrontendRegistry::empty();
    reg.register(Box::new(GuiQtFrontend));
    reg
}

fn assert_all_guards_valid(lib: &TransitionLibrary) {
    for action in &lib.actions {
        for branch in &action.branches {
            for guard in &branch.guards {
                assert!(
                    validate_predicate(&guard.predicate, &guard.value),
                    "invalid guard predicate in {} / {}: {} = {}",
                    action.action,
                    branch.id,
                    guard.predicate,
                    guard.value
                );
            }
        }
    }
}

fn assert_deterministic(reg: &FrontendRegistry, root: &Path) {
    let lib1 = extract_repo_with_registry(reg, root, None, Some("qt-test")).expect("run 1");
    let lib2 = extract_repo_with_registry(reg, root, None, Some("qt-test")).expect("run 2");
    let j1 = serde_json::to_string_pretty(&lib1).expect("serialize 1");
    let j2 = serde_json::to_string_pretty(&lib2).expect("serialize 2");
    assert_eq!(j1, j2, "extraction output must be byte-deterministic");
}

#[test]
fn cpp_qt6_and_designer_ui_fixture() {
    let root = make_temp_dir("cpp_ui");

    let ui_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ui version="4.0">
 <class>MainWindow</class>
 <widget class="QMainWindow" name="MainWindow">
  <widget class="QWidget" name="centralwidget">
   <widget class="QPushButton" name="btnDelete">
    <property name="text">
     <string>&amp;Delete Permanently</string>
    </property>
   </widget>
   <widget class="QPushButton" name="btnTrash">
    <property name="text">
     <string>Move to &amp;Trash</string>
    </property>
   </widget>
   <widget class="QPushButton" name="btnSave">
    <property name="text">
     <string>&amp;Save Settings</string>
    </property>
   </widget>
   <widget class="QPushButton" name="btnMystery">
    <property name="text">
     <string>Mystery</string>
    </property>
   </widget>
  </widget>
 </widget>
 <connections>
  <connection>
   <sender>btnMystery</sender>
   <signal>clicked()</signal>
   <receiver>MainWindow</receiver>
   <slot>missingExternalSlot()</slot>
  </connection>
 </connections>
</ui>
"#;

    let cpp_src = r#"#include <QMainWindow>
#include <QPushButton>
#include <QMessageBox>
#include <QDir>
#include <QFile>
#include <QSettings>
#include <QDBusInterface>

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
    connect(ui->btnDelete, &QPushButton::clicked, this, &MainWindow::onDelete);
    connect(ui->btnTrash, &QPushButton::clicked, this, &MainWindow::onTrash);
    connect(ui->btnSave, SIGNAL(clicked()), this, SLOT(onSaveSettings()));
}

void MainWindow::performDelete(const QString &path) {
    QDir dir(path);
    dir.removeRecursively();
}

void MainWindow::onDelete() {
    auto reply = QMessageBox::warning(
        this,
        "Confirm Delete",
        "Permanently delete this folder?",
        QMessageBox::Yes | QMessageBox::No
    );
    if (reply != QMessageBox::Yes) {
        return;
    }
    if (customFeatureFlag()) {
        performDelete("/tmp/target");
    }
}

void MainWindow::onTrash() {
    QFile::moveToTrash("/tmp/item.txt");
}

void MainWindow::onSaveSettings() {
    QSettings settings("Acme", "Demo");
    settings.setValue("theme", "dark");
    QDBusInterface bus("org.freedesktop.Notifications", "/org/freedesktop/Notifications");
    bus.call("Notify");
}
"#;

    fs::write(root.join("mainwindow.ui"), ui_xml).expect("write ui");
    fs::write(root.join("mainwindow.cpp"), cpp_src).expect("write cpp");

    let fe = GuiQtFrontend;
    assert!(fe.supports(&root), "GuiQtFrontend must support Qt6+UI repo");

    let reg = qt_registry();
    let lib = extract_repo_with_registry(&reg, &root, None, Some("qt-demo")).expect("extract");
    assert_eq!(lib.frontends, vec!["gui-qt".to_string()]);
    assert_all_guards_valid(&lib);
    assert_deterministic(&reg, &root);

    // 1. Delete Permanently button: mnemonic cleaned, confirm guard + cascade delete + UNKNOWN_CONDITION
    let del = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.MainWindow.onDelete")
        .expect("onDelete action missing");
    assert_eq!(del.triggers.len(), 1);
    assert_eq!(del.triggers[0].surface, Surface::Ui);
    assert_eq!(del.triggers[0].role.as_deref(), Some("button"));
    assert_eq!(del.triggers[0].label.as_deref(), Some("Delete Permanently"));
    assert_eq!(del.triggers[0].context.as_deref(), Some("MainWindow"));

    let has_confirm_guard = del.branches.iter().any(|b| {
        b.guards
            .iter()
            .any(|g| g.predicate == "user.confirm_dialog" && g.value == "cancelled")
    });
    assert!(has_confirm_guard, "onDelete must include user.confirm_dialog cancelled branch");

    let has_cascade_delete = del.branches.iter().any(|b| {
        b.effects.iter().any(|e| {
            e.op == EffectOp::Delete
                && e.scope == Scope::Cascade
                && e.reversible == Reversibility::No
                && e.target.starts_with("fs:")
        })
    });
    assert!(has_cascade_delete, "onDelete must inline QDir::removeRecursively as irreversible Cascade DELETE");

    let has_unknown_guard = del.branches.iter().any(|b| {
        b.guards.iter().any(|g| g.predicate == "UNKNOWN_CONDITION")
    });
    assert!(has_unknown_guard, "unrecognized guard over mutation must emit UNKNOWN_CONDITION");

    // 2. Move to Trash button: mnemonic cleaned, reversible UPDATE fs:trash/...
    let trash = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.MainWindow.onTrash")
        .expect("onTrash action missing");
    assert_eq!(trash.triggers[0].label.as_deref(), Some("Move to Trash"));
    let has_trash_effect = trash.branches.iter().any(|b| {
        b.effects.iter().any(|e| {
            e.op == EffectOp::Update
                && e.target.starts_with("fs:trash/")
                && e.reversible == Reversibility::Yes
        })
    });
    assert!(has_trash_effect, "onTrash must emit reversible UPDATE fs:trash/...");

    // 3. Settings save + D-Bus call via old-style SIGNAL()/SLOT()
    let save = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.MainWindow.onSaveSettings")
        .expect("onSaveSettings action missing");
    assert_eq!(save.triggers[0].label.as_deref(), Some("Save Settings"));
    let has_settings = save.branches.iter().any(|b| {
        b.effects
            .iter()
            .any(|e| e.op == EffectOp::Update && e.target.starts_with("config:qsettings/"))
    });
    let has_dbus = save.branches.iter().any(|b| {
        b.effects
            .iter()
            .any(|e| e.op == EffectOp::Publish && e.target.starts_with("dbus:"))
    });
    assert!(has_settings, "onSaveSettings must emit QSettings write");
    assert!(has_dbus, "onSaveSettings must emit D-Bus call");

    // 4. Unresolved .ui <connection> slot -> explicit not_mapped
    assert!(
        lib.not_mapped.iter().any(|nm| {
            nm.kind == "qt_ui_connection" && nm.selector.contains("missingExternalSlot")
        }),
        "unresolved .ui <connection> must be emitted in not_mapped: {:?}",
        lib.not_mapped
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn qml_components_and_backend_not_mapped() {
    let root = make_temp_dir("qml");

    let qml_src = r#"import QtQuick 2.15
import QtQuick.Controls 2.15

ApplicationWindow {
    id: win
    visible: true

    Button {
        id: exportBtn
        text: "Export"
        onClicked: {
            backend.exportReport()
        }
    }

    Switch {
        id: darkToggle
        text: "Dark Mode"
        onToggled: console.log("toggled")
    }

    Dialog {
        id: confirmDlg
        title: "Reset App"
        onAccepted: {
            Qt.quit()
        }
    }
}
"#;

    fs::write(root.join("Main.qml"), qml_src).expect("write qml");

    let fe = GuiQtFrontend;
    assert!(fe.supports(&root), "GuiQtFrontend must support QML repo");

    let reg = qt_registry();
    let lib = extract_repo_with_registry(&reg, &root, None, Some("qml-demo")).expect("extract");
    assert_all_guards_valid(&lib);
    assert_deterministic(&reg, &root);

    let export = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.label.as_deref() == Some("Export")))
        .expect("Export button trigger missing");
    assert_eq!(export.triggers[0].event, "clicked");
    assert_eq!(export.triggers[0].role.as_deref(), Some("button"));

    let has_switch = lib
        .actions
        .iter()
        .any(|a| a.triggers.iter().any(|t| t.event == "toggled" && t.role.as_deref() == Some("switch")));
    assert!(has_switch, "Switch onToggled trigger missing");

    let dlg = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.event == "accepted" && t.role.as_deref() == Some("dialog")))
        .expect("Dialog onAccepted trigger missing");
    assert!(
        dlg.branches.iter().any(|b| b
            .effects
            .iter()
            .any(|e| e.op == EffectOp::StateChange && e.target == "ui:app_quit")),
        "Dialog onAccepted Qt.quit() must emit ui:app_quit StateChange"
    );

    assert!(
        lib.not_mapped
            .iter()
            .any(|nm| nm.kind == "qml_backend_call" && nm.selector == "backend.exportReport"),
        "unresolved QML backend call must appear in not_mapped: {:?}",
        lib.not_mapped
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn real_local_pyside6_llm_usage_tracker() {
    let root = Path::new("/home/omar/workspace/llm-usage-tracker");
    if !root.is_dir() {
        eprintln!("skipping local llm-usage-tracker test (path not present)");
        return;
    }

    let fe = GuiQtFrontend;
    assert!(fe.supports(root), "GuiQtFrontend must detect real PySide6 app");

    let reg = qt_registry();
    let lib = extract_repo_with_registry(&reg, root, None, Some("llm-usage-tracker"))
        .expect("extract real PySide6 app");
    assert_all_guards_valid(&lib);
    assert_deterministic(&reg, root);

    // Must extract QPushButton triggers
    let has_button_trigger = lib.actions.iter().any(|a| {
        a.triggers
            .iter()
            .any(|t| t.surface == Surface::Ui && t.role.as_deref() == Some("button"))
    });
    assert!(has_button_trigger, "expected QPushButton triggers in llm-usage-tracker");

    // `_ask_reset` must carry `user.confirm_dialog` guard
    let ask_reset = lib
        .actions
        .iter()
        .find(|a| a.action.ends_with("ask_reset"))
        .unwrap_or_else(|| {
            panic!(
                "expected ask_reset action in llm-usage-tracker, got: {:?}",
                lib.actions.iter().map(|a| &a.action).collect::<Vec<_>>()
            )
        });
    let has_confirm = ask_reset.branches.iter().any(|b| {
        b.guards
            .iter()
            .any(|g| g.predicate == "user.confirm_dialog")
    });
    assert!(
        has_confirm,
        "ask_reset must have user.confirm_dialog guard; got: {:?}",
        ask_reset.branches
    );

    // `refresh` must emit a deferred QThread worker
    let refresh = lib
        .actions
        .iter()
        .find(|a| a.action.ends_with(".refresh"))
        .unwrap_or_else(|| {
            panic!(
                "expected refresh action in llm-usage-tracker, got: {:?}",
                lib.actions.iter().map(|a| &a.action).collect::<Vec<_>>()
            )
        });
    let has_qthread = refresh.branches.iter().any(|b| {
        b.effects.iter().any(|e| {
            e.op == EffectOp::Create
                && e.timing.when == TimingPhase::Deferred
                && e.target.starts_with("proc:worker/")
        })
    });
    assert!(
        has_qthread,
        "refresh must emit deferred QThread worker effect; got: {:?}",
        refresh.branches
    );
}

#[test]
fn python_pyside6_sinks_and_not_mapped() {
    let root = make_temp_dir("py_sinks");
    let py_src = r#"from PySide6.QtWidgets import QMainWindow, QPushButton, QFileDialog, QMessageBox
import httpx
import os
import sqlite3
import subprocess

class ToolWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.purge_btn = QPushButton("&Purge Records")
        self.purge_btn.clicked.connect(self.on_purge)
        self.missing_btn = QPushButton("Broken")
        self.missing_btn.clicked.connect(self.does_not_exist)

    def on_purge(self):
        path = QFileDialog.getOpenFileName(self, "Select DB")
        if not path:
            return
        conn = sqlite3.connect(path)
        conn.execute("DELETE FROM items WHERE expired = 1")
        httpx.post("https://example.com/audit", json={"purged": True})
        subprocess.run(["notify-send", "Done"])
        os.remove("/tmp/cache.tmp")
        QMessageBox.information(self, "Done", "Purged")
"#;
    fs::write(root.join("tool.py"), py_src).expect("write py");

    let fe = GuiQtFrontend;
    assert!(fe.supports(&root));

    let reg = qt_registry();
    let lib = extract_repo_with_registry(&reg, &root, None, Some("py-sinks")).expect("extract");
    assert_all_guards_valid(&lib);
    assert_deterministic(&reg, &root);

    let purge = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.ToolWindow.on_purge")
        .expect("on_purge action missing");
    assert_eq!(purge.triggers[0].label.as_deref(), Some("Purge Records"));
    assert!(
        purge.branches.iter().any(|b| b
            .guards
            .iter()
            .any(|g| g.predicate == "user.file_dialog" && g.value == "cancelled")),
        "on_purge must guard on user.file_dialog cancelled"
    );
    let effects: Vec<_> = purge.branches.iter().flat_map(|b| &b.effects).collect();
    assert!(effects.iter().any(|e| e.op == EffectOp::Delete && e.target.starts_with("db:sqlite/")));
    assert!(effects.iter().any(|e| e.op == EffectOp::Create && e.target.starts_with("net:http/")));
    assert!(effects.iter().any(|e| e.op == EffectOp::Create && e.target == "proc:notify-send"));
    assert!(effects.iter().any(|e| e.op == EffectOp::Delete && e.target.starts_with("fs:") && e.reversible == Reversibility::No));
    assert!(effects.iter().any(|e| e.op == EffectOp::UiNotify));

    assert!(
        lib.not_mapped.iter().any(|nm| {
            nm.kind == "qt_python_connection" && nm.selector.contains("does_not_exist")
        }),
        "unresolved Python .connect() must emit not_mapped: {:?}",
        lib.not_mapped
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn supports_negative_cases() {
    let fe = GuiQtFrontend;

    // 1. GTK .ui file (<interface>, not <ui >)
    let gtk_dir = make_temp_dir("neg_gtk");
    fs::write(
        gtk_dir.join("window.ui"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<interface>
  <object class="GtkApplicationWindow" id="win">
    <child><object class="GtkButton" id="btn"><property name="label">Delete</property></object></child>
  </object>
</interface>
"#,
    )
    .expect("write gtk ui");
    assert!(!fe.supports(&gtk_dir), "GTK .ui must NOT match GuiQtFrontend");
    let _ = fs::remove_dir_all(&gtk_dir);

    // 2. trans-state repo itself
    let self_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!fe.supports(self_root), "trans-state repo itself must NOT match GuiQtFrontend");

    // 3. Commented-out and string-literal `#include <QWidget>`
    let comment_cpp = make_temp_dir("neg_comment_cpp");
    fs::write(
        comment_cpp.join("main.cpp"),
        r##"// #include <QWidget>
/* Q_OBJECT */
int main() {
    const char *msg = "#include <QApplication> Q_OBJECT";
    return msg ? 0 : 1;
}
"##,
    )
    .expect("write commented cpp");
    assert!(
        !fe.supports(&comment_cpp),
        "commented/string Qt includes must NOT match GuiQtFrontend"
    );
    let _ = fs::remove_dir_all(&comment_cpp);

    // 4. Commented-out Python PySide6 import
    let comment_py = make_temp_dir("neg_comment_py");
    fs::write(
        comment_py.join("app.py"),
        r#"# from PySide6.QtWidgets import QPushButton
DOC = "import PyQt6"
print(DOC)
"#,
    )
    .expect("write commented py");
    assert!(
        !fe.supports(&comment_py),
        "commented/string PySide6 imports must NOT match GuiQtFrontend"
    );
    let _ = fs::remove_dir_all(&comment_py);
}
