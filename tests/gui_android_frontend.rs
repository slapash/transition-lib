use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use trans_state::extract_repo_with_registry;
use trans_state::frontend::{FrontendRegistry, LanguageFrontend};
use trans_state::frontends::gui_android::GuiAndroidFrontend;
use trans_state::schema::{EffectOp, Reversibility, Scope, Surface, TimingPhase, TransitionLibrary};
use trans_state::vocab::validate_predicate;

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trans_state_gui_android_{label}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn android_registry() -> FrontendRegistry {
    let mut reg = FrontendRegistry::empty();
    reg.register(Box::new(GuiAndroidFrontend));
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

fn assert_deterministic(reg: &FrontendRegistry, root: &Path, app: &str) -> TransitionLibrary {
    let lib1 = extract_repo_with_registry(reg, root, None, Some(app)).expect("run 1");
    let lib2 = extract_repo_with_registry(reg, root, None, Some(app)).expect("run 2");
    let j1 = serde_json::to_string_pretty(&lib1).expect("serialize 1");
    let j2 = serde_json::to_string_pretty(&lib2).expect("serialize 2");
    assert_eq!(j1, j2, "extraction output must be byte-deterministic");
    lib1
}

#[test]
fn compose_room_datastore_manifest_fixture() {
    let root = make_temp_dir("compose_fixture");
    let manifest_dir = root.join("app/src/main");
    let res_values = manifest_dir.join("res/values");
    let src_dir = manifest_dir.join("java/com/example/notes");
    let test_dir = root.join("app/src/test/java/com/example/notes");
    fs::create_dir_all(&res_values).unwrap();
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&test_dir).unwrap();

    fs::write(
        manifest_dir.join("AndroidManifest.xml"),
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
    <application android:label="@string/app_name">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service android:name=".SyncService" android:exported="false" android:foregroundServiceType="dataSync" />
    </application>
</manifest>
"#,
    )
    .unwrap();

    fs::write(
        res_values.join("strings.xml"),
        r#"<resources>
    <string name="app_name">Notes</string>
    <string name="delete_note">Delete Note</string>
</resources>
"#,
    )
    .unwrap();

    fs::write(
        src_dir.join("NotesDao.kt"),
        r#"package com.example.notes

import androidx.room.Delete
import androidx.room.Insert

interface NotesDao {
    @Delete
    suspend fun deleteNote(note: String)

    @Insert
    suspend fun insertNote(note: String)
}
"#,
    )
    .unwrap();

    fs::write(
        src_dir.join("NotesViewModel.kt"),
        r#"package com.example.notes

import android.content.Context
import android.widget.Toast
import androidx.work.WorkManager
import java.io.File

class NotesViewModel(private val notesDao: NotesDao, private val context: Context) {
    fun deleteNotePermanently(folder: File, note: String) {
        viewModelScope.launch {
            folder.deleteRecursively()
            notesDao.deleteNote(note)
        }
    }

    fun toggleDarkMode(enabled: Boolean) {
        dataStore.edit { prefs ->
            prefs[DARK_MODE_KEY] = enabled
        }
        Toast.makeText(context, "Theme updated", Toast.LENGTH_SHORT).show()
    }

    fun scheduleSync() {
        if (checkSelfPermission(context, "android.permission.POST_NOTIFICATIONS") != PERMISSION_GRANTED) {
            return
        }
        WorkManager.getInstance(context).enqueue(syncRequest)
    }
}
"#,
    )
    .unwrap();

    fs::write(
        src_dir.join("NotesScreen.kt"),
        r#"package com.example.notes

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource

@Composable
fun NotesScreen(viewModel: NotesViewModel, folder: java.io.File) {
    var showDeleteDialog = false

    Button(onClick = { showDeleteDialog = true }) {
        Text(stringResource(R.string.delete_note))
    }

    if (showDeleteDialog) {
        AlertDialog(
            onDismissRequest = { showDeleteDialog = false },
            title = { Text("Confirm delete") },
            confirmButton = {
                TextButton(onClick = { viewModel.deleteNotePermanently(folder, "n1") }) {
                    Text("Delete")
                }
            }
        )
    }

    Switch(
        checked = true,
        onCheckedChange = { enabled -> viewModel.toggleDarkMode(enabled) }
    )

    Button(onClick = { viewModel.scheduleSync() }) {
        Text("Sync Now")
    }

    Button(onClick = viewModel::missingAction) {
        Text("Broken")
    }
}
"#,
    )
    .unwrap();

    // Unit test file under src/test/ must be ignored during extraction
    fs::write(
        test_dir.join("NotesTest.kt"),
        r#"package com.example.notes

import androidx.compose.material3.Button
import androidx.compose.runtime.Composable

@Composable
fun FakeTestScreen() {
    Button(onClick = { }) {
        Text("ShouldBeIgnored")
    }
}
"#,
    )
    .unwrap();

    let reg = android_registry();
    assert!(GuiAndroidFrontend.supports(&root));
    let lib = assert_deterministic(&reg, &root, "notes-app");
    assert_all_guards_valid(&lib);

    // Manifest entries
    assert!(
        lib.actions.iter().any(|a| a.action == "ui.android.activity.MainActivity"),
        "expected MainActivity manifest entry; got {:?}",
        lib.actions.iter().map(|a| &a.action).collect::<Vec<_>>()
    );
    assert!(
        lib.actions.iter().any(|a| a.action == "ui.android.service.SyncService"),
        "expected SyncService manifest entry"
    );

    // Ensure unit test screen was skipped
    assert!(
        !lib.actions.iter().any(|a| a.action.contains("FakeTestScreen")),
        "src/test/ files must be ignored"
    );

    // Delete Note button linked to AlertDialog confirm + deleteRecursively + Room @Delete
    let delete_btn = lib
        .actions
        .iter()
        .find(|a| a.action.contains("NotesScreen.Delete_Note"))
        .expect("Delete Note button action");
    assert!(
        delete_btn
            .triggers
            .iter()
            .any(|t| t.label.as_deref() == Some("Delete Note") && t.role.as_deref() == Some("button"))
    );
    assert!(
        delete_btn.branches.iter().any(|b| b
            .guards
            .iter()
            .any(|g| g.predicate == "user.confirm_dialog" && g.value == "cancelled")),
        "expected user.confirm_dialog cancelled branch"
    );
    let delete_effects: Vec<_> = delete_btn.branches.iter().flat_map(|b| &b.effects).collect();
    assert!(
        delete_effects.iter().any(|e| e.op == EffectOp::Delete
            && e.target.starts_with("fs:")
            && e.scope == Scope::Cascade
            && e.reversible == Reversibility::No),
        "expected recursive fs delete effect; got {delete_effects:?}"
    );
    assert!(
        delete_effects.iter().any(|e| e.op == EffectOp::Delete
            && e.target.starts_with("db:android/")
            && e.reversible == Reversibility::No),
        "expected Room @Delete effect; got {delete_effects:?}"
    );

    // Switch -> DataStore + Toast UI_NOTIFY
    let switch_act = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.role.as_deref() == Some("switch")))
        .expect("Switch action");
    let sw_effects: Vec<_> = switch_act.branches.iter().flat_map(|b| &b.effects).collect();
    assert!(
        sw_effects
            .iter()
            .any(|e| e.target.starts_with("config:datastore/") && e.reversible == Reversibility::Yes),
        "expected DataStore write effect; got {sw_effects:?}"
    );
    assert!(
        sw_effects.iter().any(|e| e.op == EffectOp::UiNotify),
        "expected Toast UI_NOTIFY effect; got {sw_effects:?}"
    );

    // Sync button -> android.permission_granted + WorkManager deferred worker
    let sync_act = lib
        .actions
        .iter()
        .find(|a| a.action.contains("Sync_Now"))
        .expect("Sync Now action");
    assert!(
        sync_act
            .branches
            .iter()
            .any(|b| b.guards.iter().any(|g| g.predicate == "android.permission_granted")),
        "expected android.permission_granted guard"
    );
    assert!(
        sync_act
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.timing.when == TimingPhase::Deferred),
        "expected WorkManager deferred effect"
    );

    // Unresolved viewModel::missingAction -> not_mapped
    assert!(
        lib.not_mapped
            .iter()
            .any(|nm| nm.surface == Surface::Ui && nm.selector.contains("missingAction")),
        "expected missingAction in not_mapped; got {:?}",
        lib.not_mapped
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn classic_xml_layout_and_java_views_fixture() {
    let root = make_temp_dir("classic_xml_java");
    let main_dir = root.join("app/src/main");
    let layout_dir = main_dir.join("res/layout");
    let values_dir = main_dir.join("res/values");
    let java_dir = main_dir.join("java/com/example/classic");
    fs::create_dir_all(&layout_dir).unwrap();
    fs::create_dir_all(&values_dir).unwrap();
    fs::create_dir_all(&java_dir).unwrap();

    fs::write(
        main_dir.join("AndroidManifest.xml"),
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application>
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"#,
    )
    .unwrap();

    fs::write(
        values_dir.join("strings.xml"),
        r#"<resources>
    <string name="btn_export">Export Data</string>
</resources>
"#,
    )
    .unwrap();

    fs::write(
        layout_dir.join("activity_main.xml"),
        r#"<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
    <Button
        android:id="@+id/btn_export"
        android:text="@string/btn_export"
        android:onClick="onExportClicked" />
    <Button
        android:id="@+id/btn_broken"
        android:text="Broken"
        android:onClick="onMissingHandler" />
    <Button
        android:id="@+id/btn_settings"
        android:text="Open Settings" />
</LinearLayout>
"#,
    )
    .unwrap();

    fs::write(
        java_dir.join("MainActivity.java"),
        r#"package com.example.classic;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.View;

public class MainActivity extends Activity {
    private SharedPreferences prefs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("settings", MODE_PRIVATE);
        findViewById(R.id.btn_settings).setOnClickListener(v -> {
            prefs.edit().putString("theme", "dark").apply();
            startActivity(new Intent(this, SettingsActivity.class));
        });
    }

    public void onExportClicked(View v) {
        new AlertDialog.Builder(this)
            .setTitle("Export")
            .setPositiveButton("Export", (d, i) -> {
                openFileOutput("export.json", MODE_PRIVATE);
            })
            .setNegativeButton("Cancel", null)
            .show();
    }
}
"#,
    )
    .unwrap();

    let reg = android_registry();
    let lib = assert_deterministic(&reg, &root, "classic-app");
    assert_all_guards_valid(&lib);

    // Resolved XML android:onClick with @string resolution
    let export_act = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.android.xml.btn_export")
        .expect("btn_export XML action");
    assert_eq!(
        export_act.triggers[0].label.as_deref(),
        Some("Export Data"),
        "expected @string/btn_export resolved"
    );

    // Missing XML android:onClick -> not_mapped
    assert!(
        lib.not_mapped
            .iter()
            .any(|nm| nm.selector == "android:onClick/onMissingHandler"),
        "expected onMissingHandler in not_mapped; got {:?}",
        lib.not_mapped
    );

    // Programmatic setOnClickListener -> SharedPreferences + startActivity
    let settings_btn = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.android.view.btn_settings")
        .expect("btn_settings view binding");
    let effs: Vec<_> = settings_btn.branches.iter().flat_map(|b| &b.effects).collect();
    assert!(
        effs.iter().any(|e| e.target == "config:shared_prefs/theme"),
        "expected shared_prefs write; got {effs:?}"
    );
    assert!(
        effs.iter()
            .any(|e| e.target.starts_with("proc:android/activity/SettingsActivity")),
        "expected startActivity effect; got {effs:?}"
    );

    // AlertDialog.Builder positive button extracted with confirm_dialog guard
    let dialog_export = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.android.dialog.Export.Export")
        .expect("AlertDialog Export action");
    assert!(
        dialog_export
            .branches
            .iter()
            .any(|b| b.guards.iter().any(|g| g.predicate == "user.confirm_dialog"))
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn real_android_compose_starter_repo() {
    let repo = Path::new("/home/omar/workspace/android-compose-starter");
    if !repo.is_dir() {
        return;
    }
    let reg = android_registry();
    assert!(GuiAndroidFrontend.supports(repo));
    let lib = assert_deterministic(&reg, repo, "android-compose-starter");
    assert_all_guards_valid(&lib);
    assert!(
        lib.actions
            .iter()
            .any(|a| a.action == "ui.android.activity.MainActivity"),
        "expected MainActivity entry in android-compose-starter; got {:?}",
        lib.actions.iter().map(|a| &a.action).collect::<Vec<_>>()
    );
}

#[test]
fn real_tv_remote_android_repo() {
    let repo = Path::new("/home/omar/workspace/tv-remote/android");
    if !repo.is_dir() {
        return;
    }
    let reg = android_registry();
    assert!(GuiAndroidFrontend.supports(repo));
    let lib = assert_deterministic(&reg, repo, "tv-remote-android");
    assert_all_guards_valid(&lib);

    assert!(
        lib.actions
            .iter()
            .any(|a| a.action == "ui.android.activity.MainActivity"),
        "expected MainActivity from AndroidManifest.xml"
    );
    assert!(
        lib.actions
            .iter()
            .any(|a| a.action == "ui.android.service.ConnectedService"),
        "expected ConnectedService from AndroidManifest.xml"
    );

    // Save address AlertDialog.Builder button writes SharedPreferences
    let save_addr = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.label.as_deref() == Some("Save address")))
        .expect("expected 'Save address' AlertDialog button");
    assert!(
        save_addr
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target.starts_with("config:shared_prefs/")),
        "expected SharedPreferences write in Save address; got {:?}",
        save_addr.branches
    );

    // Make visible and App settings call startActivity / startActivityForResult
    let make_visible = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.label.as_deref() == Some("Make visible")))
        .expect("expected 'Make visible' AlertDialog button");
    assert!(
        make_visible
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target.starts_with("proc:android/activity/")),
        "expected startActivityForResult effect in Make visible; got {:?}",
        make_visible.branches
    );

    let app_settings = lib
        .actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.label.as_deref() == Some("App settings")))
        .expect("expected 'App settings' AlertDialog button");
    assert!(
        app_settings
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target.starts_with("proc:android/activity/")),
        "expected startActivity effect in App settings; got {:?}",
        app_settings.branches
    );
}

#[test]
fn negative_supports_rejects_non_android_repos() {
    let fe = GuiAndroidFrontend;

    // Must reject trans-state itself
    let self_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!fe.supports(self_root), "must reject trans-state repo itself");

    // Must reject GTK repo
    let gtk_root = make_temp_dir("neg_gtk");
    fs::write(
        gtk_root.join("main.ui"),
        r#"<interface><object class="GtkWindow" id="win"/></interface>"#,
    )
    .unwrap();
    fs::write(gtk_root.join("main.c"), "#include <gtk/gtk.h>\n").unwrap();
    assert!(!fe.supports(&gtk_root), "must reject GTK repo");
    let _ = fs::remove_dir_all(&gtk_root);

    // Must reject Qt repo
    let qt_root = make_temp_dir("neg_qt");
    fs::write(
        qt_root.join("window.ui"),
        r#"<ui version="4.0"><class>MainWindow</class></ui>"#,
    )
    .unwrap();
    assert!(!fe.supports(&qt_root), "must reject Qt repo");
    let _ = fs::remove_dir_all(&qt_root);

    // Must reject plain Kotlin/Java files mentioning `import android.` only in comments/strings
    let comment_root = make_temp_dir("neg_comments");
    fs::write(
        comment_root.join("Fake.kt"),
        r#"package com.example.plain

// import android.app.Activity
/*
import androidx.compose.material3.Button
*/
fun main() {
    val a = "import android.os.Bundle"
    val b = """
import android.content.Intent
"""
    println(a + b)
}
"#,
    )
    .unwrap();
    fs::write(
        comment_root.join("Plain.java"),
        r#"package com.example.plain;
// import android.view.View;
/* import androidx.fragment.app.Fragment; */
class Plain {
    String s = "import android.app.Service;";
}
"#,
    )
    .unwrap();
    assert!(
        !fe.supports(&comment_root),
        "must reject Kotlin/Java files with Android imports only in comments/strings"
    );
    let _ = fs::remove_dir_all(&comment_root);
}
