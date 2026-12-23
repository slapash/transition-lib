//! Integration tests for Linux OS shift-left boundary extraction:
//! - Polkit `.policy` XML authorization actions
//! - D-Bus `.service` activation files (coexisting with systemd `.service`)
//! - D-Bus interface introspection `.xml` files
//! - `udev` `.rules` device event hooks
//! - Real Fedora directories on disk (when present)
//! - Byte-identical YAML determinism and vocabulary validation

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use tlib::schema::{
    EffectOp, MappingStatus, Outcome, Reversibility, Surface, TimingPhase,
};
use tlib::vocab::validate_predicate;
use tlib::yaml::to_canonical_yaml;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tlib_linux_os_boundaries_{}_{}_{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write(&self, name: &str, content: &str) {
        let p = self.path.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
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

#[test]
fn polkit_policy_extracts_guards_descriptions_and_exec_path() {
    let dir = TempDir::new("polkit");
    dir.write(
        "example.policy",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<policyconfig>
  <!--
  <action id="commented.out.action">
    <defaults><allow_active>yes</allow_active></defaults>
  </action>
  -->
  <action id="org.example.allow-yes">
    <description xml:lang="fr">Autoriser sans mot de passe</description>
    <description>Allow without prompt</description>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>yes</allow_active>
    </defaults>
  </action>

  <action id="org.example.deny-all">
    <description>Always denied</description>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>no</allow_active>
    </defaults>
  </action>

  <action id="org.example.admin-exec">
    <description gettext-domain="example">Run privileged helper &amp; apply</description>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/bin/example-tool</annotate>
  </action>
</policyconfig>
"#,
    );

    let lib = tlib::extract_repo(dir.path()).unwrap();
    assert_eq!(lib.frontends, vec!["linux-os"]);
    let by_action: BTreeMap<_, _> = lib
        .actions
        .iter()
        .map(|a| (a.action.as_str(), a))
        .collect();

    // Commented-out action must NOT be extracted
    assert!(!by_action.contains_key("os.polkit.commented_out_action"));
    assert_eq!(lib.actions.len(), 3);

    // 1. allow_active=yes -> permitted branch, prefers unlocalized description
    let yes = by_action["os.polkit.org_example_allow_yes"];
    assert_eq!(yes.triggers[0].surface, Surface::Dbus);
    assert_eq!(yes.triggers[0].selector, "polkit:org.example.allow-yes");
    assert_eq!(yes.triggers[0].event, "polkit_authorize");
    assert_eq!(yes.triggers[0].label.as_deref(), Some("Allow without prompt"));
    assert_eq!(yes.triggers[0].evidence, vec!["example.policy:8"]);
    assert_eq!(yes.branches.len(), 1);
    assert_eq!(yes.branches[0].outcome, Outcome::Mutated);
    assert_eq!(yes.branches[0].guards[0].predicate, "os.polkit_auth");
    assert_eq!(yes.branches[0].guards[0].value, json!("yes"));

    // 2. allow_active=no -> rejected branch
    let no = by_action["os.polkit.org_example_deny_all"];
    assert_eq!(no.branches.len(), 1);
    assert_eq!(no.branches[0].outcome, Outcome::Rejected);
    assert_eq!(no.branches[0].guards[0].predicate, "os.polkit_auth");
    assert_eq!(no.branches[0].guards[0].value, json!("no"));
    assert!(no.branches[0].effects.iter().any(|e| e.op == EffectOp::Rejected));

    // 3. allow_active=auth_admin_keep -> rejected vs permitted + exec.path linked
    let admin = by_action["os.polkit.org_example_admin_exec"];
    assert_eq!(
        admin.triggers[0].label.as_deref(),
        Some("Run privileged helper & apply")
    );
    assert_eq!(admin.branches.len(), 2);
    let denied = admin
        .branches
        .iter()
        .find(|b| b.outcome == Outcome::Rejected)
        .unwrap();
    assert_eq!(denied.guards[0].predicate, "os.polkit_auth");
    assert_eq!(denied.guards[0].value, json!("no"));

    let allowed = admin
        .branches
        .iter()
        .find(|b| b.outcome == Outcome::Mutated)
        .unwrap();
    assert_eq!(allowed.guards[0].predicate, "os.polkit_auth");
    assert_eq!(allowed.guards[0].value, json!("auth_admin_keep"));
    assert!(
        allowed
            .effects
            .iter()
            .any(|e| e.op == EffectOp::StateChange && e.target == "polkit:org.example.admin-exec")
    );
    assert!(
        allowed
            .effects
            .iter()
            .any(|e| e.target == "proc:exec//usr/bin/example-tool"
                && e.evidence.contains(&"example.policy:34".to_string()))
    );

    // Every guard is valid in the canonical vocabulary
    for act in &lib.actions {
        for br in &act.branches {
            for g in &br.guards {
                assert!(
                    validate_predicate(&g.predicate, &g.value),
                    "invalid guard in {}: {g:?}",
                    act.action
                );
            }
        }
    }
}

#[test]
fn dbus_service_coexists_with_systemd_service() {
    let dir = TempDir::new("dbus_and_systemd");
    dir.write(
        "org.example.Delegated.service",
        "[D-BUS Service]\nName=org.example.Delegated\nExec=/bin/false\nUser=root\nSystemdService=example-delegated.service\n",
    );
    dir.write(
        "org.example.Direct.service",
        "[D-BUS Service]\nName=org.example.Direct\nExec=/usr/libexec/example-daemon --bus\nUser=example\n",
    );
    dir.write(
        "example-delegated.service",
        "[Unit]\nDescription=Example delegated daemon\n\n[Service]\nType=simple\nExecStart=/usr/libexec/example-delegated\nRestart=on-failure\n",
    );

    let lib = tlib::extract_repo(dir.path()).unwrap();
    let by_action: BTreeMap<_, _> = lib
        .actions
        .iter()
        .map(|a| (a.action.as_str(), a))
        .collect();

    // D-Bus delegated service links to systemd unit and skips /bin/false
    let del = by_action["os.dbus.service.org_example_Delegated"];
    assert_eq!(del.triggers[0].surface, Surface::Dbus);
    assert_eq!(del.triggers[0].selector, "dbus:org.example.Delegated");
    assert_eq!(del.triggers[0].event, "dbus_activate");
    let del_effects: Vec<_> = del.branches.iter().flat_map(|b| &b.effects).collect();
    assert_eq!(del_effects.len(), 1);
    assert_eq!(del_effects[0].op, EffectOp::StateChange);
    assert_eq!(del_effects[0].target, "proc:systemd/example-delegated.service");
    assert_eq!(del_effects[0].evidence, vec!["org.example.Delegated.service:5"]);

    // D-Bus direct service classifies Exec=
    let direct = by_action["os.dbus.service.org_example_Direct"];
    assert_eq!(direct.triggers[0].surface, Surface::Dbus);
    assert!(
        direct
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target == "proc:exec//usr/libexec/example-daemon")
    );

    // Systemd unit still extracted without regression
    let sysd = by_action["os.systemd.service.example_delegated"];
    assert_eq!(sysd.triggers[0].surface, Surface::Cli);
    assert_eq!(sysd.triggers[0].event, "systemd_start");
    assert!(
        sysd.branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.timing.when == TimingPhase::Recurring)
    );
}

#[test]
fn dbus_interface_xml_emits_honest_unknown_effects_and_skips_non_dbus_xml() {
    let dir = TempDir::new("dbus_xml");
    dir.write(
        "org.example.Manager.xml",
        r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <!-- <interface name="org.fake.Commented"><method name="Nope"/></interface> -->
  <interface name="org.example.Manager">
    <method name="ListItems">
      <arg name="items" direction="out" type="as"/>
    </method>
    <method name="Reset"/>
    <signal name="Changed"/>
  </interface>
</node>
"#,
    );
    dir.write(
        "config.xml",
        r#"<?xml version="1.0"?><settings><interfaces><item>eth0</item></interfaces></settings>"#,
    );

    let lib = tlib::extract_repo(dir.path()).unwrap();
    let by_action: BTreeMap<_, _> = lib
        .actions
        .iter()
        .map(|a| (a.action.as_str(), a))
        .collect();

    assert_eq!(lib.actions.len(), 2);
    assert!(!by_action.contains_key("os.dbus.method.org_fake_Commented.Nope"));

    let list = by_action["os.dbus.method.org_example_Manager.ListItems"];
    assert_eq!(list.status, MappingStatus::Partial);
    assert_eq!(list.unknown_count, 1);
    assert_eq!(list.triggers[0].surface, Surface::Dbus);
    assert_eq!(list.triggers[0].selector, "dbus:org.example.Manager/ListItems");
    assert_eq!(list.triggers[0].event, "dbus_call");
    assert_eq!(list.triggers[0].evidence, vec!["org.example.Manager.xml:6"]);
    let eff = &list.branches[0].effects[0];
    assert_eq!(eff.op, EffectOp::UnknownEffect);
    assert_eq!(eff.reversible, Reversibility::Unknown);
    assert_eq!(
        eff.detail.as_deref(),
        Some("D-Bus interface declaration only; implementation lives in service binary")
    );

    let reset = by_action["os.dbus.method.org_example_Manager.Reset"];
    assert_eq!(reset.status, MappingStatus::Partial);
    assert_eq!(reset.triggers[0].evidence, vec!["org.example.Manager.xml:9"]);
}

#[test]
fn udev_rules_extract_run_symlink_systemd_wants_and_dynamic_unknown() {
    let dir = TempDir::new("udev");
    dir.write(
        "99-example.rules",
        r#"# Comment line ignored
ACTION=="add", SUBSYSTEM=="usb", ENV{SYSTEMD_WANTS}+="example-usb.service"
ACTION=="add", SUBSYSTEM=="block", SYMLINK+="disk/by-label/example"
ACTION=="remove", KERNEL=="ttyUSB*", RUN+="/usr/bin/cleanup-usb %k"
ACTION=="change", RUN+="$env{DYNAMIC_HELPER} %k"
SUBSYSTEM=="misc", TAG+="systemd", ENV{SYSTEMD_WANTS}="example-misc.service"
"#,
    );

    let lib = tlib::extract_repo(dir.path()).unwrap();
    let by_action: BTreeMap<_, _> = lib
        .actions
        .iter()
        .map(|a| (a.action.as_str(), a))
        .collect();

    assert_eq!(lib.actions.len(), 5);

    // Line 2: ENV{SYSTEMD_WANTS}+=
    let l2 = by_action["os.udev.99_example.l2"];
    assert_eq!(l2.triggers[0].surface, Surface::Hook);
    assert_eq!(l2.branches[0].guards[0].predicate, "os.udev_action");
    assert_eq!(l2.branches[0].guards[0].value, json!("add"));
    let e2 = &l2.branches[0].effects[0];
    assert_eq!(e2.op, EffectOp::StateChange);
    assert_eq!(e2.target, "proc:systemd/example-usb.service");
    assert_eq!(e2.timing.when, TimingPhase::OnEvent);
    assert_eq!(e2.timing.delay.as_deref(), Some("on_udev_event"));

    // Line 3: SYMLINK+=
    let l3 = by_action["os.udev.99_example.l3"];
    let e3 = &l3.branches[0].effects[0];
    assert_eq!(e3.op, EffectOp::Create);
    assert_eq!(e3.target, "fs:/dev/disk/by-label/example");
    assert_eq!(e3.timing.when, TimingPhase::OnEvent);
    assert_eq!(e3.timing.delay.as_deref(), Some("on_udev_event"));

    // Line 4: RUN+= static command
    let l4 = by_action["os.udev.99_example.l4"];
    assert_eq!(l4.branches[0].guards[0].value, json!("remove"));
    let e4 = &l4.branches[0].effects[0];
    assert_eq!(e4.target, "proc:exec//usr/bin/cleanup-usb");
    assert_eq!(e4.timing.when, TimingPhase::OnEvent);

    // Line 5: RUN+= dynamic $env{...} -> UNKNOWN_EFFECT
    let l5 = by_action["os.udev.99_example.l5"];
    assert_eq!(l5.status, MappingStatus::Partial);
    assert_eq!(l5.unknown_count, 1);
    let e5 = &l5.branches[0].effects[0];
    assert_eq!(e5.op, EffectOp::UnknownEffect);
    assert_eq!(e5.timing.when, TimingPhase::OnEvent);

    // Line 6: TAG+="systemd", ENV{SYSTEMD_WANTS}= (no ACTION guard)
    let l6 = by_action["os.udev.99_example.l6"];
    assert!(l6.branches[0].guards.is_empty());
    assert!(
        l6.branches[0]
            .effects
            .iter()
            .any(|e| e.op == EffectOp::StateChange && e.target == "proc:systemd/example-misc.service")
    );
}

#[test]
fn combined_extraction_is_byte_deterministic() {
    let dir = TempDir::new("determinism");
    dir.write(
        "a.policy",
        r#"<policyconfig><action id="org.det.a"><description>A</description><defaults><allow_active>auth_admin</allow_active></defaults><annotate key="org.freedesktop.policykit.exec.path">/usr/bin/a</annotate></action></policyconfig>"#,
    );
    dir.write(
        "org.det.svc.service",
        "[D-BUS Service]\nName=org.det.svc\nExec=/bin/false\nSystemdService=det.service\n",
    );
    dir.write(
        "org.det.Iface.xml",
        r#"<node><interface name="org.det.Iface"><method name="Ping"/></interface></node>"#,
    );
    dir.write(
        "50-det.rules",
        "ACTION==\"add\", SYMLINK+=\"det0\"\n",
    );

    let y1 = to_canonical_yaml(&tlib::extract_repo(dir.path()).unwrap());
    let y2 = to_canonical_yaml(&tlib::extract_repo(dir.path()).unwrap());
    assert_eq!(y1, y2);
}

#[test]
fn real_fedora_os_boundary_directories_extract_cleanly() {
    let checks: &[(&str, &str)] = &[
        ("/usr/share/polkit-1/actions", "os.polkit."),
        ("/usr/share/dbus-1/system-services", "os.dbus.service."),
        ("/usr/share/dbus-1/interfaces", "os.dbus.method."),
        ("/usr/lib/udev/rules.d", "os.udev."),
    ];

    for (dir_str, expected_prefix) in checks {
        let path = Path::new(dir_str);
        if !path.is_dir() {
            continue;
        }
        let lib = tlib::extract_repo(path).unwrap();
        assert!(
            lib.frontends.contains(&"linux-os".to_string()),
            "expected linux-os frontend for {dir_str}"
        );
        let matching = lib
            .actions
            .iter()
            .filter(|a| a.action.starts_with(expected_prefix))
            .count();
        assert!(
            matching > 0,
            "expected at least one action with prefix {expected_prefix} from {dir_str}, got {}",
            lib.summary.total_actions
        );

        // Every guard emitted from real Fedora configs must obey canonical vocabulary
        for act in &lib.actions {
            for br in &act.branches {
                for g in &br.guards {
                    assert!(
                        validate_predicate(&g.predicate, &g.value),
                        "invalid guard in {dir_str} / {}: {g:?}",
                        act.action
                    );
                }
            }
        }
    }
}
