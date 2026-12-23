//! End-to-end cross-manifest OS composition tests combining real Fedora manifests
//! (D-Bus + systemd + Polkit + udev + desktop) and `calendar-app` inside one `ServiceIndex`.

use std::collections::BTreeMap;
use std::path::Path;

use tlib::compose::{BeforeRequest, ServiceIndex};
use tlib::extract_repo_with_registry;
use tlib::frontend::FrontendRegistry;
use tlib::schema::Surface;

#[test]
fn real_fedora_dbus_composes_into_systemd_across_separate_manifests() {
    let dbus_dir = Path::new("/usr/share/dbus-1/system-services");
    let systemd_dir = Path::new("/usr/lib/systemd/system");
    let polkit_dir = Path::new("/usr/share/polkit-1/actions");
    if !dbus_dir.is_dir() || !systemd_dir.is_dir() || !polkit_dir.is_dir() {
        return;
    }

    let reg = FrontendRegistry::default();
    let dbus_lib =
        extract_repo_with_registry(&reg, dbus_dir, Some("linux-os"), Some("fedora-dbus")).unwrap();
    let systemd_lib =
        extract_repo_with_registry(&reg, systemd_dir, Some("linux-os"), Some("fedora-systemd"))
            .unwrap();
    let polkit_lib =
        extract_repo_with_registry(&reg, polkit_dir, Some("linux-os"), Some("fedora-polkit"))
            .unwrap();

    let mut index = ServiceIndex::new();
    index.add_library(dbus_lib);
    index.add_library(systemd_lib);
    index.add_library(polkit_lib);

    // 1. Resolve D-Bus UDisks2 service by name
    let resolved = index.resolve(Some(Surface::Dbus), "org.freedesktop.UDisks2", None);
    assert!(
        !resolved.is_empty(),
        "expected to resolve org.freedesktop.UDisks2"
    );

    // 2. Query `os.dbus.service.org_freedesktop_UDisks2` with depth=1 and verify it composes
    //    into `fedora-systemd :: os.systemd.service.udisks2` across separate manifests!
    let udisks_entry = resolved
        .iter()
        .find(|r| r.app == "fedora-dbus" && r.action.starts_with("os.dbus.service."))
        .expect("missing fedora-dbus UDisks2 activation entry");

    let composed = index.before_composed(&BeforeRequest {
        app: "fedora-dbus".into(),
        action: udisks_entry.action.clone(),
        given: BTreeMap::new(),
        depth: 1,
        fields: None,
    });
    assert!(
        composed
            .linked_effects
            .iter()
            .any(|l| l.app == "fedora-systemd" && l.action == "os.systemd.service.udisks2"),
        "expected D-Bus UDisks2 to compose into fedora-systemd::os.systemd.service.udisks2; got: {:?}",
        composed
            .linked_effects
            .iter()
            .map(|l| (&l.app, &l.action))
            .collect::<Vec<_>>()
    );

    // 3. Query real `fstrim.timer` with depth=1 -> propagates has_irreversible=true from `fstrim.service`!
    let fstrim = index.before_composed(&BeforeRequest {
        app: "fedora-systemd".into(),
        action: "os.systemd.timer.fstrim".into(),
        given: BTreeMap::new(),
        depth: 1,
        fields: None,
    });
    assert!(
        fstrim.has_irreversible,
        "fstrim.timer composed at depth=1 must propagate irreversible discard from fstrim.service"
    );
}
