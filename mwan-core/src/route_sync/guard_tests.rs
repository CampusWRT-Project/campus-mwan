use super::*;

fn policy() -> LoadedConfig {
    crate::config::parse_config_str(
        "wan first eth1 1 10 1000 none - 1000 500 3 2 192.0.2.1\nclient 192.168.1.2 pin first 0",
    )
    .unwrap()
}

fn snapshot() -> Snapshot {
    Snapshot::parse(
        "900: from all lookup main suppress_prefixlength 0\n1000: from all fwmark 0x4000000/0xfc000000 lookup 1000\n".into(),
        "default via 192.0.2.1 dev eth1 table 1000 proto 242 onlink\nunreachable default table 1000 proto 242 metric 65535",
        "",
    )
}

#[test]
fn install_guard_first_and_never_expose_a_failed_guard() {
    let cfg = policy();
    for success in [true, false] {
        let mut manager = RouteManager::new();
        let mut commands = Vec::new();
        let result = manager.reconcile(&cfg, Ok(Snapshot::default()), &mut |args| {
            commands.push(args.join(" "));
            success || !args.contains(&"unreachable")
        });
        let guard = commands
            .iter()
            .position(|c| c.contains("unreachable default metric 65535"))
            .unwrap();
        let mark = commands.iter().position(|c| c.contains("fwmark"));
        assert_eq!(manager.has_route(&cfg.wans[0]), success);
        if success {
            assert_eq!(result, RouteSyncResult::Ready);
            assert!(guard < mark.unwrap());
            assert_eq!(
                manager.reconcile(&cfg, Ok(snapshot()), &mut |_| panic!("steady WAN changed")),
                RouteSyncResult::Ready
            );
        } else {
            assert_eq!(result, RouteSyncResult::ApplyFailed);
            assert!(mark.is_none());
        }
    }
}

#[test]
fn guard_survives_failed_mark_retirement_and_retries_in_order() {
    let mut manager = RouteManager::new();
    let cfg = policy();
    assert_eq!(
        manager.reconcile(&cfg, Ok(snapshot()), &mut |_| true),
        RouteSyncResult::Ready
    );
    let disabled = LoadedConfig {
        manage_routes: false,
        ..Default::default()
    };
    assert_eq!(
        manager.reconcile(&disabled, Ok(snapshot()), &mut |args| {
            assert!(!args.contains(&"unreachable"));
            !args.contains(&"fwmark")
        }),
        RouteSyncResult::ApplyFailed
    );
    let mut duplicate = snapshot();
    duplicate
        .rules
        .push_str("1000: from all fwmark 0x4000000/0xfc000000 lookup 1000\n");
    let mut marks = 0;
    let mut removed = false;
    assert_eq!(
        manager.reconcile(&disabled, Ok(duplicate), &mut |args| {
            if args.contains(&"fwmark") {
                marks += 1;
            }
            if args.contains(&"unreachable") {
                assert_eq!(marks, 2);
                removed = true;
            }
            true
        }),
        RouteSyncResult::Ready
    );
    assert!(removed);
}

#[test]
fn a_failed_replacement_never_retires_the_active_mark_or_table() {
    let mut manager = RouteManager::new();
    let mut cfg = policy();
    assert_eq!(
        manager.reconcile(&cfg, Ok(snapshot()), &mut |_| true),
        RouteSyncResult::Ready
    );
    cfg.wans[0].table_id = 1200;
    let result = manager.reconcile(&cfg, Ok(snapshot()), &mut |args| {
        assert!(!args.contains(&"del"));
        !args.contains(&"unreachable")
    });
    assert_eq!(result, RouteSyncResult::ApplyFailed);
    assert!(!manager.has_route(&cfg.wans[0]));
}

#[test]
fn foreign_table_and_protocol_collisions_are_read_only() {
    let mut manager = RouteManager::new();
    for (rules, routes) in [
        ("999: from all fwmark 0x4000000/0xfc000000 lookup 1111", ""),
        ("", "default via 192.0.2.1 dev eth2 table 1000 proto 99"),
        ("", "unreachable default table 1000 proto 99 metric 65535"),
    ] {
        let snap = Snapshot::parse(rules.to_owned(), routes, "");
        let cfg = policy();
        let result = manager.reconcile(&cfg, Ok(snap), &mut |args| {
            assert!(!args.contains(&"1111"));
            assert!(!args.contains(&"replace"));
            if routes.starts_with("default") {
                assert!(!args.starts_with(&["route", "add", "default"]));
            }
            if routes.starts_with("unreachable") {
                assert!(!args.contains(&"fwmark"));
            }
            true
        });
        assert!(matches!(result, RouteSyncResult::Conflict(_)));
        assert!(!manager.has_route(&cfg.wans[0]));
    }
}
