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
        let mut cfg = policy();
        cfg.rules = Default::default();
        let result = manager.apply_snapshot(
            &cfg,
            snap,
            &mut |args| {
                assert!(!args.contains(&"1111"));
                assert!(!args.contains(&"replace"));
                if routes.starts_with("default") {
                    assert!(!args.starts_with(&["route", "add", "default"]));
                }
                if routes.starts_with("unreachable") {
                    assert!(!args.contains(&"fwmark"));
                }
                true
            },
            || panic!("preflight allowed setup"),
        );
        assert!(matches!(result, RouteSyncResult::Conflict(_)));
        assert!(!manager.has_route(&cfg.wans[0]));
    }
}

#[test]
fn secondary_owner_is_visible_in_every_order() {
    let ips = [1, 2, 3].map(|n| Ipv4Addr::new(192, 0, 2, n));
    for a in 0..3 {
        for b in 0..3 {
            if a == b {
                continue;
            }
            let mut live = snapshot::Addresses::default();
            live.observe("old", Some(1), ips[0]);
            for i in [a, b, 3 - a - b] {
                live.observe("other", Some(2), ips[i]);
            }
            assert!(!live.exclusive(1, ips[0]));
        }
    }
}

#[test]
fn lost_strict_path_can_retire_only_while_its_selectors_are_uncontested() {
    let cfg = policy();
    let journal = preflight::Journal::default();
    let mut snap = Snapshot::default();
    assert!(journal.validate(&cfg, &snap).is_err());
    assert!(journal.validate_selectors(&cfg, &snap).is_ok());
    snap.rules = "100: from all fwmark 0x4000000/0xfc000000 lookup 777".into();
    assert!(journal.validate_selectors(&cfg, &snap).is_err());
    snap = Snapshot::parse(String::new(), "default dev eth2 table 1000 proto 99", "");
    assert!(journal.validate_selectors(&cfg, &snap).is_err());
}

#[test]
fn each_selector_and_foreign_readback_protect_retiring_table() {
    let mut s = snapshot();
    s.rules
        .push_str("1100: from 192.0.2.9 lookup 1000\n1150: from all iif lo lookup 1000\n");
    let old = BTreeSet::from([(0, 1000)]);
    for pref in ["1000", "1100", "1150", "none"] {
        for readback in [
            "0: from all lookup 255\n",
            "789: from all to 10.0.0.0/8 lookup 1000\n",
            "",
        ] {
            let mut deletes = Vec::new();
            let result = rules::retire_with(
                &old,
                &BTreeMap::new(),
                &s,
                &mut parse_rules(&s.rules),
                &mut |args| {
                    if args[0] == "route" {
                        deletes.push(args.join(" "));
                        return true;
                    }
                    args[3] != pref
                },
                || Ok(readback.into()),
            );
            let ok = pref == "none" && readback.starts_with("0:");
            assert_eq!(result, ok);
            if ok {
                assert!(deletes.last().unwrap().contains("unreachable"));
            } else {
                assert!(deletes.is_empty());
            }
        }
    }
}
#[test]
fn witness_avoids_prefixes_peers_and_exhaustion() {
    let cfg = policy();
    let pool = snapshot::witnesses(
        "192.0.2.253 dev eth1\n198.18.0.0/15 dev eth2\n198.51.100.253 table 1500 dev wg\n",
    );
    assert_eq!(
        rules::witness(pool, &cfg).unwrap().to_string(),
        "203.0.113.253"
    );
    assert_eq!(
        rules::witness(snapshot::witnesses("192.0.0.0/2 dev x"), &cfg).unwrap_err(),
        "no_default_witness"
    );
}
