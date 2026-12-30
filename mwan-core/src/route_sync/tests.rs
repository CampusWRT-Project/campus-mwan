use super::*;

fn parse_gateway_from_proc_route(main: &str, dev: &str) -> Option<Ipv4Addr> {
    Snapshot::parse(String::new(), "", main)
        .interfaces
        .get(dev)?
        .gateway()
}

fn parse_connected_routes_from_proc_route(main: &str, dev: &str) -> Vec<(Ipv4Addr, u32)> {
    Snapshot::parse(String::new(), "", main)
        .interfaces
        .remove(dev)
        .unwrap_or_default()
        .networks
}

#[test]
fn parses_lowest_metric_default_gateway_from_proc_net_route() {
    let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth1\t00000000\t0101630A\t0003\t0\t0\t10\t00000000\t0\t0\t0
eth2\t00000000\t0102630A\t0003\t0\t0\t20\t00000000\t0\t0\t0
eth2\t0002630A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
    assert_eq!(
        parse_gateway_from_proc_route(sample, "eth1"),
        Some(Ipv4Addr::new(10, 99, 1, 1))
    );
    assert_eq!(
        parse_gateway_from_proc_route(sample, "eth2"),
        Some(Ipv4Addr::new(10, 99, 2, 1))
    );
    assert_eq!(parse_gateway_from_proc_route(sample, "eth3"), None);
}

#[test]
fn parses_connected_subnets_and_matches_existing_ip_rules() {
    let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
mdw1\t00000000\tFED4090A\t0003\t0\t0\t100\t00000000\t0\t0\t0
mdw1\t00D4090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
mdm2\t00D4090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
    assert_eq!(
        parse_connected_routes_from_proc_route(sample, "mdw1"),
        vec![(Ipv4Addr::new(10, 9, 212, 0), 24)]
    );
    assert_eq!(
        parse_connected_routes_from_proc_route(sample, "mdm2"),
        vec![(Ipv4Addr::new(10, 9, 212, 0), 24)]
    );
    assert!(is_p2p_dev("pppoe-wan"));
    assert!(is_p2p_dev("wg0"));
    assert!(!is_p2p_dev("mdw1"));
    assert!(!is_p2p_dev("eth1"));

    let rules = "\
0:\tfrom all lookup local
900:\tfrom all lookup main suppress_prefixlength 0
1000:\tfrom all fwmark 0x4000000/0xfc000000 lookup 1000
1002:\tfrom all fwmark 0xc000000/0xfc000000 lookup 1002
1102:\tfrom 10.9.212.155 lookup 1002
";
    let rules = parse_rules(rules);
    assert!(rules.contains(&Rule::Suppress));
    assert!(rules.contains(&Rule::Mark(0, 1000)));
    assert!(rules.contains(&Rule::Mark(2, 1002)));
    assert!(!rules.contains(&Rule::Mark(1, 1001)));
    assert!(rules.contains(&Rule::Source(2, 1002, Ipv4Addr::new(10, 9, 212, 155))));
    assert!(!rules.contains(&Rule::Source(2, 1002, Ipv4Addr::new(10, 9, 212, 156))));
    let local = parse_rules("1150: from all iif lo lookup 1001");
    assert!(local.contains(&Rule::Local(1001)));
    assert!(!local.contains(&Rule::Local(1000)));
}

#[test]
fn picks_lowest_metric_healthy_wan_for_local_out_rule() {
    let make_wan = |slot: u32, dev: &str, metric: u32, gw: Option<Ipv4Addr>| WanConfig {
        capacity: None,
        sentinel: None,
        path_epoch: 0,
        ifindex: None,
        resolved: None,
        slot,
        name: format!("md_{slot}"),
        line_id: format!("md_{slot}"),
        requested_slot: None,
        auto_table: false,
        dev: dev.to_string(),
        enabled: true,
        weight: 1,
        metric,
        table_id: 1000 + slot,
        fwmark: (slot + 1) << 26,
        gateway: gw,
        probe_mode: crate::config::ProbeMode::Tcp,
        targets: vec![],
        interval_ms: 3000,
        timeout_ms: 1500,
        down_count: 5,
        up_count: 2,
    };
    let wans = vec![
        make_wan(0, "mdw1", 100, Some(Ipv4Addr::new(10, 9, 212, 254))),
        make_wan(1, "mdm2", 110, Some(Ipv4Addr::new(10, 9, 212, 254))),
    ];
    let slots = wans
        .iter()
        .map(|w| {
            (
                w.slot,
                ManagedSlot {
                    dev: w.dev.clone(),
                    table_id: w.table_id,
                    gateway: w.gateway,
                    wan_ip: None,
                    ready: true,
                },
            )
        })
        .collect();
    assert_eq!(
        pick_local_out_table(&wans, &[LinkState::Up, LinkState::Up], &slots),
        Some(1000)
    );
    // Fails over router-local NTP/prober traffic to mdm2 when mdw1 is down
    assert_eq!(
        pick_local_out_table(&wans, &[LinkState::Down, LinkState::Up], &slots),
        Some(1001)
    );
    // Returns None when all WANs are down
    assert_eq!(
        pick_local_out_table(&wans, &[LinkState::Down, LinkState::Down], &slots),
        None
    );
}

#[test]
fn validates_iface_names_for_scoped_retirement() {
    assert!(is_safe_iface_name("mdw1"));
    assert!(is_safe_iface_name("eth0.35"));
    assert!(is_safe_iface_name("pppoe-wan"));
    assert!(!is_safe_iface_name(""));
    assert!(!is_safe_iface_name("../eth0"));
    assert!(!is_safe_iface_name("this_interface_name_is_too_long"));
}

fn steady(n: usize) -> (LoadedConfig, Snapshot) {
    use std::fmt::Write;
    let mut config = String::new();
    let mut rules = String::from(
        "900: from all lookup 254 suppress_prefixlength 0\n1150: from all iif lo lookup 1000\n",
    );
    let mut main = String::from("Iface\n");
    let mut tables = String::new();
    for i in 0..n {
        let table = 1000 + i;
        let dev = format!("mw{i}");
        writeln!(
            config,
            "wan w{i} {dev} 1 {i} {table} none - 2000 1000 3 2 -"
        )
        .unwrap();
        writeln!(main,"{dev} 00000000 0101630A 0003 0 0 10 00000000\n{dev} 0001630A 00000000 0001 0 0 0 00FFFFFF").unwrap();
        writeln!(rules,"{table}: from all fwmark {:#x}/0xfc000000 lookup {table}\n{}: from 10.99.1.2 lookup {table}",mwan_common::wan_slot_mark(i as u32),1100+i).unwrap();
        writeln!(tables,"10.99.1.0/24 dev {dev} table {table} proto 242 scope 253 src 10.99.1.2\ndefault via 10.99.1.1 dev {dev} table {table} proto 242 src 10.99.1.2 onlink\nunreachable default table {table} proto 242 metric 65535").unwrap();
    }
    let mut snapshot = Snapshot::parse(rules, &tables, &main);
    for dev in snapshot.interfaces.values_mut() {
        dev.ip = Some(Ipv4Addr::new(10, 99, 1, 2));
    }
    (crate::config::parse_config_str(&config).unwrap(), snapshot)
}

#[test]
fn ten_steady_passes_need_only_two_snapshot_reads_each() {
    for n in [4, 8, 24] {
        let mut manager = RouteManager::new();
        let mut mutations = Vec::new();
        let mut record = |args: &[&str]| {
            mutations.push(args.join(" "));
            true
        };
        for _ in 0..10 {
            let (cfg, snapshot) = steady(n);
            assert_eq!(
                manager.reconcile(&cfg, Ok(snapshot), &mut record),
                RouteSyncResult::Ready
            );
            let rules = manager.rule_snapshot.take().unwrap();
            manager.sync_local(&cfg, &vec![LinkState::Up; n], rules, &mut record);
            assert_eq!(manager.local_out_table, Some(1000));
        }
        assert!(mutations.is_empty(), "{mutations:?}");
        println!(
            "W9 {n} WANs x10: old {} calls/pass ({} writes) -> 2 reads, {} writes total",
            2 + 3 * n,
            3 * n,
            mutations.len()
        );
    }
}

#[test]
fn preflight_failure_preserves_identity_and_install_failure_is_not_ready() {
    let (cfg, snapshot) = steady(1);
    let mut manager = RouteManager::new();
    assert_eq!(
        manager.reconcile(&cfg, Ok(snapshot), &mut |_| true),
        RouteSyncResult::Ready
    );
    let mut replacement = cfg.clone();
    replacement.wans[0].dev = "mw_new".into();
    replacement.wans[0].table_id = 1200;
    replacement.wans[0].gateway = Some(Ipv4Addr::new(10, 99, 1, 1));
    for failure in ["rules", "route tables", "/proc/net/route", "getifaddrs"] {
        let result = manager.reconcile(&replacement, Err(failure.into()), &mut |_| {
            panic!("mutated after failed preflight")
        });
        assert_eq!(result, RouteSyncResult::SnapshotFailed(failure.into()));
        assert!(manager.has_route(&cfg.wans[0]));
        assert!(!manager.has_route(&replacement.wans[0]));
    }
    assert_eq!(
        manager.reconcile(&replacement, Ok(steady(1).1), &mut |args| !args
            .starts_with(&["route", "add", "default"])),
        RouteSyncResult::ApplyFailed
    );
    assert!(!manager.has_route(&replacement.wans[0]));
    assert_eq!(
        manager.reconcile(&replacement, Ok(Snapshot::default()), &mut |_| true),
        RouteSyncResult::Ready
    );
    assert!(manager.has_route(&replacement.wans[0]));
    replacement.wans[0].gateway = None;
    assert_eq!(
        manager.reconcile(&replacement, Ok(Snapshot::default()), &mut |_| true),
        RouteSyncResult::Unresolved
    );
    assert!(!manager.has_route(&replacement.wans[0]));
    println!("W7 four failed preflights: 0 retirements, stale readiness rejected, install retried");
}

#[test]
fn repairs_only_missing_rule_changed_gateway_and_retired_owned_prefix() {
    let (mut cfg, mut snapshot) = steady(4);
    cfg.wans[2].gateway = Some(Ipv4Addr::new(10, 99, 1, 254));
    snapshot.rules = snapshot
        .rules
        .replace("1002: from all fwmark", "1234: from all fwmark");
    snapshot
        .tables
        .get_mut(&1002)
        .unwrap()
        .push(Route::Connected("10.98.1.0/24".into(), "mw2".into(), None));
    let foreign = Snapshot::parse(
        String::new(),
        "10.98.1.0/24 dev mw2 table 1002 proto 99 scope link",
        "",
    );
    assert!(foreign.tables.is_empty());
    let mut manager = RouteManager::new();
    let mut calls = Vec::new();
    assert_eq!(
        manager.reconcile(&cfg, Ok(snapshot), &mut |args| {
            calls.push(args.join(" "));
            true
        }),
        RouteSyncResult::Ready
    );
    assert_eq!(calls.len(), 3);
    assert!(calls[0].contains("default via 10.99.1.254 dev mw2"));
    assert!(calls[1].contains("route del 10.98.1.0/24 dev mw2"));
    assert!(calls[2].contains("rule add pref 1002"));
}

#[test]
fn ignores_invalid_rows_and_nondefault_zero_prefix_routes() {
    let routes = "header\n\
            eth1 00000000 invalid 0003 0 0 1 00000000\n\
            eth1 00000000 0201630A 0003 0 0 2 00000080\n\
            eth1 00000000 0101630A 0003 0 0 3 00000000\n";
    assert_eq!(
        parse_gateway_from_proc_route(routes, "eth1"),
        Some(Ipv4Addr::new(10, 99, 1, 1))
    );
}
