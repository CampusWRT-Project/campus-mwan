use super::*;

#[test]
fn parses_full_policy_config_and_resolves_wan_names() {
    let sample = r#"
# Campus-MWAN test policy
enabled=1
mode=weighted
sticky_mode=flow
sticky_timeout_s=300
lan_ip=192.168.100.1
lan_mask=255.255.255.0
preserve_mark=1
manage_routes=1
flush_ct_on_fail=1

lpm 10.88.5.7/16 pin wan2 0
client 192.168.100.55 mode lowest_rtt

wan wan1 eth1 3 10 1000 tcp 223.5.5.5:53,119.29.29.29:53 1500 800 3 2 10.0.1.1
wan wan2 eth2 1 20 1001 icmp 114.114.114.114 2000 1000 2 2 -
"#;
    let cfg = parse_config_str(sample).expect("parse should succeed");
    assert_eq!(cfg.global.enabled, 1);
    assert_eq!(cfg.global.default_mode, MODE_WEIGHTED);
    assert_eq!(cfg.global.sticky_mode, STICKY_FLOW);
    assert_eq!(cfg.global.sticky_timeout_s, 300);
    assert_eq!(
        cfg.global.lan_ip_host,
        u32::from(Ipv4Addr::new(192, 168, 100, 1))
    );
    assert_eq!(
        cfg.global.lan_mask_host,
        u32::from(Ipv4Addr::new(255, 255, 255, 0))
    );
    assert_eq!(cfg.global.flags, CFG_FLAG_PRESERVE_MARK);
    assert_eq!(cfg.global.wan_count, 2);
    assert!(cfg.manage_routes);
    assert!(cfg.flush_ct_on_fail);

    assert_eq!(cfg.wans[0].name, "wan1");
    assert_eq!(cfg.wans[0].fwmark, 0x0400_0000);
    assert_eq!(cfg.wans[0].gateway, Some(Ipv4Addr::new(10, 0, 1, 1)));
    assert_eq!(cfg.wans[0].targets.len(), 2);

    assert_eq!(cfg.wans[1].name, "wan2");
    assert_eq!(cfg.wans[1].fwmark, 0x0800_0000);
    assert_eq!(cfg.wans[1].gateway, None);
    assert_eq!(cfg.wans[1].probe_mode, ProbeMode::Icmp);

    // Two-pass rule resolution works even when rules appear before wan definitions
    assert_eq!(cfg.lpm_rules.len(), 1);
    assert_eq!(cfg.lpm_rules[0].cidr_str, "10.88.0.0/16");
    assert_eq!(cfg.lpm_rules[0].rule.action, RULE_ACTION_PIN);
    assert_eq!(cfg.lpm_rules[0].rule.wan_idx, 1);
    assert_eq!(cfg.lpm_rules[0].rule.fallback, 0);

    assert_eq!(cfg.client_rules.len(), 1);
    assert_eq!(cfg.client_rules[0].rule.action, RULE_ACTION_MODE);
    assert_eq!(cfg.client_rules[0].rule.mode, MODE_LOWEST_RTT);
}

#[test]
fn rejects_invalid_cidrs_silently_and_enforces_max_wans() {
    assert_eq!(parse_cidr_host("192.168.1.1/33"), None);
    assert_eq!(parse_cidr_host("not-an-ip/24"), None);
    assert_eq!(
        parse_cidr_host("203.0.113.99"),
        Some((u32::from(Ipv4Addr::new(203, 0, 113, 99)), 32))
    );

    let mut text = String::new();
    for i in 0..=MAX_WANS {
        text.push_str(&format!(
            "wan w{i} eth{i} 1 10 {} none - 1000 500 3 2 -\n",
            1000 + i
        ));
    }
    assert!(parse_config_str(&text)
        .unwrap_err()
        .starts_with("budget_exceeded"));
}

#[test]
fn rejects_conflicting_table_ids_across_multiple_wans() {
    let sample = "\
enabled=1
mode=weighted
sticky_mode=flow
wan wan1 eth1 1 10 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan2 eth2 1 20 1001 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan3 eth3 1 30 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan4 eth4 1 40 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
";
    assert!(parse_config_str(sample).unwrap_err().contains("duplicate"));
}

#[test]
fn rejects_reserved_tables_and_invalid_devices() {
    for table in [99, 253, 254, 255, 1240, 1241, 65001] {
        assert!(
            parse_config_str(&format!("wan w eth1 1 10 {table} none - 1000 500 3 2 -")).is_err()
        );
    }
    for dev in ["all", "default", ".", "-test", "bad/name", "bad\0name"] {
        assert!(parse_config_str(&format!("wan w {dev} 1 10 1000 none - 1000 500 3 2 -")).is_err());
    }
}

#[test]
fn rejects_missing_pins_and_overflow_and_rebinds_names_on_reorder() {
    let primary = "wan primary eth1 1 10 1000 none - 1000 500 3 2 -\n";
    let backup = "wan backup pppoe-2 1 20 1001 none - 1000 500 3 2 -\n";
    let pin = "client 192.0.2.1 pin backup 0\n";
    assert!(parse_config_str(&format!("{primary}{pin}"))
        .unwrap_err()
        .contains("backup"));
    for (first, second, slot) in [(primary, backup, 1), (backup, primary, 0)] {
        let cfg = parse_config_str(&format!("{pin}{first}{second}")).unwrap();
        assert_eq!(cfg.client_rules[0].rule.wan_idx, slot);
        assert_eq!(cfg.client_rules[0].rule.fallback, 0);
    }
    for (rule, limit) in [(pin, 256), ("lpm 10.0.0.0/8 pin backup 0\n", 1024)] {
        let mut full = backup.to_owned();
        for i in 0..limit {
            full.push_str(&format!(
                "{} 10.0.{}.{} pin backup 0\n",
                if limit == 256 { "client" } else { "lpm" },
                i / 256,
                i % 256
            ));
        }
        assert!(parse_config_str(&full).is_ok());
        assert!(parse_config_str(&format!("{full}{rule}"))
            .unwrap_err()
            .contains("maximum"));
    }
}

#[test]
fn preserves_http_queries_and_rejects_alias_conflicts() {
    let sample = "wan uplink eth0 1 10 1000 http http://192.0.2.1/check?a=1 1000 500 3 2 -\n\
                      wan backup uplink 1 20 1001 none - 1000 500 3 2 -\n\
                      client 192.0.2.3 pin uplink";
    assert!(parse_config_str(sample).is_err());
    let cfg = parse_config_str(&sample.replace("backup uplink", "backup eth2")).unwrap();
    assert_eq!(cfg.wans[0].targets[0], "http://192.0.2.1/check?a=1");
    assert_eq!(cfg.client_rules[0].rule.wan_idx, 0);
    assert!(parse_config_str(&sample.replace("wan backup", "wan uplink")).is_err());
}

#[test]
fn strict_policy_rejections() {
    let base = "wan p eth1 1 10 1000 none - 2000 1000 3 2 -\n";
    for bad in [
        "mode=typo",
        "sticky_mode=bad",
        "enabled=2",
        "family=dual",
        "client 2001:db8::1 pin p 0",
        "client 10.0.0.1 mode typo",
        "client 10.0.0.1 pin missing 0",
        "lpm 10.0.1.1/24 pin p\nlpm 10.0.1.2/24 pin p",
        "wan y eth2 1 1 1000 none - 2000 1000 3 2",
    ] {
        assert!(parse_config_str(&format!("{base}{bad}")).is_err(), "{bad}");
    }
    for invalid in ["abc", "0", "101", "-1", "4294967296"] {
        assert!(parse_config_str(&base.replace(" 1 10", &format!(" {invalid} 10"))).is_err());
    }
}

#[test]
fn service_and_capacity_require_complete_consistent_metadata() {
    let base = "wan a eth1 1 10 1000 http 192.0.2.1,192.0.2.2 1000 500 3 2\nwan b eth2 1 20 1001 none - 1000 500 3 2\n";
    let plan =
        format!("{base}capacity a shared 12500000 2500000 12500000 2500000\nservice a 200:alive\n");
    assert!(parse_config_str(&plan).is_ok());
    for invalid in [
        "capacity b shared 6250000 1250000 999 2500000",
        "capacity b group 0 1 1 1",
        "service b 204",
        "service a 302",
    ] {
        assert!(parse_config_str(&format!("{plan}{invalid}")).is_err());
    }
    assert!(parse_config_str(&plan.replace("192.0.2.2", "192.0.2.1")).is_err());
}

#[test]
fn line_and_symmetric_scope_validation() {
    let a = "wan a eth1 1 10 auto none - 1000 500 3 2 line_id=first";
    let b = "wan b eth2 1 20 auto none - 1000 500 3 2 - line_id=second";
    let t = format!("symmetric_return=1\n{a}\n{b}");
    let c = parse_config_str(&t).unwrap();
    assert!(c.symmetric_return);
    assert_eq!(c.wans[0].line_id, "first");
    for bad in [
        t.replace("second", "first"),
        t.replace("eth2", "eth1"),
        t.replace("eth1", "lo"),
        format!("manage_routes=0\n{t}"),
        t.replace("first", "!invalid"),
    ] {
        assert!(parse_config_str(&bad).is_err(), "{bad}");
    }
}

#[test]
fn cidr_union_excludes_only_provable_bypasses_and_all_clients() {
    let run = |text: &str| {
        parse_config_str(&format!("wan a eth1 1 1 auto none - 1000 500 2 2\n{text}"))
            .unwrap()
            .coverage(|_, _| {})
    };
    let halves="lpm 192.0.2.91/24 mode weighted\nlpm 192.0.2.0/25 mode weighted\nlpm 192.0.2.128/25 mode failover";
    assert_eq!(run(halves), 1);
    assert_eq!(run(&halves.replace("128/25", "128/26")), 0);
    assert_eq!(
        run(&format!(
            "{}\nlpm 192.0.2.192/26 mode failover",
            halves.replace("128/25", "128/26")
        )),
        1
    );
    assert_eq!(run("lpm 0.0.0.0/0 mode weighted\nlpm 0.0.0.0/1 mode weighted\nlpm 128.0.0.0/1 mode weighted"),1);
    let clients="lpm 203.0.113.9/32 pin a 0\nclient 10.0.0.0 pin a 1\nclient 10.0.0.2 pin a 1\nclient 10.0.0.3 mode failover";
    assert_eq!(run(clients), 0);
    let lan = format!("lan_ip=10.0.0.1\nlan_mask=255.255.255.252\n{clients}");
    assert_eq!(run(&lan), 1);
    assert_eq!(run(&lan.replace("10.0.0.2", "10.0.0.9")), 0);
    assert_eq!(run("lpm 255.255.255.255/32 mode weighted"), 1);
}
