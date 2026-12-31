use std::path::PathBuf;
use std::process;

pub struct CliArgs {
    pub ebpf_path: PathBuf,
    pub iface: String,
    pub config_path: PathBuf,
    pub stats_file: PathBuf,
    pub stats_interval_ms: u64,
    pub no_route_sync: bool,
    pub managed: bool,
    pub check: bool,
    pub ack: Option<String>,
    pub explain: Option<String>,
}

pub fn parse_args() -> CliArgs {
    let mut args = CliArgs {
        ebpf_path: PathBuf::from("/usr/lib/campus-mwan/mwan-ebpf"),
        iface: "br-lan".to_string(),
        config_path: PathBuf::from("/tmp/campus-mwan/policy.conf"),
        stats_file: PathBuf::from("/tmp/campus-mwan/mwan_stats.json"),
        stats_interval_ms: 1000,
        no_route_sync: false,
        managed: false,
        check: false,
        ack: None,
        explain: None,
    };

    let argv: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "--managed" => {
                args.managed = true;
                i += 1;
            }
            "--check" | "--check-policy" => {
                args.check = true;
                i += 1;
            }
            "--check-receipt" if i + 1 < argv.len() => {
                args.ack = Some(argv[i + 1].clone());
                i += 2;
            }
            "--explain-selection" | "explain_selection" if i + 1 < argv.len() => {
                args.explain = Some(argv[i + 1].clone());
                i += 2;
            }
            "--ebpf" if i + 1 < argv.len() => {
                args.ebpf_path = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--iface" if i + 1 < argv.len() => {
                args.iface = argv[i + 1].clone();
                i += 2;
            }
            "--config" | "--policy" if i + 1 < argv.len() => {
                args.config_path = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--stats-file" if i + 1 < argv.len() => {
                args.stats_file = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--stats-interval-ms" if i + 1 < argv.len() => {
                args.stats_interval_ms = argv[i + 1]
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (200..=60000).contains(n))
                    .unwrap_or_else(|| process::exit(2));
                i += 2;
            }
            "--no-route-sync" => {
                args.no_route_sync = true;
                i += 1;
            }
            "-h" | "--help" => {
                eprintln!(
                    "Usage: mwan-core [--ebpf PATH] [--iface br-lan] [--config PATH] [--stats-file PATH] [--stats-interval-ms MS] [--no-route-sync] [--managed] [--check-policy | --check-receipt REQUEST_ID | --explain-selection JSON]"
                );
                process::exit(0);
            }
            _ => process::exit(2),
        }
    }
    args
}
