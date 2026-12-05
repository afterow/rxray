//! 进程启动：参数分发、日志初始化、各子命令入口。

#![allow(unused_imports)]

use crate::*;

pub(crate) async fn async_main() {
    let cmd = match parse_args_from(std::env::args().skip(1).collect()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            eprintln!("{}", usage());
            std::process::exit(2);
        }
    };
    match cmd {
        Command::Version => println!("{}", version_statement()),
        Command::Help(path) => {
            if path.is_empty() {
                println!("{}", usage());
            } else if let Some(text) = cmdhelp::help_for(&path) {
                print!("{text}");
            } else {
                println!("{}", cmdhelp::unknown_topic(&path));
                std::process::exit(2);
            }
        }
        Command::Convert(args) => {
            if let Err(e) = pbjson::run_cli(&args) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        Command::Unimplemented(name) => {
            eprintln!(
                "rxray: command \"{name}\" is not implemented yet (official 26.11.9 ships it)"
            );
            std::process::exit(1);
        }
        Command::Api(args) => {
            if let Err(e) = api_cli::run(&args).await {
                if !e.text.is_empty() {
                    eprintln!("{}", e.text);
                }
                std::process::exit(e.code);
            }
        }
        Command::Uuid(input) => println!("{}", gencmd::cmd_uuid(&input)),
        Command::X25519 {
            std_encoding,
            input,
        } => {
            println!("{}", gencmd::cmd_x25519(std_encoding, &input))
        }
        Command::Wg(input) => println!("{}", gencmd::cmd_wg(&input)),
        Command::MlKem768(input) => println!("{}", gencmd::cmd_mlkem768(&input)),
        Command::MlDsa65(input) => println!("{}", gencmd::cmd_mldsa65(&input)),
        Command::VlessEnc => println!("{}", gencmd::cmd_vlessenc()),
        Command::Tls(args) => {
            if let Err(e) = tls_tools::run_cli(&args).await {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        Command::Base64(args) => {
            if let Err(e) = gencmd::run_base64_cli(&args) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        Command::Dump(paths) => {
            // 官方 `executeRun` 先看 dump flag：只做文件解码 + `Config.Override` 合并，
            // 不走 Build 期校验；失败把错误打到 stdout 并以 23 退出（批次 312）。
            let paths = match pick_configs(paths, false) {
                Ok(p) => p,
                Err(e) => {
                    println!("{e}");
                    std::process::exit(23);
                }
            };
            // 官方 `core.GetMergedConfig` 只把 json / yaml / toml 收进待合并列表：
            // 扩展名解析不出格式的文件、以及 `.pb`（protobuf 不在 supported 里）都被静默跳过。
            let paths: Vec<String> = paths
                .into_iter()
                .filter(|p| matches!(crate::configfmt::config_format(p), "json" | "yaml" | "toml"))
                .collect();
            match crate::mergeconf::load_merged(&paths) {
                Ok(v) => print!("{}", crate::mergeconf::dump_text(&v)),
                Err(e) => {
                    println!("{e}");
                    std::process::exit(23);
                }
            }
        }
        Command::Test(paths) => {
            // 官方 `executeRun`：先版本横幅，再 `startXray`（内部 `getConfigFilePath(true)` 打 `Using …`）
            println!("{}", version_statement());
            let paths = match pick_configs(paths, true) {
                Ok(p) => p,
                Err(e) => {
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            };
            // 官方行为（差分基线，批次 314 复验）：`-test`/`run` 在读配置**之前**就为每个文件打印
            // `Reading config`，所以读文件/解码/Build 失败也带着这些行。官方这条 Info 是异步日志，
            // 失败退出时偶发丢失（见 KNOWN-DIFF），差分基线按「有行」录制，这里保持预打印。
            // 批次 361：`.pb` 配置走 protobuf 通路，官方不经 `infra/conf.Build`，
            // 只做反序列化 + `core.New` 建 feature。官方 pb loader 也不打
            // `Reading config`（那是 json/yaml/toml 的 serial reader 打的），
            // 且一旦有 pb 文件就不再读其他文件，所以这一支提前返回。
            if pb_requested(&paths) {
                match pb_test(&paths) {
                    Ok(()) => {
                        println!("Configuration OK.");
                        std::process::exit(0);
                    }
                    Err(e) => {
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                }
            }
            for p in &paths {
                print_serial_log(p);
            }
            match load_checked_paths(&paths) {
                Ok(cfg) => {
                    set_log_level(log_level_from(
                        cfg.log.as_ref().and_then(|l| l.log_level.as_deref()),
                    ));
                    flush_create_phase_warnings();
                    flush_pending_warnings();
                    log_line(LogLevel::Debug, "app/log: Logger started");
                    if let Err(e) = check_masque_servers(&cfg) {
                        flush_pending_warnings();
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                    if let Some(e) = dns_servers_startup_error(&cfg) {
                        flush_pending_warnings();
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                    if let Some(e) = dns_script_prepare_error(&cfg) {
                        flush_pending_warnings();
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                    // 官方 `-test` 也会创建 `app/router`，带 `localIP` 的规则那条
                    // warning 就是建条件时打的（批次 346）。
                    let _ = route::Router::from_config(&cfg);
                    println!("Configuration OK.");
                }
                Err(e) => {
                    // Official prints the warnings it already emitted before the
                    // build fails, then exits 23 so systemd does not restart.
                    flush_pending_warnings();
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            }
        }
        Command::Run(paths) => {
            // 官方 `run` 与 `-test` 同序：先版本横幅，再 `Using …` 探测行，再逐文件 `Reading config`。
            println!("{}", version_statement());
            let paths = match pick_configs(paths, true) {
                Ok(p) => p,
                Err(e) => {
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            };
            // 批次 361：`.pb` 的运行期（pb → 内部 handler 的映射）尚未实现，
            // 先做与 `-test` 相同的校验并明确报缺口，不伪造官方错误文案。
            if pb_requested(&paths) {
                if let Err(e) = pb_test(&paths) {
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
                eprintln!("rxray: protobuf 配置的运行期尚未实现（当前仅支持 -test 校验）");
                std::process::exit(1);
            }
            for p in &paths {
                print_serial_log(p);
            }
            let cfg = match load_checked_paths(&paths) {
                Ok(c) => c,
                Err(e) => {
                    flush_pending_warnings();
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            };
            set_log_level(log_level_from(
                cfg.log.as_ref().and_then(|l| l.log_level.as_deref()),
            ));
            // 官方 `log.New` 在 `core.New` 之前：`access`/`error` 在这里落到文件句柄。
            if let Err(e) = crate::logsink::configure(cfg.log.as_ref()) {
                eprintln!("Failed to start: main: failed to create server > {e}");
                std::process::exit(23);
            }
            // DNS 客户端 dispatch 的默认出站 tag（access 行 Detour 用）。
            if let Some(tag) = cfg
                .outbounds
                .first()
                .map(|o| o.tag.clone().unwrap_or_else(|| "direct".into()))
            {
                crate::logsink::set_dns_default_out(&tag);
            }
            // 官方在入站 handler 构建阶段（`Xray started` 之前）就校验 masquerade，
            // 失败按监听错误链打到 stderr 并以 255 退出（实测）。
            if let Some((port, addr, inner)) = masq_startup_failure(&cfg) {
                eprintln!(
                    "Failed to start: app/proxyman/inbound: failed to listen TCP on {port} > \
transport/internet: failed to listen on address: {addr} > {inner}"
                );
                std::process::exit(255);
            }
            if let Some(e) = dns_servers_startup_error(&cfg) {
                flush_pending_warnings();
                println!("Failed to start: {e}");
                std::process::exit(23);
            }
            if let Some(e) = dns_script_prepare_error(&cfg) {
                flush_pending_warnings();
                println!("Failed to start: {e}");
                std::process::exit(23);
            }
            log_line(LogLevel::Debug, "app/log: Logger started");
            emit_dns_clients(&cfg);
            emit_inbound_debug(&cfg);
            log_line(
                LogLevel::Warning,
                &format!("core: Xray {XRAY_COMPAT_VERSION} started"),
            );
            let raw_cfg = if paths.len() <= 1 {
                crate::configfmt::load_config_value(&paths[0]).ok()
            } else {
                crate::mergeconf::load_merged(&paths).ok()
            };
            install_shutdown_logger();
            if let Err(e) = run(cfg, raw_cfg).await {
                eprintln!("rxray: {e}");
                std::process::exit(1);
            }
        }
    }
}
