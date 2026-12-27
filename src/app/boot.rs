//! 进程启动：参数分发、日志初始化、各子命令入口。

#![allow(unused_imports)]

use crate::*;

pub(crate) async fn async_main() {
    let cmd = match parse_args_from(std::env::args().skip(1).collect()) {
        Ok(c) => c,
        Err(e) => {
            // 官方把三行（错误 + usage 行 + `Run 'xray help …'`）当成一个整体打印，
            // 文案已由 `cli` 侧组装，这里只负责输出与退出码。
            emit_line(&e);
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
                // 官方走 `fmt.Fprintf(os.Stderr, ...)`。
                eprintln!("{}", cmdhelp::unknown_topic(&path));
                std::process::exit(2);
            }
        }
        Command::Convert(args) => {
            if let Err(e) = pbjson::run_cli(&args) {
                // 官方错误路径是 `fmt.Fprintln(os.Stderr, err)`：即便文案自带尾换行也再补一个，
                // 于是 `unknown transport protocol: ` 拼上含换行的 network 原文时会多出空行；
                // 但裸 `xray convert` 的 usage 走 `fmt.Fprint`，不能再补。
                if pbjson::is_usage_text(&e) {
                    eprint!("{e}");
                } else {
                    eprintln!("{e}");
                }
                std::process::exit(cli_err_code(&e));
            }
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
        Command::VlessEnc(_) => println!("{}", gencmd::cmd_vlessenc()),
        Command::Tls(args) => {
            if let Err(e) = tls_tools::run_cli(&args).await {
                emit_line(&e);
                std::process::exit(cli_err_code(&e));
            }
        }
        Command::Base64(args) => {
            if let Err(e) = gencmd::run_base64_cli(&args) {
                emit_line(&e);
                std::process::exit(cli_err_code(&e));
            }
        }

        Command::Dump(paths) => {
            // 官方 `executeRun` 先看 dump flag：只做文件解码 + `Config.Override` 合并，
            // 不走 Build 期校验；失败把错误打到 stdout 并以 23 退出（批次 312）。
            let paths = match pick_configs_or_fatal(paths, false) {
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
                .filter(|p| {
                    matches!(
                        crate::configfmt::config_format_by_ext(p),
                        "json" | "yaml" | "toml"
                    )
                })
                .collect();
            // 官方 `-dump` 走 `core.GetMergedConfig`：格式只按扩展名挑，`-format` 不参与。
            match crate::mergeconf::load_merged_by_ext(&paths) {
                Ok((v, rules)) => print!("{}", crate::mergeconf::dump_text(&v, rules.as_deref())),
                Err(e) => {
                    println!("{e}");
                    std::process::exit(23);
                }
            }
        }
        Command::Test(paths) => {
            // 官方 `executeRun`：先版本横幅，再 `startXray`（内部 `getConfigFilePath(true)` 打 `Using …`）
            println!("{}", version_statement());
            let paths = match pick_configs_or_fatal(paths, true) {
                Ok(p) => p,
                Err(e) => {
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            };
            // 官方行为（差分基线，批次 314 复验）：`-test`/`run` 在读配置**之前**就为每个文件打印
            // `Reading config`，所以读文件/解码/Build 失败也带着这些行。官方这条 Info 是异步日志，
            // 失败退出时偶发丢失，差分基线按「有行」录制，这里保持预打印。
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
            match load_checked_paths(&paths) {
                Ok(cfg) => {
                    set_log_level(log_level_from(
                        cfg.log.as_ref().and_then(|l| l.log_level.as_deref()),
                    ));
                    if let Some(e) = crate::app::validate::log_mask_create_error(&cfg) {
                        flush_pending_warnings();
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                    // 官方 `-test` 也走 `core.New` 的 `app/log`：`access`/`error` 会真的
                    // 以 0600 创建（空文件），打不开就按 create server 链报错。
                    if let Err(e) = crate::logsink::configure(cfg.log.as_ref()) {
                        flush_pending_warnings();
                        println!("Failed to start: main: failed to create server > {e}");
                        std::process::exit(23);
                    }
                    flush_create_phase_warnings();
                    flush_pending_warnings();
                    // `-test` 走完校验就 `os.Exit`：官方这条 Debug 由异步 writer 输出，
                    // 进程退出前基本来不及落盘（实测 20 次只有 1 次出现），这里同样不打。
                    // `run` 分支照常打印（SIGTERM 后才退出，官方稳定输出）。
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
                    // 官方 `core.New` 里 `app/dns` 在 `app/router` 之前建，所以规则校验
                    // 要排在 DNS 之后才报。
                    if let Some(e) = crate::app::validate::router_create_error(&cfg) {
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
                    // 官方在构建失败前会把已经发出的告警原样打印出来，
                    // 然后以 23 退出，避免 systemd 重启。
                    flush_pending_warnings();
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            }
        }
        Command::Run(paths) => {
            // 官方 `run` 与 `-test` 同序：先版本横幅，再 `Using …` 探测行，再逐文件 `Reading config`。
            println!("{}", version_statement());
            let paths = match pick_configs_or_fatal(paths, true) {
                Ok(p) => p,
                Err(e) => {
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            };
            // `.pb` 与 `.json` 走同一份内部结构：pb 先按 schema dump 成 JSON 再构建，
            // 这样后面的 `core.New` 等价流程（日志、DNS、入站出站）只有一份实现。
            let loaded = if pb_requested(&paths) {
                pb_runtime_config(&paths)
            } else {
                load_checked_paths(&paths)
            };
            let cfg = match loaded {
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
            if let Some(e) = crate::app::validate::log_mask_create_error(&cfg) {
                // 官方 `core.CreateServer` 的失败由 `main` 用 `fmt.Println` 打到 stdout。
                println!("Failed to start: {e}");
                std::process::exit(23);
            }
            // 官方 `log.New` 在 `core.New` 之前：`access`/`error` 在这里落到文件句柄。
            if let Err(e) = crate::logsink::configure(cfg.log.as_ref()) {
                // 官方 `main/run.go` 的 `fmt.Println("Failed to start:", err)` 走 stdout。
                println!("Failed to start: main: failed to create server > {e}");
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
            if let Some(e) = crate::app::validate::router_create_error(&cfg) {
                flush_pending_warnings();
                println!("Failed to start: {e}");
                std::process::exit(23);
            }
            // 官方在 `proxy/*/config.go` 的 `Build` 里就同步写出弃用提示，早于
            // `app/log: Logger started`（实测 stdout 顺序：Warning → Debug Logger started）。
            flush_pending_warnings();
            log_line(LogLevel::Debug, "app/log: Logger started");
            // `policy.levels.*` 的超时（官方 `features/policy`）：先装好，入站/UDP
            // 会话回收都从这里取，缺省值与官方 `SessionDefault()` 一致。
            crate::app::policy::install(&cfg);
            emit_dns_clients(&cfg);
            emit_inbound_debug(&cfg);
            start_metrics(&cfg).await;
            // 建 server 期的告警（如 wireguard「Using built-in TCP/IP stack」）在 `run` 里
            // 同样要可见，官方顺序是在 `core: Xray … started` 之前输出。
            flush_create_phase_warnings();
            flush_pending_warnings();
            // `core: Xray … started` 不在 boot 里打：官方是在全部入站 feature `Start()` 完成
            // （listen 行都打完）之后才打，交给 `run()` 在监听就绪后输出。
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

/// 官方 `app/metrics` 的启动：绑定失败是致命错误（`Failed to start: listen tcp
/// <addr>: bind: …` 打 stdout、退出码 255），成功则先打 `app/metrics: Metrics
/// server listening on <addr>`（Info，位置在入站 `creating stream worker` 之后、
/// `listening tcp` 之前）再把 listener 交给后台任务。
async fn start_metrics(cfg: &Config) {
    let Some(listen) = cfg.metrics.as_ref().and_then(|m| m.listen.clone()) else {
        return;
    };
    match tokio::net::TcpListener::bind(&listen).await {
        Ok(l) => {
            log_line(
                LogLevel::Info,
                &format!("app/metrics: Metrics server listening on {listen}"),
            );
            tokio::spawn(async move {
                if let Err(e) = crate::obs::metrics::serve_listener(l).await {
                    eprintln!("rxray: metrics: {e}");
                }
            });
        }
        Err(e) => {
            println!(
                "Failed to start: listen tcp {listen}: {}",
                crate::app::run::go_bind_reason(&e)
            );
            std::process::exit(255);
        }
    }
}

/// 打印 CLI 报错：多行文案以 `\n` 结尾时不再额外补空行。
fn emit_line(text: &str) {
    if text.ends_with('\n') {
        eprint!("{text}");
    } else {
        eprintln!("{text}");
    }
}

/// `pick_configs` 的官方 `log.Fatal` 分支：目录读不出来时直接给 stderr + rc=1，
/// 其余错误原样交给调用点（`Failed to start:` + 23）。
fn pick_configs_or_fatal(paths: Vec<String>, verbose: bool) -> Result<Vec<String>, String> {
    match pick_configs(paths, verbose) {
        Ok(p) => Ok(p),
        Err(e) => {
            if let Some(msg) = e.strip_prefix(crate::app::cli::FATAL_LOG_PREFIX) {
                crate::app::cli::print_std_log(msg);
                std::process::exit(1);
            }
            Err(e)
        }
    }
}
