#![recursion_limit = "512"]

use std::sync::Arc;
use tokio::signal;
use tracing::{error, info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use amardns::{config, factory_reset, http_client, server, state, telemetry};

use config::Config;
use state::AppState;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        match args[1].as_str() {
            "--version" | "-v" => {
                println!("AmarDNS v{}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--verify" | "--test-binary" => {
                use amardns::dns::parser;
                config::validate_hybrid_tls()?;
                let query = parser::build_query_wire("self-test.invalid", 1);
                let answer = parser::build_sinkhole_response(&query);
                let parsed = parser::parse_dns_query(&answer).ok_or("DNS self-test failed")?;
                if parsed.question.as_ref().map(|q| q.name.as_str()) != Some("self-test.invalid")
                    || answer.get(6..8) != Some(&[0, 1])
                    || answer.get(2).is_none_or(|flags| flags & 0x80 == 0)
                {
                    return Err("DNS wire self-test failed".into());
                }
                let resolver = server::tls::DynamicCertResolver::from_self_signed(&[])
                    .map(Arc::new)
                    .map_err(std::io::Error::other)?;
                let tls = server::tls::create_dynamic_doq_server_config(resolver)
                    .map_err(std::io::Error::other)?;
                server::doq::create_doq_quinn_config(tls).map_err(std::io::Error::other)?;
                println!(
                    "AMARDNS_OK: binary self-test passed wal=2 (v{})",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            _ => {}
        }
    }

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 4);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .thread_name("amardns-worker")
        .thread_stack_size(1024 * 1024)
        .build()?;

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let persistent = std::path::Path::new("/data/amardns");
        let immutable = std::env::var("DISABLE_IN_PLACE_UPDATES")
            .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
        if !immutable
            && persistent.is_file()
            && std::env::var_os("AMARDNS_EXEC_GUARD").is_none()
            && std::env::current_exe()?.as_path() != persistent
        {
            let trusted =
                server::api::system::verify_persistent_binary(persistent).and_then(|()| {
                    let path = Config::from_env().db_path;
                    runtime
                        .block_on(server::api::system::probe_installed_version(
                            persistent, &path,
                        ))
                        .map(|_| ())
                });
            match trusted {
                Ok(()) => {
                    let error = std::process::Command::new(persistent)
                        .args(std::env::args_os().skip(1))
                        .env("AMARDNS_EXEC_GUARD", "1")
                        .exec();
                    return Err(error.into());
                }
                Err(error) => eprintln!(
                    "Persistent update failed verification or compatibility preflight, starting the image binary: {error}"
                ),
            }
        }
    }

    runtime.block_on(async_main())
}

// ---------------------------------------------------------------------------
// Cron helpers
// ---------------------------------------------------------------------------

/// Parse a `"M H * * *"` cron expression (minute, hour, wildcards for the
/// remaining three fields). Returns `(minute, hour)` on success.
fn parse_simple_cron(expr: &str) -> Option<(u32, u32)> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    // The day, month, and weekday fields must be wildcards for this
    // minimal implementation.
    if parts[2] != "*" || parts[3] != "*" || parts[4] != "*" {
        return None;
    }
    let minute: u32 = parts[0].parse().ok()?;
    let hour: u32 = parts[1].parse().ok()?;
    if minute >= 60 || hour >= 24 {
        return None;
    }
    Some((minute, hour))
}

/// Resolve the wall-clock schedule against the timezone rules of the firing day.
fn next_cron_time(
    now: jiff::Timestamp,
    timezone: &jiff::tz::TimeZone,
    hour: u32,
    minute: u32,
    last_fired_unix: u64,
) -> Result<jiff::Timestamp, jiff::Error> {
    let local = jiff::ZonedDateTime::new(now, timezone.clone());
    let candidate = |date: jiff::civil::Date| {
        date.at(hour as i8, minute as i8, 0, 0)
            .to_zoned_datetime(timezone.clone())
            .map(|zoned| zoned.timestamp())
    };
    let today = candidate(local.date())?;
    if now.as_second() < today.as_second().saturating_add(60)
        && last_fired_unix < today.as_second() as u64
    {
        Ok(today)
    } else {
        candidate(local.date().tomorrow()?)
    }
}

/// Read the last-fired-at Unix timestamp from disk.  Returns 0 if the file
/// is absent or unreadable.
fn read_cron_stamp(path: &str) -> u64 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Atomically update the cron stamp file with the current Unix timestamp.
fn write_cron_stamp(path: &str) {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let _ = std::fs::write(path, ts.to_string());
}

// ---------------------------------------------------------------------------

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Load Configuration first
    let config = Config::from_env();
    crate::telemetry::metrics::init_memory_config(config.base_mem, config.total_mem_cap);

    // 2. Initialize structured logging
    let filter = tracing_subscriber::EnvFilter::new(
        std::env::var("RUST_LOG").unwrap_or_else(|_| config.log_level.clone()),
    );

    let stdout_layer = tracing_subscriber::fmt::layer()
        .without_time()
        .with_target(false)
        .compact();

    tracing_subscriber::registry()
        .with(filter)
        .with(stdout_layer)
        .with(crate::telemetry::machine_logs::DashboardLogLayer)
        .init();

    info!("Starting AmarDNS v1.0 (Rust Zero-GC High-Performance Edition)...");

    // 2b. Run structured config validation and surface every issue.
    //     ERRORs cause a hard abort; WARNINGs are logged but allow startup.
    {
        let mut has_fatal = false;
        for issue in config.validate() {
            if issue.starts_with("ERROR:") {
                error!("[config] {}", issue);
                has_fatal = true;
            } else {
                warn!("[config] {}", issue);
            }
        }
        if has_fatal {
            return Err("invalid startup configuration".into());
        }
    }
    crate::http_client::install_tls_provider();

    // Validate TLS and bind every enabled socket before accepting the first request.
    let cert_resolver = match config.get_effective_tls_paths() {
        Some((cert, key)) => server::tls::DynamicCertResolver::from_pem(&cert, &key),
        None if config.is_tls_enabled() => return Err("TLS_ENABLED requires a certificate and private key".into()),
        None => {
            if config.doq_enabled || config.doh3_enabled {
                warn!("[tls] QUIC has no configured certificate, using an ephemeral self-signed certificate");
            }
            server::tls::DynamicCertResolver::from_self_signed(&config.custom_domains)
        }
    }.map(Arc::new).map_err(std::io::Error::other)?;
    let native = config.is_tls_enabled();
    let doh_tls = native
        .then(|| server::tls::create_dynamic_doh_server_config(cert_resolver.clone()))
        .transpose()
        .map_err(std::io::Error::other)?;
    let dot_tls = native
        .then(|| server::tls::create_dynamic_dot_server_config(cert_resolver.clone()))
        .transpose()
        .map_err(std::io::Error::other)?;
    let tcp = |host: &str, port| {
        server::dot::create_dual_stack_tcp_listener(server::bind_address(host, port)?)
    };
    let doh = tcp(&config.host, config.port)?;
    let dot = tcp(&config.host, config.dot_port)?;
    let doq = if config.doq_enabled {
        let tls = server::tls::create_dynamic_doq_server_config(cert_resolver.clone())
            .map_err(std::io::Error::other)?;
        let quic = server::doq::create_doq_quinn_config(tls).map_err(std::io::Error::other)?;
        Some(server::bind_quic_endpoint(
            &config.udp_host,
            config.doq_port,
            quic,
        )?)
    } else {
        None
    };
    let doh3 = if config.doh3_enabled {
        let tls = server::tls::create_dynamic_doh3_server_config(cert_resolver)
            .map_err(std::io::Error::other)?;
        let quic = server::doh3::create_doh3_quinn_config(tls).map_err(std::io::Error::other)?;
        Some(server::bind_quic_endpoint(
            &config.udp_host,
            config.doh3_port,
            quic,
        )?)
    } else {
        None
    };
    let plain = if config.plain53_enabled {
        Some((
            tcp(&config.plain53_host, 53)?,
            tokio::net::UdpSocket::from_std(server::bind_udp(&config.plain53_udp_host, 53)?)?,
        ))
    } else {
        None
    };

    crate::factory_reset::apply_pending(&config.db_path)?;

    // 3. Application State
    let state = Arc::new(AppState::try_new(config.clone())?);

    // Firmware update & cold-boot clean slate:
    // Flush all stale in-memory caches completely so that fresh boots, new releases,
    // bypasslists, and rule modifications start with a 100% clean slate with zero collisions.
    state.flush_all_caches().await;

    // 4. Background Boot Ingestion: Load Threat Feeds (400k domains), Rank Upstreams, Sync IANA DNSSEC Root Anchors,
    // and compile dynamic Instant Blocker sources (including remote URLs)
    let boot_state = state.clone();
    tokio::spawn(async move {
        // Compile any saved Instant Blocker sources fresh
        let ib_sources = boot_state.instant_block_sources.read().clone();
        if !ib_sources.is_empty() {
            info!(
                "[boot] Compiling {} saved instant blocker sources...",
                ib_sources.len()
            );
            match boot_state
                .compile_instant_blocklist(ib_sources, false)
                .await
            {
                Ok((srcs, rules)) => info!(
                    "[boot] Instant Blocker compiled: {} sources, {} rules",
                    srcs, rules
                ),
                Err(error) => warn!(%error, "Could not restore instant blocklist"),
            }
        }

        info!("[boot] Triggering background threat feed ingestion queue...");
        boot_state.trigger_background_feed_sync();

        info!("[boot] Synchronizing IANA DNSSEC Root Trust Anchors...");
        boot_state.sync_dnssec_root_anchors().await;

        info!("[boot] Ranking upstream DNS resolvers...");
        match boot_state.upstreams.sync_and_rank().await {
            Ok(count) => {
                boot_state.log_action(
                    "upstreams_ranked",
                    &format!("Ranked top {} active resolvers (3xN pool)", count),
                );
                boot_state.log_config_decision(
                    "upstream_pool_ranked",
                    "QUALIFIED_9",
                    0.05,
                    0.0,
                    1,
                    serde_json::json!({
                        "qualifiedPool": { "from": "INITIALIZING", "to": format!("{} active nodes", count) },
                        "routingEngine": { "from": "-", "to": "ranked_lowest_latency" }
                    }),
                );
                info!(
                    "[boot] Successfully synced and ranked {} upstream resolvers",
                    count
                );
            }
            Err(e) => {
                boot_state.log_anomaly("upstream_sync_error", &e);
                error!("[boot] Upstream sync error: {}", e);
            }
        }
    });

    // 5. Background Wall-Clock Cron Sync (respects UPSTREAM_CRON and UPSTREAM_TZ)
    //
    // Parses `config.upstream_cron` as a "M H * * *" expression and
    // `config.upstream_tz` as an IANA timezone name, then sleeps precisely
    // until each daily firing time before running the threat-feed and upstream
    // ranking sync. Falls back to a naive 24 h interval if parsing fails.
    let cron_state = state.clone();
    let cron_expr = config.upstream_cron.clone();
    let cron_tz = config.upstream_tz.clone();
    let cron_stamp = crate::factory_reset::cron_stamp_path(&config.db_path);
    tokio::spawn(async move {
        let timezone = jiff::tz::TimeZone::get(cron_tz.trim()).unwrap_or_else(|error| {
            warn!(%error, timezone = %cron_tz, "Invalid cron timezone, using UTC");
            jiff::tz::TimeZone::UTC
        });

        // Attempt to parse the cron expression.
        match parse_simple_cron(&cron_expr) {
            Some((target_minute, target_hour)) => {
                info!(
                    "[cron] Wall-clock cron active: '{}' ({:02}h{:02}m local time, tz='{}')",
                    cron_expr, target_hour, target_minute, cron_tz
                );
                loop {
                    let now = jiff::Timestamp::now();
                    let firing = match next_cron_time(
                        now,
                        &timezone,
                        target_hour,
                        target_minute,
                        read_cron_stamp(&cron_stamp),
                    ) {
                        Ok(time) => time,
                        Err(error) => {
                            warn!(%error, "Could not resolve next cron occurrence");
                            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                            continue;
                        }
                    };
                    let delay = firing.as_second().saturating_sub(now.as_second()).max(0) as u64;
                    tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                    write_cron_stamp(&cron_stamp);
                    info!("[cron] Running threat feeds, IANA root anchors, and upstream ranking");
                    cron_state.trigger_background_feed_sync();
                    cron_state.sync_dnssec_root_anchors().await;
                    let _ = cron_state.upstreams.sync_and_rank().await;
                    tokio::time::sleep(std::time::Duration::from_secs(61)).await;
                }
            }
            None => {
                warn!(
                    "[cron] Could not parse UPSTREAM_CRON='{}' as 'M H * * *'; \
                     falling back to naive 24 h interval",
                    cron_expr
                );
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(24 * 3600));
                loop {
                    interval.tick().await;
                    info!(
                        "[cron] Running daily threat feed, IANA root anchors, and upstream ranker sync (fallback 24 h)..."
                    );
                    cron_state.trigger_background_feed_sync();
                    cron_state.sync_dnssec_root_anchors().await;
                    let _ = cron_state.upstreams.sync_and_rank().await;
                }
            }
        }
    });

    // 6. Background Active Upstream Probe (Every 30 seconds for live latency & health)
    let probe_state = state.clone();
    tokio::spawn(async move {
        probe_state.upstreams.probe_active_upstreams().await;
        probe_state.metrics.upstream_last_sync.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            std::sync::atomic::Ordering::Relaxed,
        );
        let mut last_lb_mode = "FAST".to_string();
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            std::time::Duration::from_secs(30),
        );
        loop {
            interval.tick().await;
            probe_state.upstreams.probe_active_upstreams().await;
            probe_state.metrics.upstream_last_sync.store(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                std::sync::atomic::Ordering::Relaxed,
            );

            // Autonomous Traffic & Profile Adaptation
            let rps = probe_state.metrics.get_rps();
            let stress = probe_state.metrics.calc_stress(rps);
            let cur_mode = if rps > 100.0 || stress > 0.8 {
                "RELIABLE"
            } else if stress < 0.3 {
                "FAST"
            } else {
                "BALANCED"
            };
            if cur_mode != last_lb_mode {
                let dev_count = probe_state.metrics.active_device_count();
                probe_state.log_config_decision(
                    "traffic_adaptation",
                    cur_mode,
                    stress,
                    rps,
                    dev_count as u32,
                    serde_json::json!({
                        "lbMode": { "from": last_lb_mode, "to": cur_mode },
                        "strategy": {
                            "from": if last_lb_mode == "FAST" { "single_primary" } else { "hedged_race" },
                            "to": if cur_mode == "RELIABLE" { "turbo_all_race" } else if cur_mode == "BALANCED" { "hedged_race" } else { "single_primary" }
                        }
                    }),
                );
                last_lb_mode = cur_mode.to_string();
            }
        }
    });

    // 6b. Background Storage & Memory Optimizer (Every 10 minutes) — uses spawn_blocking to avoid
    // blocking the Tokio thread pool during synchronous WAL file compaction.
    let opt_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let wal = opt_state.wal.clone_ref();
            tokio::task::spawn_blocking(move || wal.maybe_compact())
                .await
                .ok();
        }
    });

    // 6c. Proactive Upstream Warm-Pipes (Every 60 seconds keepalive pings over HTTP/2)
    // Reduced from 20s to 60s to lower outbound load on shared-cpu-1x.
    let warm_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            warm_state.upstreams.keepalive_ping().await;
        }
    });

    // 6d. Routine Background Memory Hygiene Ticker (Every 60 seconds)
    // Gently prunes expired rate limiters, idle devices, and frees unused heap back to the OS kernel.
    let hygiene_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            hygiene_state.rate_limiter.prune_idle();
            hygiene_state.metrics.prune_idle();
            hygiene_state.fingerprint.prune_idle();
            hygiene_state.passive_dns.prune_idle();
            hygiene_state.brain.prune_noise();
            hygiene_state.cache.run_pending_tasks().await;
            hygiene_state.fast_neg_filter.run_pending_tasks();
            crate::telemetry::metrics::trim_process_memory();
        }
    });

    // 6f. Dynamic Memory Governor (Linux Principle: use free RAM, free it under pressure)
    //
    // Monitors process RSS via /proc/self/statm every 5 seconds.
    // - Normal Zone (< Yellow Zone): Cache runs dynamically at peak capacity (150k entries)
    //   maximizing cache hits and eliminating upstream latency.
    // - Yellow Zone (>= 70% of TOTAL_MEM_CAP): Proactively evicts expired/idle cache entries and
    //   prunes stale rate-limiter buckets and returns freed pages via malloc_trim.
    // - Red Zone (>= 87.5% of TOTAL_MEM_CAP): Shed caches under memory pressure.
    //   Use a container or VM memory limit when a hard ceiling is required.
    let mem_gov_state = state.clone();
    let total_cap = config.total_mem_cap;
    let red_zone = (total_cap * 0.875 * 10.0).round() / 10.0;
    let yellow_zone = (total_cap * 0.70 * 10.0).round() / 10.0;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        let mut last_warning_time = std::time::Instant::now();
        loop {
            interval.tick().await;
            let rss_mb = crate::telemetry::metrics::get_governor_rss_mb();
            if rss_mb >= red_zone {
                // RED ZONE: Emergency shedding
                tracing::warn!(
                    "[mem-governor] RED ZONE REACHED: RSS = {:.1} MB (>= {:.1} MB). Executing emergency memory shedding!",
                    rss_mb,
                    red_zone
                );
                mem_gov_state.cache.clear().await;
                mem_gov_state.fast_neg_filter.invalidate_all();
                mem_gov_state.rate_limiter.clear();
                mem_gov_state.brain.prune_noise();
                mem_gov_state.metrics.prune_idle();
                mem_gov_state.fingerprint.prune_idle();
                mem_gov_state.passive_dns.prune_idle();
                let wal = mem_gov_state.wal.clone_ref();
                tokio::task::spawn_blocking(move || wal.maybe_compact())
                    .await
                    .ok();
                crate::telemetry::metrics::trim_process_memory();
                let post_rss = crate::telemetry::metrics::get_governor_rss_mb();
                tracing::info!(
                    "[mem-governor] Emergency shedding complete. Accounted memory is {:.1} MiB (target {:.1} MiB).",
                    post_rss,
                    total_cap
                );
            } else if rss_mb >= yellow_zone {
                // YELLOW ZONE: Proactive maintenance
                if last_warning_time.elapsed().as_secs() >= 30 {
                    tracing::info!(
                        "[mem-governor] Yellow zone (RSS = {:.1} MB >= {:.1} MB). Running maintenance eviction sweep.",
                        rss_mb,
                        yellow_zone
                    );
                    last_warning_time = std::time::Instant::now();
                }
                mem_gov_state.cache.run_pending_tasks().await;
                mem_gov_state.fast_neg_filter.run_pending_tasks();
                mem_gov_state.rate_limiter.prune_idle();
                mem_gov_state.brain.prune_noise();
                mem_gov_state.metrics.prune_idle();
                mem_gov_state.fingerprint.prune_idle();
                mem_gov_state.passive_dns.prune_idle();
                crate::telemetry::metrics::trim_process_memory();
            }
        }
    });

    let mut listeners = tokio::task::JoinSet::<std::io::Result<()>>::new();
    listeners.spawn(server::dot::serve_dot(
        state.clone(),
        dot,
        dot_tls,
        state.shutdown_rx.clone(),
    ));
    if let Some(endpoint) = doq {
        let rx = state.shutdown_rx.clone();
        let state = state.clone();
        listeners.spawn(async move {
            server::doq::serve_doq(state, endpoint, rx)
                .await
                .map_err(std::io::Error::other)
        });
    }
    if let Some(endpoint) = doh3 {
        let rx = state.shutdown_rx.clone();
        let state = state.clone();
        listeners.spawn(async move {
            server::doh3::serve_doh3(state, endpoint, rx)
                .await
                .map_err(std::io::Error::other)
        });
    }
    if let Some((tcp, udp)) = plain {
        listeners.spawn(server::plain::serve_plain_tcp(
            state.clone(),
            tcp,
            state.shutdown_rx.clone(),
        ));
        listeners.spawn(server::plain::serve_plain_udp(
            state.clone(),
            udp,
            state.shutdown_rx.clone(),
        ));
    }
    let app = server::doh::create_doh_router(state.clone());
    info!(
        "[doh] Listening on {} (native TLS: {native})",
        doh.local_addr()?
    );
    listeners.spawn(server::tls::serve_http(
        doh,
        app,
        doh_tls,
        config.clone(),
        state.shutdown_rx.clone(),
    ));
    let mut stop = state.shutdown_rx.clone();
    tokio::select! {
        result = listeners.join_next() => {
            if let Some(result) = result { result??; }
            if !*state.shutdown_rx.borrow() { return Err("required listener stopped unexpectedly".into()); }
        }
        _ = async { let _ = stop.wait_for(|shutdown| *shutdown).await; } => {}
        _ = shutdown_signal(state.clone()) => {}
    }
    state.trigger_shutdown();
    let drain = async {
        while let Some(result) = listeners.join_next().await {
            result??;
        }
        Ok::<_, std::io::Error>(())
    };
    match tokio::time::timeout(std::time::Duration::from_secs(5), drain).await {
        Ok(result) => result?,
        Err(_) => warn!("Graceful listener shutdown timed out"),
    }

    info!("[system] AmarDNS shutdown cleanly.");
    Ok(())
}

async fn shutdown_signal(state: Arc<AppState>) {
    let ctrl_c = async {
        if let Err(e) = signal::ctrl_c().await {
            tracing::error!("Failed to install Ctrl+C signal handler: {}", e);
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::error!("Failed to install SIGTERM signal handler: {}", e);
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("[system] SIGINT received, shutting down gracefully..."),
        _ = terminate => info!("[system] SIGTERM received, shutting down gracefully..."),
    }

    // Immediately trigger graceful shutdown across all SSE streams and DoT listeners
    state.trigger_shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_uses_offset_on_firing_day_and_fires_once_in_repeated_hour() {
        let tz = jiff::tz::TimeZone::get("America/New_York").unwrap();
        let before_gap = "2026-03-08T06:50:00Z".parse().unwrap();
        assert_eq!(
            next_cron_time(before_gap, &tz, 2, 30, 0).unwrap(),
            "2026-03-08T07:30:00Z".parse().unwrap()
        );
        let before_repeat = "2026-11-01T05:00:00Z".parse().unwrap();
        let first = next_cron_time(before_repeat, &tz, 1, 30, 0).unwrap();
        assert_eq!(first, "2026-11-01T05:30:00Z".parse().unwrap());
        let repeated = "2026-11-01T06:15:00Z".parse().unwrap();
        assert_eq!(
            next_cron_time(repeated, &tz, 1, 30, first.as_second() as u64).unwrap(),
            "2026-11-02T06:30:00Z".parse().unwrap()
        );
    }
}
