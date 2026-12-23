//! Demo log output. Each sample container logs the way its real counterpart does (pino JSON, logfmt, Postgres,
//! Redis, Spring Boot, Python, nginx), so the log viewer's parsing can be seen without an engine.

use crate::demo::{emit, open_stream, rnd, stream_open, with};
use cd_models::*;
use leptos::prelude::{set_interval_with_handle, set_timeout, IntervalHandle};
use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Web,
    Api,
    Db,
    Redis,
    Prometheus,
    Grafana,
    Ledger,
    Migration,
    Nginx,
}

/// `boot` is logged once at start; running containers then keep logging lines picked from `cycle`.
struct Script {
    boot: &'static [&'static str],
    cycle: &'static [&'static str],
}

const WEB: Script = Script {
    boot: &["> shop-web@2.4.1 start", "> node server.js", "\u{1b}[32mINFO\u{1b}[0m  server listening on :3000"],
    cycle: &[
        "\u{1b}[36mGET\u{1b}[0m /api/products?limit=24 200 {d}ms",
        "\u{1b}[36mGET\u{1b}[0m /api/cart 200 {d}ms",
        "\u{1b}[33mWARN\u{1b}[0m slow render /products/[slug] took 212ms",
        "\u{1b}[36mPOST\u{1b}[0m /api/cart/items 201 {d}ms",
        "\u{1b}[32mINFO\u{1b}[0m cache hit ratio 0.94",
        "\u{1b}[36mGET\u{1b}[0m /healthz 200 1ms",
        "\u{1b}[31mERROR\u{1b}[0m upstream timeout contacting shop-api (retrying 1/3)",
        "\u{1b}[36mGET\u{1b}[0m /static/app.8c1f.js 304 2ms",
        "\u{1b}[90mDEBUG\u{1b}[0m pool: 4 idle, 2 active",
    ],
};

const API: Script = Script {
    boot: &[
        r#"{"level":30,"time":{ms},"pid":1,"hostname":"shop-api-1","db":"shop","pool":{"min":2,"max":10},"msg":"connected to postgres"}"#,
        r#"{"level":30,"time":{ms},"pid":1,"hostname":"shop-api-1","msg":"Server listening at http://0.0.0.0:8080"}"#,
    ],
    cycle: &[
        r#"{"level":30,"time":{ms},"pid":1,"hostname":"shop-api-1","reqId":"req-{id}","req":{"method":"GET","url":"/api/products?limit=24","remoteAddress":"172.18.0.2"},"res":{"statusCode":200},"responseTime":{d},"msg":"request completed"}"#,
        r#"{"level":30,"time":{ms},"pid":1,"hostname":"shop-api-1","reqId":"req-{id}","req":{"method":"GET","url":"/api/cart","remoteAddress":"172.18.0.2"},"res":{"statusCode":200},"responseTime":{d},"msg":"request completed"}"#,
        r#"{"level":30,"time":{ms},"pid":1,"hostname":"shop-api-1","reqId":"req-{id}","req":{"method":"POST","url":"/api/cart/items","remoteAddress":"172.18.0.2"},"res":{"statusCode":201},"responseTime":{d},"msg":"request completed"}"#,
        r#"{"level":20,"time":{ms},"pid":1,"hostname":"shop-api-1","key":"products:page:1","hit":true,"msg":"cache lookup"}"#,
        r#"{"level":40,"time":{ms},"pid":1,"hostname":"shop-api-1","durationMs":212,"query":"SELECT * FROM orders WHERE status = $1","msg":"slow query"}"#,
        r#"{"level":50,"time":{ms},"pid":1,"hostname":"shop-api-1","reqId":"req-{id}","req":{"method":"POST","url":"/api/checkout"},"err":{"type":"TimeoutError","message":"upstream timeout contacting payments","stack":"TimeoutError: upstream timeout contacting payments\n    at PaymentsClient.charge (/app/src/payments/client.ts:88:13)\n    at process.processTicksAndRejections (node:internal/process/task_queues:105:5)\n    at async CheckoutService.pay (/app/src/checkout/service.ts:142:7)\n    at async Object.handler (/app/src/routes/checkout.ts:31:20)\n    at async /app/node_modules/fastify/lib/route.js:214:9"},"msg":"checkout failed"}"#,
        r#"{"level":30,"time":{ms},"pid":1,"hostname":"shop-api-1","reqId":"req-{id}","req":{"method":"GET","url":"/healthz"},"res":{"statusCode":200},"responseTime":1,"msg":"request completed"}"#,
    ],
};

const DB: Script = Script {
    boot: &[
        "PostgreSQL Database directory appears to contain a database; Skipping initialization",
        "{pg} [1] LOG:  starting PostgreSQL 17.2 on x86_64-pc-linux-musl, compiled by gcc (Alpine 14.2.0) 14.2.0, 64-bit",
        "{pg} [1] LOG:  listening on IPv4 address \"0.0.0.0\", port 5432",
        "{pg} [1] LOG:  database system is ready to accept connections",
    ],
    cycle: &[
        "{pg} [64] LOG:  checkpoint starting: time",
        "{pg} [64] LOG:  checkpoint complete: wrote 42 buffers (0.3%); 0 WAL file(s) added, 0 removed, 0 recycled; write=4.112 s, sync=0.004 s, total=4.126 s",
        "{pg} [212] ERROR:  duplicate key value violates unique constraint \"orders_pkey\"\n{pg} [212] DETAIL:  Key (id)=(10482) already exists.\n{pg} [212] STATEMENT:  INSERT INTO orders (id, customer_id, status) VALUES ($1, $2, $3)",
        "{pg} [301] LOG:  duration: 212.481 ms  statement: SELECT * FROM orders WHERE status = 'pending'",
        "{pg} [88] WARNING:  there is no transaction in progress",
    ],
};

const REDIS: Script = Script {
    boot: &[
        "1:C {redis} * oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo",
        "1:C {redis} # WARNING Memory overcommit must be enabled! Without it, a background save or replication may fail under low memory condition.",
        "1:M {redis} * Server initialized",
        "1:M {redis} * Ready to accept connections tcp",
    ],
    cycle: &[
        "1:M {redis} * 100 changes in 300 seconds. Saving...",
        "1:M {redis} * Background saving started by pid 42",
        "42:C {redis} * DB saved on disk",
        "1:M {redis} * Background saving terminated with success",
    ],
};

const PROMETHEUS: Script = Script {
    boot: &[
        r#"time={iso} level=INFO source=main.go:640 msg="No time or size retention was set so using the default time retention" duration=15d"#,
        r#"time={iso} level=INFO source=main.go:688 msg="Starting Prometheus Server" mode=server version="(version=3.1.0, branch=HEAD, revision=7c6d2e3f)""#,
        r#"time={iso} level=INFO source=web.go:650 msg="Start listening for connections" component=web address=0.0.0.0:9090"#,
        r#"time={iso} level=INFO source=main.go:1324 msg="Server is ready to receive web requests.""#,
    ],
    cycle: &[
        r#"time={iso} level=INFO source=head.go:1347 msg="Head GC completed" component=tsdb caller=truncateMemory duration={d}ms"#,
        r#"time={iso} level=INFO source=compact.go:584 msg="write block" component=tsdb mint=1719828000000 maxt=1719835200000 ulid=01J1Z8X4Q8RM2H6T duration=412ms"#,
        r#"time={iso} level=WARN source=scrape.go:1885 msg="Error on ingesting samples that are too old or are too far into the future" component="scrape manager" scrape_pool=node target=http://node-exporter:9100/metrics num_dropped=12"#,
        r#"time={iso} level=ERROR source=notifier.go:624 msg="Error sending alert" component=notifier alertmanager=http://alertmanager:9093/api/v2/alerts count=1 err="Post \"http://alertmanager:9093/api/v2/alerts\": dial tcp: lookup alertmanager on 127.0.0.11:53: no such host""#,
        r#"time={iso} level=INFO source=checkpoint.go:101 msg="Creating checkpoint" component=tsdb from_segment=42 to_segment=43 mint=1719835200000"#,
    ],
};

const GRAFANA: Script = Script {
    boot: &[
        r#"logger=settings t={iso} level=info msg="Starting Grafana" version=11.4.0 commit=b58701869e branch=HEAD"#,
        r#"logger=sqlstore t={iso} level=info msg="Connecting to DB" dbtype=sqlite3"#,
        r#"logger=http.server t={iso} level=info msg="HTTP Server Listen" address=[::]:3000 protocol=http"#,
    ],
    cycle: &[
        r#"logger=context userId=1 orgId=1 uname=admin t={iso} level=info msg="Request Completed" method=GET path=/api/dashboards/uid/shop-overview status=200 remote_addr=172.19.0.1 time_ms={d} size=18213"#,
        r#"logger=context userId=1 orgId=1 uname=admin t={iso} level=info msg="Request Completed" method=POST path=/api/ds/query status=200 remote_addr=172.19.0.1 time_ms={d} size=4096"#,
        r#"logger=tsdb.prometheus endpoint=queryData pluginId=prometheus dsName=Prometheus uname=admin t={iso} level=error msg="Failed to query" error="context deadline exceeded" query=rate(http_requests_total[5m])"#,
        r#"logger=ngalert.state.manager t={iso} level=warn msg="Rule evaluation took longer than the interval" rule_uid=shop-latency interval=10s duration=11.2s"#,
        r#"logger=cleanup t={iso} level=info msg="Completed cleanup jobs" duration={d}ms"#,
    ],
};

const LEDGER: Script = Script {
    boot: &[
        "{iso}  INFO 1 --- [ledger-service] [           main] c.a.ledger.LedgerServiceApplication      : Starting LedgerServiceApplication v0.9.0 using Java 21.0.5 with PID 1",
        "{iso}  INFO 1 --- [ledger-service] [           main] o.s.b.w.embedded.tomcat.TomcatWebServer  : Tomcat started on port 8080 (http) with context path '/'",
        "{iso}  INFO 1 --- [ledger-service] [           main] c.a.ledger.LedgerServiceApplication      : Started LedgerServiceApplication in 4.812 seconds (process running for 5.391)",
    ],
    cycle: &[
        "{iso}  INFO 1 --- [ledger-service] [nio-8080-exec-3] c.a.ledger.web.LedgerController          : GET /ledger/accounts/42 -> 200 ({d} ms)",
        "{iso} DEBUG 1 --- [ledger-service] [nio-8080-exec-2] c.a.ledger.repo.PostingRepository        : Loaded 24 postings for account 17 in {d} ms",
        "{iso}  WARN 1 --- [ledger-service] [   scheduling-1] c.a.ledger.sync.ReconcileJob             : 3 entries out of balance, retrying in 30s",
        "{iso} ERROR 1 --- [ledger-service] [nio-8080-exec-7] o.a.c.c.C.[.[.[/].[dispatcherServlet]    : Servlet.service() for servlet [dispatcherServlet] threw exception\njava.lang.IllegalStateException: Account 42 is locked\n\tat com.acme.ledger.service.PostingService.post(PostingService.java:118)\n\tat com.acme.ledger.web.LedgerController.post(LedgerController.java:64)\n\tat java.base/jdk.internal.reflect.DirectMethodHandleAccessor.invoke(DirectMethodHandleAccessor.java:103)\n\tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:885)\nCaused by: java.sql.SQLException: Lock wait timeout exceeded\n\tat com.zaxxer.hikari.pool.ProxyPreparedStatement.executeUpdate(ProxyPreparedStatement.java:61)\n\tat com.acme.ledger.repo.PostingRepository.lock(PostingRepository.java:52)\n\t... 42 more",
        "{iso}  INFO 1 --- [ledger-service] [l-1 housekeeper] com.zaxxer.hikari.pool.HikariPool        : HikariPool-1 - Pool stats (total=10, active=2, idle=8, waiting=0)",
    ],
};

const MIGRATION: Script = Script {
    boot: &[
        "{py} INFO  [alembic.runtime.migration] Context impl PostgresqlImpl.",
        "{py} INFO  [alembic.runtime.migration] Will assume transactional DDL.",
        "{py} INFO  [alembic.runtime.migration] Running upgrade 3f2a1c -> 9c1d7e, add order status index",
        "{py} WARNING [migrate] Lock wait exceeded 30s on table orders, retrying (1/3)",
        "{py} ERROR [migrate] Migration 9c1d7e failed\nTraceback (most recent call last):\n  File \"/app/migrate.py\", line 41, in <module>\n    main()\n  File \"/app/migrate.py\", line 37, in main\n    command.upgrade(cfg, \"head\")\n  File \"/usr/local/lib/python3.12/site-packages/alembic/command.py\", line 403, in upgrade\n    script.run_env()\n  File \"/usr/local/lib/python3.12/site-packages/psycopg/cursor.py\", line 732, in execute\n    raise ex.with_traceback(None)\npsycopg.errors.LockNotAvailable: canceling statement due to lock timeout",
        "{py} INFO  [migrate] Waiting 60s before the next attempt",
    ],
    cycle: &[],
};

const NGINX: Script = Script {
    boot: &[
        "/docker-entrypoint.sh: /docker-entrypoint.d/ is not empty, will attempt to perform configuration",
        "/docker-entrypoint.sh: Configuration complete; ready for start up",
        "{ngx} [notice] 1#1: using the \"epoll\" event method",
        "{ngx} [notice] 1#1: nginx/1.27.3",
        "172.17.0.1 - - [{clf}] \"GET / HTTP/1.1\" 200 615 \"-\" \"curl/8.7.1\" \"-\"",
        "{ngx} [error] 29#29: *3 open() \"/usr/share/nginx/html/favicon.ico\" failed (2: No such file or directory), client: 172.17.0.1, server: localhost, request: \"GET /favicon.ico HTTP/1.1\", host: \"localhost:8080\"",
        "172.17.0.1 - - [{clf}] \"GET /favicon.ico HTTP/1.1\" 404 153 \"http://localhost:8080/\" \"Mozilla/5.0\" \"-\"",
        "{ngx} [notice] 1#1: signal 3 (SIGQUIT) received, shutting down",
        "{ngx} [notice] 1#1: exit",
    ],
    cycle: &[],
};

fn kind_of(name: &str) -> Kind {
    match name {
        n if n.starts_with("shop-api") => Kind::Api,
        n if n.starts_with("shop-db") => Kind::Db,
        n if n.starts_with("shop-redis") => Kind::Redis,
        n if n.starts_with("prometheus") => Kind::Prometheus,
        n if n.starts_with("grafana") => Kind::Grafana,
        n if n.starts_with("vsc-ledger") => Kind::Ledger,
        n if n.starts_with("migration") => Kind::Migration,
        n if n.starts_with("nginx") => Kind::Nginx,
        _ => Kind::Web,
    }
}

fn script(kind: Kind) -> &'static Script {
    match kind {
        Kind::Web => &WEB,
        Kind::Api => &API,
        Kind::Db => &DB,
        Kind::Redis => &REDIS,
        Kind::Prometheus => &PROMETHEUS,
        Kind::Grafana => &GRAFANA,
        Kind::Ledger => &LEDGER,
        Kind::Migration => &MIGRATION,
        Kind::Nginx => &NGINX,
    }
}

/// Postgres, Prometheus and Python's logging write to stderr, nginx its error log.
fn stderr(kind: Kind, template: &str) -> bool {
    match kind {
        Kind::Db | Kind::Prometheus | Kind::Migration => true,
        Kind::Nginx => template.starts_with("{ngx}"),
        Kind::Web => template.contains("ERROR"),
        _ => false,
    }
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

struct Stamp {
    y: u32,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    ms: u32,
}

fn stamp(ms: f64) -> Stamp {
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms));
    Stamp {
        y: date.get_utc_full_year(),
        mo: date.get_utc_month() + 1,
        d: date.get_utc_date(),
        h: date.get_utc_hours(),
        mi: date.get_utc_minutes(),
        s: date.get_utc_seconds(),
        ms: date.get_utc_milliseconds(),
    }
}

fn iso(ms: f64) -> String {
    let t = stamp(ms);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", t.y, t.mo, t.d, t.h, t.mi, t.s, t.ms)
}

fn render(template: &str, ms: f64) -> String {
    let t = stamp(ms);
    let month = MONTHS[(t.mo as usize + 11) % 12];
    let mut out = template
        .replace("{iso}", &iso(ms))
        .replace("{ms}", &format!("{}", ms as i64))
        .replace("{pg}", &format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} UTC", t.y, t.mo, t.d, t.h, t.mi, t.s, t.ms))
        .replace("{redis}", &format!("{:02} {month} {:04} {:02}:{:02}:{:02}.{:03}", t.d, t.y, t.h, t.mi, t.s, t.ms))
        .replace("{py}", &format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02},{:03}", t.y, t.mo, t.d, t.h, t.mi, t.s, t.ms))
        .replace("{ngx}", &format!("{:04}/{:02}/{:02} {:02}:{:02}:{:02}", t.y, t.mo, t.d, t.h, t.mi, t.s))
        .replace("{clf}", &format!("{:02}/{month}/{:04}:{:02}:{:02}:{:02} +0000", t.d, t.y, t.h, t.mi, t.s));
    while out.contains("{d}") {
        out = out.replacen("{d}", &format!("{}", 2 + (rnd() * 38.0) as u32), 1);
    }
    while out.contains("{id}") {
        out = out.replacen("{id}", &format!("{:04x}", (rnd() * 65535.0) as u32), 1);
    }
    out
}

struct Source {
    kind: Kind,
    label: Option<String>,
    live: bool,
}

/// One logged message: the physical lines Docker would return for it, a stack trace being several.
fn lines(source: &Source, template: &str, ms: f64, timestamps: bool) -> Vec<LogLine> {
    let stderr = stderr(source.kind, template);
    let ts = timestamps.then(|| iso(ms));
    render(template, ms)
        .split('\n')
        .map(|text| LogLine { ts: ts.clone(), stderr, text: text.to_string(), source: source.label.clone() })
        .collect()
}

fn pick(kind: Kind) -> Option<&'static str> {
    let cycle = script(kind).cycle;
    if cycle.is_empty() {
        return None;
    }
    let any = || cycle[(rnd() * cycle.len() as f64) as usize % cycle.len()];
    // Problems are rarer than ordinary lines.
    let first = any();
    Some(if problem(first) && rnd() < 0.7 { any() } else { first })
}

fn problem(template: &str) -> bool {
    ["ERROR", "WARN", "level\":50", "level\":40", "level=error", "level=warn", "WARNING"].iter().any(|m| template.contains(m))
}

/// The messages a source has logged so far, oldest first, ending at `until`.
fn history(source: &Source, extra: usize, until: f64) -> Vec<(f64, &'static str)> {
    let mut templates: Vec<&'static str> = script(source.kind).boot.to_vec();
    if source.live {
        templates.extend((0..extra).filter_map(|_| pick(source.kind)));
    }
    let mut at = until;
    let mut out: Vec<(f64, &'static str)> = templates
        .into_iter()
        .rev()
        .map(|template| {
            at -= 600.0 + rnd() * 2400.0;
            (at, template)
        })
        .collect();
    out.reverse();
    out
}

pub(crate) fn start(targets: Vec<LogTarget>, timestamps: bool) -> String {
    let stream_id = open_stream();
    let sources: Rc<Vec<Source>> = Rc::new(with(|d| {
        targets
            .iter()
            .map(|t| {
                let container = d.containers.iter().find(|c| c.id == t.id || c.id.starts_with(&t.id) || c.name == t.id);
                let name = container.map(|c| c.name.clone()).unwrap_or_else(|| t.label.clone());
                let live = container.is_none_or(|c| c.state == "running");
                Source { kind: kind_of(&name), label: (!t.label.is_empty()).then(|| t.label.clone()), live }
            })
            .collect()
    }));
    let now = js_sys::Date::now();
    let extra = if sources.len() > 1 { 14 } else { 48 };
    let mut backlog: Vec<(f64, Vec<LogLine>)> = Vec::new();
    for source in sources.iter() {
        // Exited containers stopped logging a while ago.
        let until = if source.live { now } else { now - 5.0 * 3_600_000.0 };
        for (at, template) in history(source, extra, until) {
            backlog.push((at, lines(source, template, at, timestamps)));
        }
    }
    backlog.sort_by(|a, b| a.0.total_cmp(&b.0));
    let backlog: Vec<LogLine> = backlog.into_iter().flat_map(|(_, l)| l).collect();
    let any_live = sources.iter().any(|s| s.live);

    let sid = stream_id.clone();
    // The backlog is sent slightly later so the UI has subscribed to the stream by then.
    set_timeout(
        move || {
            if !stream_open(&sid) {
                return;
            }
            emit(events::LOGS, &LogBatch { stream_id: sid.clone(), lines: backlog, ended: !any_live });
            if !any_live {
                return;
            }
            let handle: Rc<Cell<Option<IntervalHandle>>> = Rc::new(Cell::new(None));
            let handle_inner = handle.clone();
            let started = set_interval_with_handle(
                move || {
                    if !stream_open(&sid) {
                        if let Some(h) = handle_inner.take() {
                            h.clear();
                        }
                        return;
                    }
                    let live: Vec<&Source> = sources.iter().filter(|s| s.live && !script(s.kind).cycle.is_empty()).collect();
                    if live.is_empty() {
                        return;
                    }
                    let count = 1 + (rnd() * 1.6) as usize;
                    let lines: Vec<LogLine> = (0..count)
                        .filter_map(|_| {
                            let source = live[(rnd() * live.len() as f64) as usize % live.len()];
                            pick(source.kind).map(|template| lines(source, template, js_sys::Date::now(), timestamps))
                        })
                        .flatten()
                        .collect();
                    emit(events::LOGS, &LogBatch { stream_id: sid.clone(), lines, ended: false });
                },
                Duration::from_millis(1100),
            );
            handle.set(started.ok());
        },
        Duration::from_millis(120),
    );
    stream_id
}
