//! The registry: every metric family, its help text and its histogram buckets.
use super::*;

fn request_buckets() -> Histogram {
    // 5 ms .. ~82 s
    Histogram::new(exponential_buckets(0.005, 2.0, 15))
}
fn upstream_buckets() -> Histogram {
    // 10 ms .. ~164 s
    Histogram::new(exponential_buckets(0.01, 2.0, 15))
}
impl GuardrailMetrics {
    fn new() -> Self {
        Self {
            decisions: Family::default(),
            detector: Family::new_with_constructor(phase_buckets),
            unscanned: Family::default(),
            output_unrecorded: Family::default(),
        }
    }
}

fn phase_buckets() -> Histogram {
    // 100 µs .. ~52 s: admission/settlement phases are sub-millisecond when
    // uncontended and seconds when queued behind the installation lock.
    Histogram::new(exponential_buckets(0.0001, 2.0, 20))
}

impl Metrics {
    pub(crate) fn new() -> Self {
        let families = ExportFamilies::default();
        let metrics = Self::unregistered(&families);
        let mut registry = Registry::with_prefix("gateway");
        // Registration order is the exposition order.
        metrics.register_requests(&mut registry);
        metrics.register_alerts_and_locks(&mut registry);
        metrics.register_jobs(&mut registry);
        metrics.register_exports(&mut registry, families);
        metrics.register_operations(&mut registry);
        metrics.register_reports_and_history(&mut registry);
        Self {
            registry,
            ..metrics
        }
    }

    /// Every family, with its buckets and pre-created label series, not yet
    /// registered. Pre-creating every export label once means recording
    /// increments plain atomic counters, never takes a Family's lock or
    /// allocates label strings.
    fn unregistered(families: &ExportFamilies) -> Self {
        Self {
            http_requests: Family::default(),
            http_duration: Family::new_with_constructor(request_buckets),
            attempts: Family::default(),
            attempt_errors: Family::default(),
            upstream_latency: Family::new_with_constructor(upstream_buckets),
            time_to_first_token: Family::new_with_constructor(upstream_buckets),
            tokens: Family::default(),
            settlements: Family::default(),
            accounting_failures: Family::default(),
            denials: Family::default(),
            admission_phases: Family::new_with_constructor(phase_buckets),
            settlement_phases: Family::new_with_constructor(phase_buckets),
            reservations: Family::default(),
            alert_runs: Family::default(),
            alert_rule_failures: Counter::default(),
            aged_hold_alerts: Family::default(),
            alert_delivery_attempts: Family::default(),
            alert_delivery_queue: Family::default(),
            alert_webhook_attempts: Family::default(),
            alert_webhook_queue: Family::default(),
            alert_webhook_oldest: Family::default(),
            alert_pending_buckets: Family::default(),
            alert_oldest_pending_age: Family::default(),
            deadlock_retries: Family::default(),
            scope_lock_wait: Family::new_with_constructor(phase_buckets),
            scope_lock_waiting: Family::default(),
            pool_connections: Family::default(),
            pool_max: Gauge::default(),
            collection_errors: Family::default(),
            file_store_ops: Family::default(),
            file_store_bytes: Family::default(),
            batches: late_submissions(),
            batch_lines: Family::default(),
            batch_queue: Family::default(),
            batch_workers: Family::default(),
            batch_route_lines: Family::default(),
            batch_paused_routes: Family::default(),
            batch_route_pauses: Family::default(),
            batch_route_providers: Mutex::default(),
            cache_lookups: Family::default(),
            config_changes: Family::default(),
            config_poll_failures: Counter::default(),
            auth_throttled: Family::default(),
            token_counts: Family::default(),
            key_issuance_refused: Family::default(),
            egress_denied: Family::default(),
            guardrails: GuardrailMetrics::new(),
            bodies: BodyFamilies::default(),
            upstream_connection_lost: every_client(),
            upstream_connections_opened: every_client(),
            job_lease_renewals: renewal_outcomes(),
            audit_export_deliveries: Family::default(),
            audit_export_rejected_records: Counter::default(),
            trace_dropped_spans: series(&families.trace_drops, "reason", |i| {
                crate::telemetry::DropReason::ALL[i].as_str().to_owned()
            }),
            trace_deliveries: series(&families.trace_exchanges, "outcome", |i| {
                crate::telemetry::Delivery::ALL[i].as_str().to_owned()
            }),
            trace_rejected_spans: Counter::default(),
            otlp_metrics_pushes: series(&families.metric_pushes, "outcome", |i| {
                crate::otlp::Delivery::ALL[i].as_str().to_owned()
            }),
            otlp_metrics_dropped: series(&families.metric_drops, "reason", |i| {
                crate::metrics_export::DropReason::ALL[i]
                    .as_str()
                    .to_owned()
            }),
            otlp_metrics_rejected_points: Counter::default(),
            otlp_logs_pushes: series(&families.logs_pushes, "outcome", |i| {
                crate::otlp::Delivery::ALL[i].as_str().to_owned()
            }),
            otlp_logs_dropped: series(&families.logs_drops, "reason", |i| {
                crate::ops_log::DropReason::ALL[i].as_str().to_owned()
            }),
            otlp_logs_rejected_records: Counter::default(),
            otlp_logs_suppressed: series(&families.logs_suppressed, "event", |i| {
                crate::ops_log::OpsEvent::SLUGS[i].to_owned()
            }),
            audit_export_queued: Gauge::default(),
            audit_export_oldest: Default::default(),
            config_listener: Gauge::default(),
            leases_held: Family::default(),
            lease_terms: Family::default(),
            background_runs: Family::default(),
            report_outcomes: Family::default(),
            report_delivery_attempts: Family::default(),
            report_delivery_queue: Family::default(),
            report_backlog: Family::default(),
            report_backlog_capped: Family::default(),
            report_oldest_due_lag: Family::default(),
            partition_months: Family::default(),
            history_findings: Gauge::default(),
            rollup_hours: Family::default(),
            providers: Mutex::default(),
            models: Mutex::default(),
            reservations_refreshed: Mutex::default(),
            registry: Registry::default(),
        }
    }

    /// Build information, HTTP traffic, inference attempts, tokens, settlement,
    /// accounting failures, admission and held reservations.
    fn register_requests(&self, registry: &mut Registry) {
        // A labelled gauge rather than an OpenMetrics `info` type, so the
        // exposition also parses as classic Prometheus text.
        let build = Family::<L1, Gauge>::default();
        build
            .get_or_create(&[("version", env!("CARGO_PKG_VERSION").to_owned())])
            .set(1);
        registry.register("build_info", "Build information (always 1)", build);
        registry.register(
            "http_requests",
            "HTTP responses by method, route template and status",
            self.http_requests.clone(),
        );
        registry.register(
            "http_request_duration_seconds",
            "Time until response headers (streams: time to first byte) by method and route template",
            self.http_duration.clone(),
        );
        registry.register(
            "inference_attempts",
            "Finished upstream attempts by provider kind, public model and outcome",
            self.attempts.clone(),
        );
        registry.register(
            "inference_attempt_errors",
            "Failed upstream attempts by provider kind and safe error code",
            self.attempt_errors.clone(),
        );
        registry.register(
            "upstream_duration_seconds",
            "Upstream dispatch to end of response, by provider kind and public model",
            self.upstream_latency.clone(),
        );
        registry.register(
            "upstream_time_to_first_token_seconds",
            "Streams: upstream dispatch to first content delta",
            self.time_to_first_token.clone(),
        );
        registry.register(
            "inference_tokens",
            "Provider-reported tokens by provider kind, public model and direction (unreported usage is not counted)",
            self.tokens.clone(),
        );
        registry.register(
            "settlements",
            "Attempt settlements: settled (exact), unknown (hold retained), held (finalization failed; pending reconciliation)",
            self.settlements.clone(),
        );
        registry.register(
            "accounting_failures",
            "Failed accounting operations (the cause of 503 accounting_unavailable) and other counted storage failures, by stage (route_lookup, pool_acquire_and_begin, governance_storage, explicit_settlement, cancellation_settlement, realtime_admission, realtime_settlement, job_storage, job_settlement, maintenance, key_authentication) and cause (pool_timeout, pool_closed, lock_timeout, statement_timeout, backend_terminated, deadlock, read_only_transaction, other_database, io, tls, protocol, worker_crashed, other; for the four deadline stages what the operation waited on when its deadline elapsed: deadline_in_queue, deadline_acquiring_connection, deadline_in_database). Fixed values only (11 stages and 16 causes, at most 176 label combinations, at most 103 produced): no SQL, SQLSTATE, message or identifier",
            self.accounting_failures.clone(),
        );
        registry.register(
            "admission_denials",
            "Admission denials by error code and limit scope",
            self.denials.clone(),
        );
        registry.register(
            "admission_seconds",
            "Durable admission transaction time by phase (queue, connect, locks, read, limits, write, commit, total) and outcome (admitted, denied, rejected, error)",
            self.admission_phases.clone(),
        );
        registry.register(
            "settlement_seconds",
            "Terminal settlement transaction time by phase (queue, connect, locks, read, write, commit, total) and outcome (settled, unknown, replay, conflict, error)",
            self.settlement_phases.clone(),
        );
        registry.register(
            "reservations_held",
            "Reservations still holding budget: pending (in flight/lease) and unknown (unresolved cost)",
            self.reservations.clone(),
        );
    }

    /// Alert evaluation and delivery, scoped locks, the database pool and metrics
    /// collection errors.
    fn register_alerts_and_locks(&self, registry: &mut Registry) {
        registry.register(
            "alert_evaluations",
            "Alert evaluator runs by result (ok, skipped, failed)",
            self.alert_runs.clone(),
        );
        registry.register(
            "aged_hold_alerts",
            "Committed aged unknown-hold fires, escalations, clears, deferred ticks and email suppressions",
            self.aged_hold_alerts.clone(),
        );
        registry.register(
            "alert_rule_failures",
            "Individual alert rules that failed during an evaluation",
            self.alert_rule_failures.clone(),
        );
        registry.register(
            "alert_webhook_attempts",
            "Webhook attempt outcomes (fixed labels only)",
            self.alert_webhook_attempts.clone(),
        );
        registry.register(
            "alert_webhook_deliveries",
            "Active webhook queue and terminal outcomes completed in the last 24 hours",
            self.alert_webhook_queue.clone(),
        );
        registry.register(
            "alert_webhook_oldest_waiting_seconds",
            "Age of oldest generation-matching waiting webhook",
            self.alert_webhook_oldest.clone(),
        );
        registry.register(
            "alert_email_attempts",
            "Recipient attempt outcomes (no recipient labels)",
            self.alert_delivery_attempts.clone(),
        );
        registry.register(
            "alert_email_deliveries",
            "Pending deliveries created or terminal failures/suppressions completed in the last 24 hours",
            self.alert_delivery_queue.clone(),
        );
        registry.register(
            "lock_deadlock_retries",
            "Governance transactions re-run after the database aborted them as a deadlock victim (SQLSTATE 40P01), by path",
            self.deadlock_retries.clone(),
        );
        registry.register(
            "scope_lock_wait_seconds",
            "Time to acquire scoped admission locks, by lock (authority: workspace type/workspace/user/key advisory locks; rows: the workspace and key totals and counter rows that serialize one scope) and path (admission, settlement). No scope identifiers; a single hot workspace or key shows as a rising rows/admission tail",
            self.scope_lock_wait.clone(),
        );
        registry.register(
            "scope_lock_waiting",
            "Governance transactions of this replica waiting for scoped locks right now, by path (admission, settlement)",
            self.scope_lock_waiting.clone(),
        );
        registry.register(
            "db_pool_connections",
            "Database pool connections by state (idle, in_use)",
            self.pool_connections.clone(),
        );
        registry.register(
            "db_pool_max_connections",
            "Configured database pool maximum",
            self.pool_max.clone(),
        );
        registry.register(
            "metrics_collection_errors",
            "Scrape-time collectors that failed (values keep their last reading)",
            self.collection_errors.clone(),
        );
    }

    /// The file store, batches, the response cache and configuration changes.
    fn register_jobs(&self, registry: &mut Registry) {
        registry.register(
            "file_store_operations",
            "File store operations by backend (local, s3), operation and outcome (ok or a safe error code)",
            self.file_store_ops.clone(),
        );
        registry.register(
            "file_store_bytes",
            "Plaintext bytes written (put) and read to the end (get) by backend",
            self.file_store_bytes.clone(),
        );
        registry.register(
            "batches",
            "Batches by mode (native, gateway) and event (created, submitted, the final state, or late_submission: a native batch its provider accepted after the gateway ended it)",
            self.batches.clone(),
        );
        registry.register(
            "job_lease_renewals",
            "Lease renewals of poller claims on provider jobs by outcome (renewed, failed: the renewal did not complete in time or the database refused it, lost: another poller holds the job). Failed renewals let the lease lapse; lost ones end the claim",
            self.job_lease_renewals.clone(),
        );
        registry.register(
            "batch_lines",
            "Batch lines processed by mode, provider kind and outcome (completed, failed)",
            self.batch_lines.clone(),
        );
        registry.register(
            "batch_queue_depth",
            "Unfinished batches by mode",
            self.batch_queue.clone(),
        );
        registry.register(
            "batch_workers",
            "Gateway-run batch line workers of this process: capacity and busy",
            self.batch_workers.clone(),
        );
        registry.register(
            "batch_route_lines",
            "Gateway-run batch lines by route provider kind and state (waiting for capacity, running); installation-wide",
            self.batch_route_lines.clone(),
        );
        registry.register(
            "batch_paused_routes",
            "Routes with batch lines waiting, by pause reason; installation-wide",
            self.batch_paused_routes.clone(),
        );
        registry.register(
            "batch_route_pauses",
            "Times this process saw a route's batch gate close, by reason",
            self.batch_route_pauses.clone(),
        );
        registry.register(
            "cache_lookups",
            "Per-replica cache lookups by cache (keys, candidates, routes, health, prices) and result (hit, miss, bypass: versions unconfirmed or caching off)",
            self.cache_lookups.clone(),
        );
        registry.register(
            "config_changes",
            "Configuration version changes this replica observed, by topic (access, catalog, guardrails, keys, policy, settings)",
            self.config_changes.clone(),
        );
    }

    /// Audit, trace, metric and log export (the label families pre-created in `ExportFamilies`).
    fn register_exports(&self, registry: &mut Registry, families: ExportFamilies) {
        registry.register(
            "audit_export_deliveries",
            "Audit export requests by outcome (delivered, failed); skipped counts events no longer exportable",
            self.audit_export_deliveries.clone(),
        );
        registry.register(
            "audit_export_rejected_records",
            "Audit events an OTLP collector refused for good (not retried; receivers see the seq gap)",
            self.audit_export_rejected_records.clone(),
        );
        registry.register(
            "trace_dropped_spans",
            "Trace spans dropped locally, by fixed reason",
            families.trace_drops,
        );
        registry.register(
            "trace_deliveries",
            "Trace export exchanges, by fixed outcome (no retries)",
            families.trace_exchanges,
        );
        registry.register(
            "trace_rejected_spans",
            "Trace spans rejected by the collector partialSuccess acknowledgement",
            self.trace_rejected_spans.clone(),
        );
        registry.register(
            "otlp_metrics_pushes",
            "Metrics export exchanges, by fixed outcome (no retries)",
            families.metric_pushes,
        );
        registry.register(
            "otlp_metrics_dropped",
            "Metrics export points dropped locally, by fixed reason",
            families.metric_drops,
        );
        registry.register(
            "otlp_metrics_rejected_points",
            "Metrics points rejected by the collector partialSuccess acknowledgement",
            self.otlp_metrics_rejected_points.clone(),
        );
        registry.register(
            "otlp_logs_pushes",
            "Operational-log export exchanges, by fixed outcome (no retries)",
            families.logs_pushes,
        );
        registry.register(
            "otlp_logs_dropped",
            "Operational-log records dropped locally, by fixed reason",
            families.logs_drops,
        );
        registry.register(
            "otlp_logs_rejected_records",
            "Operational-log records rejected by the collector partialSuccess acknowledgement",
            self.otlp_logs_rejected_records.clone(),
        );
        registry.register(
            "otlp_logs_suppressed",
            "Operational-log events suppressed by the per-variant rate limiter, by fixed event",
            families.logs_suppressed,
        );
        registry.register(
            "audit_export_queued",
            "Audit events queued for export, not yet accepted by the receiver",
            self.audit_export_queued.clone(),
        );
        registry.register(
            "audit_export_oldest_seconds",
            "Age of the oldest audit event queued for export (0 when none)",
            self.audit_export_oldest.clone(),
        );
    }

    /// Egress, authentication throttling, configuration polling, leases and background runs.
    fn register_operations(&self, registry: &mut Registry) {
        registry.register(
            "image_input_buffer_in_use_bytes",
            "Bytes of this replica's image input buffer held by large request bodies right now (each body's declared length, rounded up to whole MiB)",
            self.bodies.in_use.clone(),
        );
        registry.register(
            "image_input_buffer_bytes",
            "Configured size of this replica's image input buffer (GATEWAY_IMAGE_INPUT_BUFFER_BYTES, in whole MiB)",
            self.bodies.size.clone(),
        );
        registry.register(
            "image_input_refusals",
            "Large image input bodies refused, by reason (busy: the buffer is spent, 503; key_share: the key holds half the buffer, 503; too_large: over the route cap or the buffer, longer than declared, or more than 2 MiB outside image data, 413; timeout: the body stopped arriving, 408)",
            self.bodies.refusals.clone(),
        );
        registry.register(
            "json_structure_refusals",
            "JSON request bodies, batch lines and realtime client frames refused before parsing because they would parse into more than 16 MiB of structure, by route family",
            self.bodies.structure_refusals.clone(),
        );
        registry.register(
            "http_connections_refused",
            "Connections answered 503 and closed because the listener had GATEWAY_MAX_CONNECTIONS open (the metrics listener: 32), by listener (main, metrics)",
            self.bodies.connections_refused.clone(),
        );
        registry.register(
            "egress_denied",
            "Outbound connections refused by the egress policy, by purpose (provider, oidc, storage, catalog, smtp, audit)",
            self.egress_denied.clone(),
        );
        registry.register(
            "guardrail_decisions",
            "Guardrail decisions by stage (input), detector kind, category family and action (monitored, blocked, detector_failed, skipped)",
            self.guardrails.decisions.clone(),
        );
        registry.register(
            "guardrail_unscanned",
            "Requests the guardrail step refused without inspecting them (no decision row is written), by reason (rate_limited: the key's bound of unadmitted recorded requests; no_slot: no scan slot was free in time; held_full: a request under an output block rule found no room in the held-output budget)",
            self.guardrails.unscanned.clone(),
        );
        registry.register(
            "guardrail_output_unrecorded",
            "Output checks whose output was not scanned or whose decisions were not recorded, by reason (busy: the replica's bound of pending output checks; no_slot: no output scan slot in time, recorded as skipped; record_failed: the insert failed; no_runtime; late: a stream forwarded an event after its copy was handed off at the deadline, counted once per stream)",
            self.guardrails.output_unrecorded.clone(),
        );
        registry.register(
            "guardrail_detector_seconds",
            "Time a request's guardrail scan took, by detector kind (the scan itself: never a wait for a scan slot or a policy load)",
            self.guardrails.detector.clone(),
        );
        registry.register(
            "upstream_connection_lost",
            "Requests an outbound client sent that failed before a complete response head arrived because the connection was lost (reset, closed or incomplete message; not a connect failure, timeout, failure of the gateways own request body or failure after the head), by client (openai, openrouter, anthropic, bedrock, local, s3, export). Includes connections that were not reused and requests the upstream may have processed (#483)",
            self.upstream_connection_lost.clone(),
        );
        registry.register(
            "token_counts",
            "POST /v1/messages/count_tokens requests that reached the engine, by outcome (provider: the provider counted; estimate: the gateway estimated; limited: refused by a count limit; error: any other refusal or failure). No key, workspace or model labels",
            self.token_counts.clone(),
        );
        registry.register(
            "upstream_connections_opened",
            "Connections an outbound clients pool opened (connect and any TLS handshake completed), by client (openai, openrouter, anthropic, bedrock, local, s3, export). A reused connection is not counted; the denominator for gateway_upstream_connection_lost_total and the cost of each pool idle timeout (#611)",
            self.upstream_connections_opened.clone(),
        );
        registry.register(
            "auth_throttled",
            "Sign-in steps refused by abuse controls, by step (login, callback) and reason (client_rate, pending_cap)",
            self.auth_throttled.clone(),
        );
        registry.register(
            "key_issuance_refused",
            "API key creations and rotations refused by the issuance budget (#253), by scope (holder, workspace) and operation (create, rotate). No workspace or user identifiers",
            self.key_issuance_refused.clone(),
        );
        registry.register(
            "config_poll_failures",
            "Failed configuration version polls (caches are bypassed after 3 s without a successful poll)",
            self.config_poll_failures.clone(),
        );
        registry.register(
            "config_listener_up",
            "Whether this replica's configuration LISTEN connection is up (1) or not (0)",
            self.config_listener.clone(),
        );
        registry.register(
            "work_leases_held",
            "Background work leases this replica holds (1) or not (0), by lease",
            self.leases_held.clone(),
        );
        registry.register(
            "work_lease_terms",
            "Lease terms this replica started (acquisitions and takeovers), by lease",
            self.lease_terms.clone(),
        );
        registry.register(
            "background_runs",
            "Singleton background job runs on this replica by job and result (ok, failed, fenced: the lease term ended)",
            self.background_runs.clone(),
        );
    }

    /// Scheduled reports, history partitions and verification, rollups and the alert delivery queue.
    fn register_reports_and_history(&self, registry: &mut Registry) {
        for category in crate::scheduled_reports::Outcome::ALL {
            self.report_outcomes
                .get_or_create(&[("category", category.as_str().to_owned())])
                .inc_by(0);
        }
        registry.register(
            "report_generation_outcomes",
            "Scheduled report generation outcomes, fixed categories only; no scope identifiers",
            self.report_outcomes.clone(),
        );
        registry.register(
            "report_email_attempts",
            "Report recipient send outcomes; fixed categories only",
            self.report_delivery_attempts.clone(),
        );
        registry.register("report_email_recipients", "Recipient states in the latest 1024 report deliveries created within 24 hours; ineligible means authorization suppression", self.report_delivery_queue.clone());
        registry.register(
            "report_due_backlog",
            "Active due schedules, saturated at 1024; includes uninitialized calendars",
            self.report_backlog.clone(),
        );
        registry.register(
            "report_due_backlog_capped",
            "Whether due backlog exceeds the 1024-schedule bounded sample",
            self.report_backlog_capped.clone(),
        );
        registry.register(
            "report_oldest_due_lag_seconds",
            "Oldest initialized active due schedule lag at the scheduler's last bounded check",
            self.report_oldest_due_lag.clone(),
        );
        registry.register(
            "history_partition_months_ahead",
            "Future UTC months covered by partitions, by history table (the partitions job's last check; alert below 2)",
            self.partition_months.clone(),
        );
        registry.register(
            "history_verify_findings",
            "Orphaned or scope-mismatched history references found by the history_verify job's last run on this replica (0034; alert on any)",
            self.history_findings.clone(),
        );
        registry.register(
            "usage_rollup_hours",
            "Hours the rollups job (re)computed on this replica, by reason (new, changed)",
            self.rollup_hours.clone(),
        );
        // Empty-label families can be cleared on replicas that do not hold
        // the metrics lease, rather than exporting stale data.
        registry.register(
            "alert_delivery_pending_buckets",
            "Distinct pending delivery buckets, including overdue work awaiting cleanup",
            self.alert_pending_buckets.clone(),
        );
        registry.register(
            "alert_delivery_oldest_pending_age_seconds",
            "Age in seconds of the oldest pending delivery, or zero for an empty queue",
            self.alert_oldest_pending_age.clone(),
        );
    }
}

/// The `batches` family with its `late_submission` series pre-created at
/// zero: the event is rare and alerted on, so its first increment must be
/// visible to `increase()`.
fn late_submissions() -> Family<L2, Counter> {
    let family = Family::default();
    let _ = family.get_or_create(&[
        ("mode", "native".to_owned()),
        ("event", "late_submission".to_owned()),
    ]);
    family
}

/// The poller's renewal outcomes, each pre-created at zero so a fresh
/// process exports them and `rate()` sees the first increment.
fn renewal_outcomes() -> Family<L1, Counter> {
    let family = Family::default();
    for outcome in crate::jobs::poller::Renewal::ALL {
        let _ = family.get_or_create(&[("outcome", outcome.as_str().to_owned())]);
    }
    family
}

/// A `client` family with every outbound client's series pre-created at
/// zero, so a fresh process exports the family and, once Prometheus has
/// scraped that zero, `rate()` and `increase()` see the first increment
/// (#611). The labels are the fixed client set.
fn every_client() -> Family<L1, Counter> {
    let family = Family::default();
    for client in crate::egress::UpstreamClient::ALL {
        let _ = family.get_or_create(&[("client", client.as_str().to_owned())]);
    }
    family
}

/// The series of `family` whose `label` is `value(0)`, `value(1)`, ..., created
/// in that order.
fn series<const N: usize>(
    family: &Family<L1, Counter>,
    label: &'static str,
    value: impl Fn(usize) -> String,
) -> [Counter; N] {
    std::array::from_fn(|i| family.get_or_create(&[(label, value(i))]).clone())
}

/// Label families whose series `Metrics::unregistered` pre-creates, kept until
/// `register_exports` registers them.
#[derive(Default)]
struct ExportFamilies {
    trace_drops: Family<L1, Counter>,
    trace_exchanges: Family<L1, Counter>,
    metric_pushes: Family<L1, Counter>,
    metric_drops: Family<L1, Counter>,
    logs_pushes: Family<L1, Counter>,
    logs_drops: Family<L1, Counter>,
    logs_suppressed: Family<L1, Counter>,
}
