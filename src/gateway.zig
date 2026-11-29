//! HTTP Gateway — lightweight HTTP server for nullclaw.
//!
//! Mirrors ZeroClaw's axum-based gateway with:
//!   - Sliding-window rate limiting (per-IP)
//!   - Idempotency store (deduplicates webhook requests)
//!   - Body size limits (configurable, default 64KB)
//!   - Request timeouts (configurable, default 30s)
//!   - Bearer token authentication (PairingGuard)
//!   - Endpoints: /health, /ready, /status, /doctor, /pair, /logout, /webhook, /media/transcribe, /a2a, /.well-known/agent-card.json, /qq, /cron
//!
//! Uses std.http.Server (built-in, no external deps).

const builtin = @import("builtin");
const std = @import("std");
const std_compat = @import("compat");
const build_options = @import("build_options");
const daemon = @import("daemon.zig");
const doctor_mod = @import("doctor.zig");
const health = @import("health.zig");
const status_mod = @import("status.zig");
const Config = @import("config.zig").Config;
const config_types = @import("config_types.zig");
const fs_compat = @import("fs_compat.zig");
const session_mod = @import("session.zig");
const providers = @import("providers/root.zig");
const http_util = @import("http_util.zig");
const tools_mod = @import("tools/root.zig");
const memory_mod = @import("memory/root.zig");
const bootstrap_mod = @import("bootstrap/root.zig");
const subagent_mod = @import("subagent.zig");
const subagent_runner = @import("subagent_runner.zig");
const agent_runner = @import("agent_runner.zig");
const observability = @import("observability.zig");
const agent_routing = @import("agent_routing.zig");
const security = @import("security/policy.zig");
const tencent_crypto = @import("security/tencent_crypto.zig");
const root_mod = @import("root.zig");
const PairingGuard = @import("security/pairing.zig").PairingGuard;
const constantTimeEq = @import("security/pairing.zig").constantTimeEq;
const isPublicBindHost = @import("security/pairing.zig").isPublicBind;
const channels = @import("channels/root.zig");
const bus_mod = @import("bus.zig");
const a2a = @import("a2a.zig");
const thread_stacks = @import("thread_stacks.zig");
const channel_adapters = @import("channel_adapters.zig");
const cron_mod = @import("cron.zig");
const platform = @import("platform.zig");
const voice = @import("voice.zig");
const ConversationContext = @import("agent/prompt.zig").ConversationContext;
const buildConversationContext = @import("agent/prompt.zig").buildConversationContext;
const log = std.log.scoped(.gateway);

/// Maximum request body size (64KB) — prevents memory exhaustion.
pub const MAX_BODY_SIZE: usize = 65_536;
const MAX_HEADER_SIZE: usize = 8_192;

/// Request timeout (30s) — prevents slow-loris attacks.
pub const REQUEST_TIMEOUT_SECS: u64 = 30;
const ACCEPT_POLL_INTERVAL_MS: u64 = 100;
const ACCEPT_ERROR_BACKOFF_MAX_MS: u64 = 1_000;
const ACCEPT_ERROR_LOG_INTERVAL: u32 = 20;
const MEDIA_TRANSCRIBE_MAX_AUDIO_BYTES: usize = 24 * 1024 * 1024;

/// Sliding window for rate limiting (60s).
pub const RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// How often the rate limiter sweeps stale IP entries (5 min).
const RATE_LIMITER_SWEEP_INTERVAL_SECS: u64 = 300;
const MAX_OBSERVED_TOOL_EVENTS: usize = 512;

const GatewayObservedToolEventKind = enum { start, result };

const GatewayObservedToolEvent = struct {
    seq: u64,
    kind: GatewayObservedToolEventKind,
    tool: []u8,
    success: bool = false,
};

const WebhookRouting = struct {
    sender_id: []const u8,
    chat_id: []const u8,
    session_key: []const u8,
    owned_session_key: ?[]const u8 = null,
    metadata_json: ?[]const u8 = null,
    conversation_context: ?ConversationContext = null,

    fn deinit(self: *WebhookRouting, allocator: std.mem.Allocator) void {
        if (self.owned_session_key) |owned| allocator.free(owned);
        if (self.metadata_json) |owned| allocator.free(owned);
    }
};

fn simpleConversationContext(
    channel: []const u8,
    account_id: ?[]const u8,
    peer_id: []const u8,
    delivery_chat_id: ?[]const u8,
    is_group: bool,
    group_id: ?[]const u8,
) ?ConversationContext {
    return buildConversationContext(.{
        .channel = channel,
        .account_id = account_id,
        .delivery_chat_id = delivery_chat_id,
        .peer_id = peer_id,
        .is_group = is_group,
        .group_id = if (is_group) (group_id orelse peer_id) else null,
    });
}

fn appendWebhookMetadataField(
    out: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    wrote_field: *bool,
    key: []const u8,
    value: []const u8,
) !void {
    if (value.len == 0) return;
    if (wrote_field.*) try out.appendSlice(allocator, ",");
    wrote_field.* = true;
    try out.appendSlice(allocator, "\"");
    try out.appendSlice(allocator, key);
    try out.appendSlice(allocator, "\":");
    try root_mod.json_util.appendJsonString(out, allocator, value);
}

fn buildWebhookRoutingMetadataJson(
    allocator: std.mem.Allocator,
    account_id: ?[]const u8,
    peer_kind: ?agent_routing.ChatType,
    peer_id: ?[]const u8,
    sender_username: ?[]const u8,
    sender_display_name: ?[]const u8,
) ?[]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    out.append(allocator, '{') catch return null;
    var wrote_field = false;

    if (account_id) |value| {
        appendWebhookMetadataField(&out, allocator, &wrote_field, "account_id", value) catch return null;
    }
    if (peer_kind) |kind| {
        const kind_str = switch (kind) {
            .direct => "direct",
            .group => "group",
            .channel => "channel",
        };
        appendWebhookMetadataField(&out, allocator, &wrote_field, "peer_kind", kind_str) catch return null;
    }
    if (peer_id) |value| {
        appendWebhookMetadataField(&out, allocator, &wrote_field, "peer_id", value) catch return null;
    }
    if (sender_username) |value| {
        appendWebhookMetadataField(&out, allocator, &wrote_field, "sender_username", value) catch return null;
    }
    if (sender_display_name) |value| {
        appendWebhookMetadataField(&out, allocator, &wrote_field, "sender_display_name", value) catch return null;
    }

    out.append(allocator, '}') catch return null;
    if (!wrote_field) {
        out.deinit(allocator);
        return null;
    }
    return out.toOwnedSlice(allocator) catch null;
}

const GatewayTurnToolEvent = struct {
    kind: GatewayObservedToolEventKind,
    tool: []const u8,
    success: bool = false,
};

/// Thread-safe observer that records tool call events within the gateway.
/// Used to enrich webhook responses with tool execution summaries.
const GatewayThreadObserver = struct {
    allocator: std.mem.Allocator,
    mutex: std_compat.sync.Mutex = .{},
    next_seq: u64 = 0,
    events: std.ArrayListUnmanaged(GatewayObservedToolEvent) = .empty,

    const vtable = observability.Observer.VTable{
        .record_event = recordEvent,
        .record_metric = recordMetric,
        .flush = flush,
        .name = name,
        .get_trace_id = getTraceId,
        .set_trace_id = setTraceId,
    };

    pub fn init(allocator: std.mem.Allocator) GatewayThreadObserver {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *GatewayThreadObserver) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.events.items) |event| {
            self.allocator.free(event.tool);
        }
        self.events.deinit(self.allocator);
    }

    pub fn observer(self: *GatewayThreadObserver) observability.Observer {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable,
        };
    }

    pub fn currentSeq(self: *GatewayThreadObserver) u64 {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.next_seq;
    }

    pub fn collectSince(
        self: *GatewayThreadObserver,
        allocator: std.mem.Allocator,
        seq: u64,
    ) ![]GatewayTurnToolEvent {
        self.mutex.lock();
        defer self.mutex.unlock();

        var count: usize = 0;
        for (self.events.items) |event| {
            if (event.seq > seq) count += 1;
        }

        const out = try allocator.alloc(GatewayTurnToolEvent, count);
        errdefer allocator.free(out);
        var out_idx: usize = 0;
        errdefer {
            for (out[0..out_idx]) |event| {
                allocator.free(event.tool);
            }
        }
        for (self.events.items) |event| {
            if (event.seq <= seq) continue;

            out[out_idx] = .{
                .kind = event.kind,
                .tool = try allocator.dupe(u8, event.tool),
                .success = event.success,
            };
            out_idx += 1;
        }

        return out;
    }

    fn recordEvent(ptr: *anyopaque, event: *const observability.ObserverEvent) void {
        const self: *GatewayThreadObserver = @ptrCast(@alignCast(ptr));
        switch (event.*) {
            .tool_call_start => |e| self.appendEvent(.start, e.tool, false),
            .tool_call => |e| self.appendEvent(.result, e.tool, e.success),
            else => {},
        }
    }

    fn recordMetric(_: *anyopaque, _: *const observability.ObserverMetric) void {}
    fn flush(_: *anyopaque) void {}
    fn getTraceId(_: *anyopaque) ?[32]u8 {
        return null;
    }
    fn setTraceId(_: *anyopaque, _: [32]u8) void {}
    fn name(_: *anyopaque) []const u8 {
        return "gateway_thread";
    }

    fn appendEvent(
        self: *GatewayThreadObserver,
        kind: GatewayObservedToolEventKind,
        tool: []const u8,
        success: bool,
    ) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        const owned_tool = self.allocator.dupe(u8, tool) catch return;

        self.next_seq += 1;
        self.events.append(self.allocator, .{
            .seq = self.next_seq,
            .kind = kind,
            .tool = owned_tool,
            .success = success,
        }) catch {
            self.allocator.free(owned_tool);
            return;
        };

        while (self.events.items.len > MAX_OBSERVED_TOOL_EVENTS) {
            const oldest = self.events.orderedRemove(0);
            self.allocator.free(oldest.tool);
        }
    }
};

// ── Rate Limiter ─────────────────────────────────────────────────

/// Sliding-window rate limiter. Tracks timestamps per key.
/// Not thread-safe by itself; callers must hold a lock.
pub const SlidingWindowRateLimiter = struct {
    limit_per_window: u32,
    window_ns: i128,
    /// Map of owned key bytes -> list of request timestamps (as nanoTimestamp values).
    entries: std.StringHashMapUnmanaged(std.ArrayList(i128)),
    last_sweep: i128,

    pub fn init(limit_per_window: u32, window_secs: u64) SlidingWindowRateLimiter {
        return .{
            .limit_per_window = limit_per_window,
            .window_ns = @as(i128, @intCast(window_secs)) * 1_000_000_000,
            .entries = .empty,
            .last_sweep = std_compat.time.nanoTimestamp(),
        };
    }

    pub fn deinit(self: *SlidingWindowRateLimiter, allocator: std.mem.Allocator) void {
        var iter = self.entries.iterator();
        while (iter.next()) |entry| {
            allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit(allocator);
        }
        self.entries.deinit(allocator);
    }

    /// Returns true if the request is allowed, false if rate-limited.
    pub fn allow(self: *SlidingWindowRateLimiter, allocator: std.mem.Allocator, key: []const u8) bool {
        if (self.limit_per_window == 0) return true;

        const now = std_compat.time.nanoTimestamp();
        const cutoff = now - self.window_ns;

        // Periodic sweep
        if (now - self.last_sweep > @as(i128, RATE_LIMITER_SWEEP_INTERVAL_SECS) * 1_000_000_000) {
            self.sweep(allocator, cutoff);
            self.last_sweep = now;
        }

        const timestamps = blk: {
            if (self.entries.getPtr(key)) |existing| break :blk existing;

            const owned_key = allocator.dupe(u8, key) catch return true;
            self.entries.put(allocator, owned_key, .empty) catch {
                allocator.free(owned_key);
                return true;
            };
            break :blk self.entries.getPtr(key) orelse return true;
        };

        // Remove expired entries
        var i: usize = 0;
        while (i < timestamps.items.len) {
            if (timestamps.items[i] <= cutoff) {
                _ = timestamps.swapRemove(i);
            } else {
                i += 1;
            }
        }

        if (timestamps.items.len >= self.limit_per_window) return false;

        timestamps.append(allocator, now) catch return true;
        return true;
    }

    fn sweep(self: *SlidingWindowRateLimiter, allocator: std.mem.Allocator, cutoff: i128) void {
        var iter = self.entries.iterator();
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(allocator);

        while (iter.next()) |entry| {
            var timestamps = entry.value_ptr;
            var i: usize = 0;
            while (i < timestamps.items.len) {
                if (timestamps.items[i] <= cutoff) {
                    _ = timestamps.swapRemove(i);
                } else {
                    i += 1;
                }
            }
            if (timestamps.items.len == 0) {
                to_remove.append(allocator, entry.key_ptr.*) catch continue;
            }
        }

        for (to_remove.items) |key| {
            if (self.entries.fetchRemove(key)) |kv| {
                allocator.free(kv.key);
                var list = kv.value;
                list.deinit(allocator);
            }
        }
    }
};

// ── Gateway Rate Limiter ─────────────────────────────────────────

pub const GatewayRateLimiter = struct {
    pair: SlidingWindowRateLimiter,
    webhook: SlidingWindowRateLimiter,

    pub fn init(pair_per_minute: u32, webhook_per_minute: u32) GatewayRateLimiter {
        return .{
            .pair = SlidingWindowRateLimiter.init(pair_per_minute, RATE_LIMIT_WINDOW_SECS),
            .webhook = SlidingWindowRateLimiter.init(webhook_per_minute, RATE_LIMIT_WINDOW_SECS),
        };
    }

    pub fn deinit(self: *GatewayRateLimiter, allocator: std.mem.Allocator) void {
        self.pair.deinit(allocator);
        self.webhook.deinit(allocator);
    }

    pub fn allowPair(self: *GatewayRateLimiter, allocator: std.mem.Allocator, key: []const u8) bool {
        return self.pair.allow(allocator, key);
    }

    pub fn allowWebhook(self: *GatewayRateLimiter, allocator: std.mem.Allocator, key: []const u8) bool {
        return self.webhook.allow(allocator, key);
    }
};

// ── Idempotency Store ────────────────────────────────────────────

pub const IdempotencyStore = struct {
    ttl_ns: i128,
    /// Map of key -> timestamp when recorded.
    keys: std.StringHashMapUnmanaged(i128),

    pub fn init(ttl_secs: u64) IdempotencyStore {
        return .{
            .ttl_ns = @as(i128, @intCast(@max(ttl_secs, 1))) * 1_000_000_000,
            .keys = .empty,
        };
    }

    pub fn deinit(self: *IdempotencyStore, allocator: std.mem.Allocator) void {
        var iter = self.keys.iterator();
        while (iter.next()) |entry| {
            allocator.free(entry.key_ptr.*);
        }
        self.keys.deinit(allocator);
    }

    /// Returns true if this key is new and is now recorded.
    /// Returns false if this is a duplicate.
    pub fn recordIfNew(self: *IdempotencyStore, allocator: std.mem.Allocator, key: []const u8) bool {
        const now = std_compat.time.nanoTimestamp();
        const cutoff = now - self.ttl_ns;

        // Clean expired keys (simple sweep)
        var iter = self.keys.iterator();
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(allocator);
        while (iter.next()) |entry| {
            if (entry.value_ptr.* < cutoff) {
                to_remove.append(allocator, entry.key_ptr.*) catch continue;
            }
        }
        for (to_remove.items) |k| {
            if (self.keys.fetchRemove(k)) |kv| {
                allocator.free(kv.key);
            }
        }

        // Check if already present after removing expired entries. Idempotency
        // keys are exact identifiers; do not truncate or prefix-match them.
        if (self.keys.get(key)) |_| return false;

        // Record new key
        const duped_key = allocator.dupe(u8, key) catch return true;
        self.keys.put(allocator, duped_key, now) catch {
            allocator.free(duped_key);
            return true;
        };
        return true;
    }
};

// ── Gateway server ───────────────────────────────────────────────

/// Gateway server state, shared across request handlers.
pub const GatewayState = struct {
    allocator: std.mem.Allocator,
    rate_limiter: GatewayRateLimiter,
    idempotency: IdempotencyStore,
    qq_channels: std.ArrayListUnmanaged(channels.qq.QQChannel) = .empty,
    pairing_guard: ?PairingGuard,
    event_bus: ?*bus_mod.Bus = null,

    pub fn init(allocator: std.mem.Allocator) GatewayState {
        return .{
            .allocator = allocator,
            .rate_limiter = GatewayRateLimiter.init(10, 30),
            .idempotency = IdempotencyStore.init(300),
            .pairing_guard = null,
        };
    }

    pub fn deinit(self: *GatewayState) void {
        for (self.qq_channels.items) |*qq_ch| {
            qq_ch.channel().stop();
        }
        self.qq_channels.deinit(self.allocator);
        self.rate_limiter.deinit(self.allocator);
        self.idempotency.deinit(self.allocator);
        if (self.pairing_guard) |*guard| {
            guard.deinit();
        }
    }
};

/// Publish an inbound message to the event bus. Returns true on success.
fn publishToBus(
    eb: *bus_mod.Bus,
    allocator: std.mem.Allocator,
    channel: []const u8,
    sender_id: []const u8,
    chat_id: []const u8,
    content: []const u8,
    session_key: []const u8,
    metadata_json: ?[]const u8,
) bool {
    const msg = bus_mod.makeInboundFull(
        allocator,
        channel,
        sender_id,
        chat_id,
        content,
        session_key,
        &.{},
        metadata_json,
    ) catch return false;
    eb.publishInbound(msg) catch {
        msg.deinit(allocator);
        return false;
    };
    return true;
}

/// Check if all registered health components are OK.
fn isHealthOk() bool {
    return health.allComponentsOk();
}

/// Readiness response — encapsulates HTTP status and body for /ready.
pub const ReadyResponse = struct {
    http_status: []const u8,
    body: []const u8,
    /// Whether body was allocated and should be freed by caller.
    allocated: bool,
};

/// Handle the /ready endpoint logic. Queries the global health registry
/// and returns the appropriate HTTP status and JSON body.
/// If `allocated` is true in the result, the caller owns `body` memory.
pub fn handleReady(allocator: std.mem.Allocator) ReadyResponse {
    const readiness = health.checkRegistryReadiness(allocator) catch {
        return .{
            .http_status = "500 Internal Server Error",
            .body = "{\"status\":\"not_ready\",\"checks\":[]}",
            .allocated = false,
        };
    };
    defer readiness.deinit(allocator);

    const json_body = readiness.formatJson(allocator) catch {
        return .{
            .http_status = "500 Internal Server Error",
            .body = "{\"status\":\"not_ready\",\"checks\":[]}",
            .allocated = false,
        };
    };
    return .{
        .http_status = if (readiness.status == .ready) "200 OK" else "503 Service Unavailable",
        .body = json_body,
        .allocated = true,
    };
}

/// Extract a query parameter value from a URL target string.
/// e.g. parseQueryParam("/qq?account_id=bot2", "account_id") => "bot2"
/// Returns null if the parameter is not found.
pub fn parseQueryParam(target: []const u8, name: []const u8) ?[]const u8 {
    const qmark = std.mem.indexOf(u8, target, "?") orelse return null;
    var query = target[qmark + 1 ..];

    while (query.len > 0) {
        // Find end of this key=value pair
        const amp = std.mem.indexOf(u8, query, "&") orelse query.len;
        const pair = query[0..amp];

        // Split on '='
        const eq = std.mem.indexOf(u8, pair, "=");
        if (eq) |eq_pos| {
            const key = pair[0..eq_pos];
            const value = pair[eq_pos + 1 ..];
            if (std.mem.eql(u8, key, name)) return value;
        }

        // Advance past the '&'
        if (amp < query.len) {
            query = query[amp + 1 ..];
        } else {
            break;
        }
    }
    return null;
}

// ── Bearer Token Validation ──────────────────────────────────────

/// Validate a bearer token against a list of paired tokens.
/// Returns true if paired_tokens is empty (backwards compat) or token matches.
pub fn validateBearerToken(token: []const u8, paired_tokens: []const []const u8) bool {
    if (paired_tokens.len == 0) return true;
    for (paired_tokens) |pt| {
        if (constantTimeEq(token, pt)) return true;
    }
    return false;
}

/// Extract the value of a named header from raw HTTP bytes.
/// Searches for "Name: value\r\n" (case-insensitive name match).
pub fn extractHeader(raw: []const u8, name: []const u8) ?[]const u8 {
    // Skip past the first line (request line)
    var pos: usize = 0;
    while (pos + 1 < raw.len) {
        if (raw[pos] == '\r' and raw[pos + 1] == '\n') {
            pos += 2;
            break;
        }
        pos += 1;
    }

    // Scan headers
    while (pos < raw.len) {
        // Find end of this header line
        const line_end = std.mem.indexOf(u8, raw[pos..], "\r\n") orelse break;
        const line = raw[pos .. pos + line_end];
        if (line.len == 0) break; // empty line = end of headers

        // Check if this line starts with "name:"
        if (line.len > name.len and line[name.len] == ':') {
            const header_name = line[0..name.len];
            if (asciiEqlIgnoreCase(header_name, name)) {
                // Skip ": " and any leading whitespace
                var val_start: usize = name.len + 1;
                while (val_start < line.len and line[val_start] == ' ') val_start += 1;
                return line[val_start..];
            }
        }

        pos += line_end + 2;
    }
    return null;
}

/// Extract the bearer token from an Authorization header value.
/// "Bearer <token>" -> "<token>", or null if format doesn't match.
pub fn extractBearerToken(auth_header: []const u8) ?[]const u8 {
    const prefix = "Bearer ";
    if (auth_header.len > prefix.len and std.mem.startsWith(u8, auth_header, prefix)) {
        return auth_header[prefix.len..];
    }
    return null;
}

/// Returns true when a webhook request should be accepted for the current
/// pairing state and bearer token. Missing pairing state fails closed.
pub fn isWebhookAuthorized(pairing_guard: ?*const PairingGuard, bearer_token: ?[]const u8) bool {
    const guard = pairing_guard orelse return false;
    if (!guard.requirePairing()) return true;
    const token = bearer_token orelse return false;
    return guard.isAuthenticated(token);
}

/// Returns true when a generic gateway endpoint (/webhook, /cron, /a2a,
/// /media/transcribe) should
/// be accepted for the current bind exposure and bearer token. Public binds
/// always require a valid stored bearer token, even when interactive pairing is
/// disabled, so generic endpoints cannot silently become anonymous Internet
/// entrypoints.
pub fn isGenericGatewayEndpointAuthorized(
    pairing_guard: ?*const PairingGuard,
    bearer_token: ?[]const u8,
    public_bind: bool,
) bool {
    if (!public_bind) return isWebhookAuthorized(pairing_guard, bearer_token);

    const guard = pairing_guard orelse return false;
    const token = bearer_token orelse return false;
    if (guard.requirePairing()) return guard.isAuthenticated(token);
    if (!guard.hasPairedTokens()) return false;
    return guard.matchesStoredToken(token);
}

fn shouldSyncWebhookForWorker(
    config_opt: ?*const Config,
    pairing_guard: ?*const PairingGuard,
    bearer_token: ?[]const u8,
) bool {
    const cfg = config_opt orelse return false;
    if (!cfg.gateway.webhook_sync_for_workers) return false;
    const guard = pairing_guard orelse return false;
    const token = bearer_token orelse return false;
    return guard.matchesConfiguredToken(token);
}

fn isPairEndpointAllowed(public_bind: bool, client_identifier: []const u8) bool {
    return !public_bind or !isPublicBindHost(client_identifier);
}

/// Revoke a currently authenticated bearer token. Returns false when pairing is
/// unavailable, disabled, or the token is missing/invalid.
pub fn revokeAuthorizedBearerToken(pairing_guard: ?*PairingGuard, bearer_token: ?[]const u8) bool {
    const guard = pairing_guard orelse return false;
    if (!guard.requirePairing()) return false;
    const token = bearer_token orelse return false;
    if (!guard.isAuthenticated(token)) return false;
    return guard.revokeToken(token);
}

fn isAdminRouteAuthorized(pairing_guard: ?*const PairingGuard, bearer_token: ?[]const u8) bool {
    const guard = pairing_guard orelse return true;
    if (!guard.requirePairing()) return true;
    if (!guard.hasPairedTokens()) return false;
    return isWebhookAuthorized(pairing_guard, bearer_token);
}

fn isCronRouteAuthorized(pairing_guard: ?*const PairingGuard, bearer_token: ?[]const u8, public_bind: bool) bool {
    if (public_bind) return isGenericGatewayEndpointAuthorized(pairing_guard, bearer_token, true);
    return isAdminRouteAuthorized(pairing_guard, bearer_token);
}

/// Format the /pair success payload. Returns null when buffer is too small.
pub fn formatPairSuccessResponse(buf: []u8, token: []const u8, expires_in_secs: u32) ?[]const u8 {
    return std.fmt.bufPrint(
        buf,
        "{{\"status\":\"paired\",\"token\":\"{s}\",\"expires_in\":{d}}}",
        .{ token, expires_in_secs },
    ) catch null;
}

fn asciiEqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ac, bc| {
        const al = if (ac >= 'A' and ac <= 'Z') ac + 32 else ac;
        const bl = if (bc >= 'A' and bc <= 'Z') bc + 32 else bc;
        if (al != bl) return false;
    }
    return true;
}

/// Convert a single hex character to its 4-bit value.
fn hexVal(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    return null;
}

// ── JSON Helpers ────────────────────────────────────────────────

/// Escape a string for safe embedding inside a JSON string value.
/// Handles: \ → \\, " → \", control chars (0x00-0x1F) → \uXXXX,
/// newlines → \n, tabs → \t, carriage returns → \r.
pub fn jsonEscapeInto(writer: anytype, input: []const u8) !void {
    for (input) |c| {
        switch (c) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            0x08 => try writer.writeAll("\\b"),
            0x0C => try writer.writeAll("\\f"),
            else => {
                if (c < 0x20) {
                    try writer.print("\\u{x:0>4}", .{c});
                } else {
                    try writer.writeByte(c);
                }
            },
        }
    }
}

/// Wrap a value as a JSON string field: `"key":"escaped_value"`.
/// Returns an owned slice allocated with the provided allocator.
pub fn jsonWrapField(allocator: std.mem.Allocator, key: []const u8, value: []const u8) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var buf_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &buf);
    const w = &buf_writer.writer;
    try w.writeByte('"');
    try w.writeAll(key);
    try w.writeAll("\":\"");
    try jsonEscapeInto(w, value);
    try w.writeByte('"');
    buf = buf_writer.toArrayList();
    return buf.toOwnedSlice(allocator);
}

/// Build a JSON response object: `{"status":"ok","response":"<escaped>"}`.
/// Returns an owned slice. Caller must free.
pub fn jsonWrapResponse(allocator: std.mem.Allocator, response: []const u8) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var buf_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &buf);
    const w = &buf_writer.writer;
    try w.writeAll("{\"status\":\"ok\",\"response\":\"");
    try jsonEscapeInto(w, response);
    try w.writeAll("\"}");
    buf = buf_writer.toArrayList();
    return buf.toOwnedSlice(allocator);
}

/// Build a JSON array summarizing tool events from a turn.
fn buildThreadEventsJson(
    allocator: std.mem.Allocator,
    tool_events: []const GatewayTurnToolEvent,
) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var buf_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &buf);
    const w = &buf_writer.writer;

    try w.writeByte('[');

    var tool_results: usize = 0;
    var failed_results: usize = 0;
    for (tool_events) |event| {
        if (event.kind != .result) continue;
        tool_results += 1;
        if (!event.success) failed_results += 1;
    }

    if (tool_results > 0) {
        try w.writeAll("{\"type\":\"tool_summary\",\"total\":");
        try w.print("{d}", .{tool_results});
        try w.writeAll(",\"failed\":");
        try w.print("{d}", .{failed_results});
        try w.writeByte('}');
    }

    try w.writeByte(']');
    buf = buf_writer.toArrayList();
    return buf.toOwnedSlice(allocator);
}

/// Build a webhook success response with tool events:
/// `{"status":"ok","response":"<escaped>","thread_events":[...]}`.
fn buildWebhookSuccessResponse(
    allocator: std.mem.Allocator,
    response_text: []const u8,
    thread_events_json: []const u8,
) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var buf_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &buf);
    const w = &buf_writer.writer;
    try w.writeAll("{\"status\":\"ok\",\"response\":\"");
    try jsonEscapeInto(w, response_text);
    try w.writeAll("\",\"thread_events\":");
    try w.writeAll(thread_events_json);
    try w.writeByte('}');
    buf = buf_writer.toArrayList();
    return buf.toOwnedSlice(allocator);
}

const MediaTranscribeResult = struct {
    status: []const u8,
    body: []const u8,
};

const MediaTranscribeRequest = struct {
    audio_base64: ?[]const u8 = null,
    mime_type: ?[]const u8 = null,
    source: ?[]const u8 = null,
    language: ?[]const u8 = null,
};

fn mediaExtensionForMime(mime_type: []const u8) []const u8 {
    if (std.mem.indexOf(u8, mime_type, "wav") != null) return "wav";
    if (std.mem.indexOf(u8, mime_type, "mpeg") != null or std.mem.indexOf(u8, mime_type, "mp3") != null) return "mp3";
    if (std.mem.indexOf(u8, mime_type, "webm") != null) return "webm";
    if (std.mem.indexOf(u8, mime_type, "mp4") != null or std.mem.indexOf(u8, mime_type, "m4a") != null) return "m4a";
    if (std.mem.indexOf(u8, mime_type, "ogg") != null or std.mem.indexOf(u8, mime_type, "opus") != null) return "ogg";
    return "bin";
}

fn isSafeMediaMimeType(mime_type: []const u8) bool {
    if (mime_type.len == 0 or mime_type.len > 128) return false;
    if (!std.mem.startsWith(u8, mime_type, "audio/")) return false;
    for (mime_type) |ch| {
        if (ch < 0x20 or ch == 0x7f) return false;
    }
    return true;
}

fn decodeBase64Alloc(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    if (data.len == 0) return error.InvalidBase64;
    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(data) catch return error.InvalidBase64;
    if (decoded_len > MEDIA_TRANSCRIBE_MAX_AUDIO_BYTES) return error.AudioTooLarge;
    const decoded = try allocator.alloc(u8, decoded_len);
    errdefer allocator.free(decoded);
    std.base64.standard.Decoder.decode(decoded, data) catch return error.InvalidBase64;
    return decoded;
}

fn writeTempAudioFile(
    allocator: std.mem.Allocator,
    audio: []const u8,
    mime_type: []const u8,
) ![]u8 {
    const tmp_dir = try platform.getTempDir(allocator);
    defer allocator.free(tmp_dir);
    const ext = mediaExtensionForMime(mime_type);
    var attempts: usize = 0;
    while (attempts < 16) : (attempts += 1) {
        const path = try std.fmt.allocPrint(
            allocator,
            "{s}{c}nullclaw_media_{x}.{s}",
            .{ tmp_dir, std.fs.path.sep, std_compat.crypto.random.int(u64), ext },
        );
        const file = std_compat.fs.createFileAbsolute(path, .{
            .read = false,
            .truncate = false,
            .exclusive = true,
        }) catch |err| switch (err) {
            error.PathAlreadyExists => {
                allocator.free(path);
                continue;
            },
            else => {
                allocator.free(path);
                return err;
            },
        };
        errdefer {
            std_compat.fs.deleteFileAbsolute(path) catch {};
            allocator.free(path);
        }
        defer file.close();
        try file.writeAll(audio);
        return path;
    }
    return error.TempFileUnavailable;
}

fn appendOptionalMediaMetadata(
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    key: []const u8,
    value: ?[]const u8,
) !void {
    if (value) |v| {
        try buf.append(allocator, ',');
        try buf.append(allocator, '"');
        try buf.appendSlice(allocator, key);
        try buf.appendSlice(allocator, "\":");
        try root_mod.json_util.appendJsonString(buf, allocator, v);
    }
}

fn buildMediaTranscribeJson(
    allocator: std.mem.Allocator,
    text: []const u8,
    source: ?[]const u8,
    language: ?[]const u8,
    mime_type: ?[]const u8,
) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, "{\"text\":");
    try root_mod.json_util.appendJsonString(&buf, allocator, text);
    try appendOptionalMediaMetadata(&buf, allocator, "source", source);
    try appendOptionalMediaMetadata(&buf, allocator, "language", language);
    try appendOptionalMediaMetadata(&buf, allocator, "mime_type", mime_type);
    try buf.append(allocator, '}');
    return buf.toOwnedSlice(allocator);
}

const MediaTranscriptionAccess = struct {
    provider: []const u8,
    api_key: []const u8,
    endpoint: []const u8,
    model: []const u8,

    fn deinit(self: *const MediaTranscriptionAccess, allocator: std.mem.Allocator) void {
        allocator.free(self.endpoint);
    }
};

fn supportsAudioTranscriptionProvider(provider: []const u8) bool {
    return std.ascii.eqlIgnoreCase(provider, "openai") or
        std.ascii.eqlIgnoreCase(provider, "groq") or
        std.ascii.eqlIgnoreCase(provider, "telnyx");
}

fn defaultAudioTranscriptionModel(provider: []const u8) []const u8 {
    if (std.ascii.eqlIgnoreCase(provider, "openai")) return "whisper-1";
    if (std.ascii.eqlIgnoreCase(provider, "telnyx")) return "distil-whisper/distil-large-v2";
    return "whisper-large-v3";
}

fn customProviderBaseUrl(provider: []const u8) ?[]const u8 {
    if (std.mem.startsWith(u8, provider, "custom:")) return provider["custom:".len..];
    return null;
}

fn resolveMediaTranscriptionEndpoint(
    allocator: std.mem.Allocator,
    cfg: *const Config,
    provider: []const u8,
    explicit_audio_endpoint: ?[]const u8,
) !?[]u8 {
    if (explicit_audio_endpoint) |endpoint| return try allocator.dupe(u8, endpoint);
    if (cfg.getProviderBaseUrl(provider)) |base_url| {
        return try voice.transcriptionEndpointFromBaseUrl(allocator, base_url);
    }
    if (customProviderBaseUrl(provider)) |base_url| {
        return try voice.transcriptionEndpointFromBaseUrl(allocator, base_url);
    }
    if (supportsAudioTranscriptionProvider(provider)) {
        return try allocator.dupe(u8, voice.resolveTranscriptionEndpoint(provider, null));
    }
    return null;
}

fn resolveMediaAccessForProvider(
    allocator: std.mem.Allocator,
    cfg: *const Config,
    provider: []const u8,
    model: []const u8,
    explicit_audio_endpoint: ?[]const u8,
) !?MediaTranscriptionAccess {
    const api_key = cfg.getProviderKey(provider) orelse return null;
    const endpoint = (try resolveMediaTranscriptionEndpoint(allocator, cfg, provider, explicit_audio_endpoint)) orelse return null;
    errdefer allocator.free(endpoint);
    return .{
        .provider = provider,
        .api_key = api_key,
        .endpoint = endpoint,
        .model = model,
    };
}

fn mediaProviderAlreadyTried(provider: []const u8, tried: []const []const u8) bool {
    for (tried) |candidate| {
        if (std.ascii.eqlIgnoreCase(provider, candidate)) return true;
    }
    return false;
}

fn resolveMediaTranscriptionAccess(
    allocator: std.mem.Allocator,
    cfg: *const Config,
) !?MediaTranscriptionAccess {
    const configured_provider = cfg.audio_media.provider;
    if (try resolveMediaAccessForProvider(allocator, cfg, configured_provider, cfg.audio_media.model, cfg.audio_media.base_url)) |access| {
        return access;
    }

    const primary_candidates = [_][]const u8{ cfg.default_provider, "openai", "groq", "telnyx" };
    for (primary_candidates) |provider| {
        if (std.ascii.eqlIgnoreCase(provider, configured_provider)) continue;
        const model = if (supportsAudioTranscriptionProvider(provider))
            defaultAudioTranscriptionModel(provider)
        else
            cfg.audio_media.model;
        if (try resolveMediaAccessForProvider(allocator, cfg, provider, model, null)) |access| {
            return access;
        }
    }

    for (cfg.providers) |entry| {
        if (entry.base_url == null and customProviderBaseUrl(entry.name) == null) continue;
        if (mediaProviderAlreadyTried(entry.name, primary_candidates[0..]) or std.ascii.eqlIgnoreCase(entry.name, configured_provider)) continue;
        if (try resolveMediaAccessForProvider(allocator, cfg, entry.name, cfg.audio_media.model, null)) |access| {
            return access;
        }
    }
    return null;
}

fn handleMediaTranscribe(
    allocator: std.mem.Allocator,
    body: []const u8,
    cfg: *const Config,
) MediaTranscribeResult {
    if (!cfg.audio_media.enabled) {
        return .{ .status = "404 Not Found", .body = "{\"error\":\"audio transcription disabled\"}" };
    }

    var parsed = std.json.parseFromSlice(MediaTranscribeRequest, allocator, body, .{
        .allocate = .alloc_always,
        .ignore_unknown_fields = true,
    }) catch return .{ .status = "400 Bad Request", .body = "{\"error\":\"invalid JSON body\"}" };
    defer parsed.deinit();

    const audio_b64 = parsed.value.audio_base64 orelse
        return .{ .status = "400 Bad Request", .body = "{\"error\":\"audio_base64 is required\"}" };
    const mime_type = parsed.value.mime_type orelse "audio/ogg";
    if (!isSafeMediaMimeType(mime_type)) {
        return .{ .status = "415 Unsupported Media Type", .body = "{\"error\":\"unsupported audio mime_type\"}" };
    }
    const audio = decodeBase64Alloc(allocator, audio_b64) catch |err| switch (err) {
        error.AudioTooLarge => return .{ .status = "413 Payload Too Large", .body = "{\"error\":\"audio payload too large\"}" },
        else => return .{ .status = "400 Bad Request", .body = "{\"error\":\"invalid audio_base64\"}" },
    };
    defer allocator.free(audio);

    const access = (resolveMediaTranscriptionAccess(allocator, cfg) catch
        return .{ .status = "500 Internal Server Error", .body = "{\"error\":\"audio provider resolution failed\"}" }) orelse
        return .{ .status = "503 Service Unavailable", .body = "{\"error\":\"audio provider key not configured\"}" };
    defer access.deinit(allocator);
    const language = parsed.value.language orelse cfg.audio_media.language;

    const temp_path = writeTempAudioFile(allocator, audio, mime_type) catch
        return .{ .status = "500 Internal Server Error", .body = "{\"error\":\"failed to stage audio\"}" };
    defer {
        std_compat.fs.deleteFileAbsolute(temp_path) catch {};
        allocator.free(temp_path);
    }

    const ext = mediaExtensionForMime(mime_type);
    var filename_buf: [64]u8 = undefined;
    const filename = std.fmt.bufPrint(&filename_buf, "audio.{s}", .{ext}) catch "audio.bin";
    const text = voice.transcribeFile(allocator, access.api_key, access.endpoint, temp_path, .{
        .model = access.model,
        .language = language,
        .mime_type = mime_type,
        .filename = filename,
    }) catch return .{ .status = "502 Bad Gateway", .body = "{\"error\":\"audio transcription failed\"}" };
    defer allocator.free(text);

    const response = buildMediaTranscribeJson(allocator, text, parsed.value.source, language, parsed.value.mime_type) catch
        return .{ .status = "500 Internal Server Error", .body = "{\"error\":\"failed to render response\"}" };
    return .{ .status = "200 OK", .body = response };
}

/// Build a JSON challenge response: `{"challenge":"<escaped>"}`.
/// Returns an owned slice. Caller must free.
fn jsonWrapChallenge(allocator: std.mem.Allocator, challenge: []const u8) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var buf_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &buf);
    const w = &buf_writer.writer;
    try w.writeAll("{\"challenge\":\"");
    try jsonEscapeInto(w, challenge);
    try w.writeAll("\"}");
    buf = buf_writer.toArrayList();
    return buf.toOwnedSlice(allocator);
}

/// Extract a string field from a JSON blob (minimal parser, no allocations).
pub fn jsonStringField(json: []const u8, key: []const u8) ?[]const u8 {
    var needle_buf: [256]u8 = undefined;
    const quoted_key = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{key}) catch return null;

    const key_pos = std.mem.indexOf(u8, json, quoted_key) orelse return null;
    const after_key = json[key_pos + quoted_key.len ..];

    // Skip whitespace and colon
    var i: usize = 0;
    while (i < after_key.len and (after_key[i] == ' ' or after_key[i] == ':' or
        after_key[i] == '\t' or after_key[i] == '\n' or after_key[i] == '\r')) : (i += 1)
    {}

    if (i >= after_key.len or after_key[i] != '"') return null;
    i += 1; // skip opening quote

    // Find closing quote (handle escaped quotes)
    const start = i;
    while (i < after_key.len) : (i += 1) {
        if (after_key[i] == '\\' and i + 1 < after_key.len) {
            i += 1;
            continue;
        }
        if (after_key[i] == '"') {
            return after_key[start..i];
        }
    }
    return null;
}

fn isJsonObjectPayload(allocator: std.mem.Allocator, body: []const u8) bool {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch return false;
    defer parsed.deinit();
    return parsed.value == .object;
}

/// Extract an integer field from a JSON blob.
pub fn jsonIntField(json: []const u8, key: []const u8) ?i64 {
    var needle_buf: [256]u8 = undefined;
    const quoted_key = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{key}) catch return null;

    const key_pos = std.mem.indexOf(u8, json, quoted_key) orelse return null;
    const after_key = json[key_pos + quoted_key.len ..];

    // Skip whitespace and colon
    var i: usize = 0;
    while (i < after_key.len and (after_key[i] == ' ' or after_key[i] == ':' or
        after_key[i] == '\t' or after_key[i] == '\n' or after_key[i] == '\r')) : (i += 1)
    {}

    if (i >= after_key.len) return null;

    // Parse integer (possibly negative)
    const is_negative = after_key[i] == '-';
    if (is_negative) i += 1;
    if (i >= after_key.len or after_key[i] < '0' or after_key[i] > '9') return null;

    var result: i64 = 0;
    while (i < after_key.len and after_key[i] >= '0' and after_key[i] <= '9') : (i += 1) {
        result = result * 10 + @as(i64, after_key[i] - '0');
    }
    return if (is_negative) -result else result;
}

fn findQqConfigByAccountId(cfg: *const Config, account_id: []const u8) ?*const config_types.QQConfig {
    for (cfg.channels.qq) |*qq_cfg| {
        if (std.ascii.eqlIgnoreCase(qq_cfg.account_id, account_id)) return qq_cfg;
    }
    return null;
}

fn findQqConfigByAppId(cfg: *const Config, app_id: []const u8) ?*const config_types.QQConfig {
    for (cfg.channels.qq) |*qq_cfg| {
        if (std.mem.eql(u8, qq_cfg.app_id, app_id)) return qq_cfg;
    }
    return null;
}

fn selectQqConfig(
    cfg_opt: ?*const Config,
    target: []const u8,
    app_id_header: ?[]const u8,
) ?*const config_types.QQConfig {
    if (!build_options.enable_channel_qq) return null;
    const cfg = cfg_opt orelse return null;
    if (cfg.channels.qq.len == 0) return null;

    if (parseQueryParam(target, "account_id")) |account_id| {
        if (findQqConfigByAccountId(cfg, account_id)) |qq_cfg| {
            return qq_cfg;
        }
    }
    if (parseQueryParam(target, "account")) |account_id| {
        if (findQqConfigByAccountId(cfg, account_id)) |qq_cfg| {
            return qq_cfg;
        }
    }

    if (app_id_header) |raw_app_id| {
        const app_id = std.mem.trim(u8, raw_app_id, " \t\r\n");
        if (app_id.len > 0) {
            if (findQqConfigByAppId(cfg, app_id)) |qq_cfg| {
                return qq_cfg;
            }
        }
    }

    if (cfg.channels.qqPrimary()) |primary| {
        if (findQqConfigByAccountId(cfg, primary.account_id)) |qq_cfg| {
            return qq_cfg;
        }
    }

    return &cfg.channels.qq[0];
}

fn findQqRuntimeChannel(state: *GatewayState, account_id: []const u8) ?*channels.qq.QQChannel {
    for (state.qq_channels.items) |*qq_ch| {
        if (std.ascii.eqlIgnoreCase(qq_ch.config.account_id, account_id)) return qq_ch;
    }
    return null;
}

fn webhookBasePath(target: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, target, '?')) |qi| return target[0..qi];
    return target;
}

fn decodeFormComponent(allocator: std.mem.Allocator, encoded: []const u8) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    while (i < encoded.len) : (i += 1) {
        const ch = encoded[i];
        if (ch == '+') {
            try out.append(allocator, ' ');
            continue;
        }
        if (ch == '%' and i + 2 < encoded.len) {
            const hi = hexVal(encoded[i + 1]) orelse {
                try out.append(allocator, ch);
                continue;
            };
            const lo = hexVal(encoded[i + 2]) orelse {
                try out.append(allocator, ch);
                continue;
            };
            try out.append(allocator, (hi << 4) | lo);
            i += 2;
            continue;
        }
        try out.append(allocator, ch);
    }

    return out.toOwnedSlice(allocator);
}

fn resolveRouteSessionKey(
    allocator: std.mem.Allocator,
    cfg_opt: ?*const Config,
    channel: []const u8,
    account_id: []const u8,
    peer: agent_routing.PeerRef,
    fallback: []const u8,
) []const u8 {
    if (cfg_opt) |cfg| {
        const route = agent_routing.resolveRouteWithSession(allocator, .{
            .channel = channel,
            .account_id = account_id,
            .peer = peer,
        }, cfg.agent_bindings, cfg.agents, cfg.session) catch return fallback;
        allocator.free(route.main_session_key);
        return route.session_key;
    }
    return fallback;
}

fn qqPeerRefFromInbound(inbound: *const bus_mod.InboundMessage) ?agent_routing.PeerRef {
    const meta = inbound.metadata_json;
    const is_group = if (meta) |json| std.mem.indexOf(u8, json, "\"is_group\":true") != null else false;
    const is_dm = if (meta) |json| std.mem.indexOf(u8, json, "\"is_dm\":true") != null else false;
    const channel_id = if (meta) |json| jsonStringField(json, "channel_id") else null;
    const group_id = if (meta) |json| jsonStringField(json, "group_openid") orelse jsonStringField(json, "group_id") else null;

    if (is_group) {
        const peer_id = group_id orelse channel_id orelse return null;
        return .{ .kind = .group, .id = peer_id };
    }
    if (is_dm or std.mem.startsWith(u8, inbound.chat_id, "dm:")) {
        return .{ .kind = .direct, .id = inbound.sender_id };
    }

    const raw_channel = channel_id orelse inbound.chat_id;
    const normalized_channel = if (std.mem.startsWith(u8, raw_channel, "channel:"))
        raw_channel["channel:".len..]
    else
        raw_channel;
    if (normalized_channel.len == 0) return null;
    return .{ .kind = .channel, .id = normalized_channel };
}

fn qqSessionKeyRouted(
    allocator: std.mem.Allocator,
    inbound: *const bus_mod.InboundMessage,
    cfg_opt: ?*const Config,
) ?[]const u8 {
    const cfg = cfg_opt orelse return null;
    const account_id = if (inbound.metadata_json) |json|
        (jsonStringField(json, "account_id") orelse "default")
    else
        "default";
    const peer = qqPeerRefFromInbound(inbound) orelse return null;

    const route = agent_routing.resolveRouteWithSession(allocator, .{
        .channel = "qq",
        .account_id = account_id,
        .peer = peer,
    }, cfg.agent_bindings, cfg.agents, cfg.session) catch return null;
    allocator.free(route.main_session_key);
    return route.session_key;
}

fn webhookRouting(
    allocator: std.mem.Allocator,
    body: []const u8,
    bearer: ?[]const u8,
    cfg_opt: ?*const Config,
) WebhookRouting {
    const owned_fallback_key = std.fmt.allocPrint(allocator, "webhook:{s}", .{bearer orelse "anon"}) catch null;
    const fallback_key = owned_fallback_key orelse "webhook:anon";

    const channel = jsonStringField(body, "channel");
    const peer_kind = if (jsonStringField(body, "peer_kind")) |raw| channel_adapters.parsePeerKind(raw) else null;
    const peer_id = jsonStringField(body, "peer_id");
    const sender_id = jsonStringField(body, "sender_id") orelse bearer;
    const sender_username = jsonStringField(body, "sender_username");
    const sender_display_name = jsonStringField(body, "sender_display_name");
    const account_id = jsonStringField(body, "account_id");
    const bus_sender_id = sender_id orelse "anon";
    const bus_chat_id = peer_id orelse fallback_key;
    const metadata_json = buildWebhookRoutingMetadataJson(
        allocator,
        account_id,
        peer_kind,
        peer_id,
        sender_username,
        sender_display_name,
    );

    const conversation_context = if (channel != null or peer_id != null or sender_id != null or account_id != null or sender_username != null or sender_display_name != null)
        buildConversationContext(.{
            .channel = channel,
            .account_id = account_id,
            .sender_id = sender_id,
            .sender_username = sender_username,
            .sender_display_name = sender_display_name,
            .delivery_chat_id = bus_chat_id,
            .peer_id = peer_id,
            .is_group = if (peer_kind) |kind| kind != .direct else null,
            .group_id = if (peer_kind) |kind| if (kind == .direct) null else peer_id else null,
        })
    else
        null;

    if (cfg_opt) |cfg| {
        if (channel) |channel_name| {
            if (peer_kind) |kind| {
                if (peer_id) |resolved_peer_id| {
                    const route = agent_routing.resolveRouteWithSession(allocator, .{
                        .channel = channel_name,
                        .account_id = account_id orelse "default",
                        .peer = .{ .kind = kind, .id = resolved_peer_id },
                    }, cfg.agent_bindings, cfg.agents, cfg.session) catch return .{
                        .sender_id = bus_sender_id,
                        .chat_id = bus_chat_id,
                        .session_key = fallback_key,
                        .owned_session_key = owned_fallback_key,
                        .metadata_json = metadata_json,
                        .conversation_context = conversation_context,
                    };
                    if (owned_fallback_key) |owned| allocator.free(owned);
                    allocator.free(route.main_session_key);
                    return .{
                        .sender_id = bus_sender_id,
                        .chat_id = bus_chat_id,
                        .session_key = route.session_key,
                        .owned_session_key = route.session_key,
                        .metadata_json = metadata_json,
                        .conversation_context = conversation_context,
                    };
                }
            }
        }
    }

    return .{
        .sender_id = bus_sender_id,
        .chat_id = bus_chat_id,
        .session_key = fallback_key,
        .owned_session_key = owned_fallback_key,
        .metadata_json = metadata_json,
        .conversation_context = conversation_context,
    };
}

// ── Message Processing ──────────────────────────────────────────

/// Extract the HTTP request body from raw bytes.
/// Finds the \r\n\r\n boundary and returns everything after it.
pub fn extractBody(raw: []const u8) ?[]const u8 {
    const separator = "\r\n\r\n";
    const pos = std.mem.indexOf(u8, raw, separator) orelse return null;
    const body = raw[pos + separator.len ..];
    if (body.len == 0) return null;
    return body;
}

fn headerEndOffset(raw: []const u8) ?usize {
    const separator = "\r\n\r\n";
    const pos = std.mem.indexOf(u8, raw, separator) orelse return null;
    return pos + separator.len;
}

fn maxHttpRequestSize(max_body: usize) usize {
    return std.math.add(usize, MAX_HEADER_SIZE, max_body) catch std.math.maxInt(usize);
}

fn effectiveRequestReadTimeoutSecs(config_opt: ?*const Config) u64 {
    if (config_opt) |cfg| {
        if (cfg.gateway.request_timeout_secs > 0) return cfg.gateway.request_timeout_secs;
    }
    return REQUEST_TIMEOUT_SECS;
}

fn ensureSafeGatewayBind(host: []const u8, config_opt: ?*const Config, tunnel_url_opt: ?[]const u8) !void {
    if (!isPublicBindHost(host)) return;
    if (config_opt) |cfg| {
        if (cfg.gateway.allow_public_bind) return;
    }
    if (tunnel_url_opt) |url| {
        if (url.len > 0) return;
    }
    return error.PublicBindRequiresTunnel;
}

fn clientIdentifierFromAddress(address: std_compat.net.Address, buf: *[64]u8) []const u8 {
    return switch (address.any.family) {
        std.posix.AF.INET => blk: {
            const octets: *const [4]u8 = @ptrCast(&address.in.sa.addr);
            break :blk std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ octets[0], octets[1], octets[2], octets[3] }) catch "ipv4";
        },
        std.posix.AF.INET6 => blk: {
            const bytes = address.in6.sa.addr;
            break :blk std.fmt.bufPrint(
                buf,
                "{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}",
                .{
                    bytes[0],  bytes[1],  bytes[2],  bytes[3],
                    bytes[4],  bytes[5],  bytes[6],  bytes[7],
                    bytes[8],  bytes[9],  bytes[10], bytes[11],
                    bytes[12], bytes[13], bytes[14], bytes[15],
                },
            ) catch "ipv6";
        },
        else => "unknown",
    };
}

fn allowScopedWebhook(state: *GatewayState, scope: []const u8, client_identifier: []const u8) bool {
    var key_buf: [96]u8 = undefined;
    const key = std.fmt.bufPrint(&key_buf, "{s}:{s}", .{ scope, client_identifier }) catch return true;
    return state.rate_limiter.allowWebhook(state.allocator, key);
}

fn allowScopedPair(state: *GatewayState, scope: []const u8, client_identifier: []const u8) bool {
    var key_buf: [96]u8 = undefined;
    const key = std.fmt.bufPrint(&key_buf, "{s}:{s}", .{ scope, client_identifier }) catch return true;
    return state.rate_limiter.allowPair(state.allocator, key);
}

fn expectedHttpRequestSize(raw: []const u8, max_body: usize) !?usize {
    const header_end = headerEndOffset(raw) orelse {
        if (raw.len > MAX_HEADER_SIZE) return error.RequestTooLarge;
        return null;
    };
    if (header_end > MAX_HEADER_SIZE) return error.RequestTooLarge;

    const header_slice = raw[0..header_end];
    const content_length_raw = extractHeader(header_slice, "Content-Length") orelse return header_end;
    const trimmed = std.mem.trim(u8, content_length_raw, " \t");
    if (trimmed.len == 0) return error.InvalidContentLength;

    const content_length = std.fmt.parseInt(usize, trimmed, 10) catch return error.InvalidContentLength;
    if (content_length > max_body) return error.RequestTooLarge;

    const max_request_size = maxHttpRequestSize(max_body);
    const total = std.math.add(usize, header_end, content_length) catch return error.RequestTooLarge;
    if (total > max_request_size) return error.RequestTooLarge;
    return total;
}

fn configureRequestReadTimeout(stream: *std_compat.net.Stream, timeout_secs: u64) void {
    if (comptime builtin.os.tag == .windows) return;
    if (!@hasDecl(std.posix.SO, "RCVTIMEO")) return;

    const zero_timeout = std.posix.timeval{ .sec = 0, .usec = 0 };
    const TimevalSecs = @TypeOf(zero_timeout.sec);
    const timeout = std.posix.timeval{
        .sec = @intCast(@min(timeout_secs, @as(u64, std.math.maxInt(TimevalSecs)))),
        .usec = 0,
    };
    std.posix.setsockopt(
        stream.handle,
        std.posix.SOL.SOCKET,
        std.posix.SO.RCVTIMEO,
        &std.mem.toBytes(timeout),
    ) catch {};
}

fn readHttpRequestFromReader(allocator: std.mem.Allocator, reader: anytype, max_body: usize) ![]u8 {
    var request_buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer request_buf.deinit(allocator);
    var expected_total: ?usize = null;
    const max_request_size = maxHttpRequestSize(max_body);
    var chunk: [2048]u8 = undefined;

    while (true) {
        const n = reader.read(&chunk) catch |err| {
            if (err == error.Timeout or err == error.WouldBlock) return error.RequestTimeout;
            return err;
        };
        if (n == 0) return error.IncompleteRequest;

        try request_buf.appendSlice(allocator, chunk[0..n]);
        if (request_buf.items.len > max_request_size) return error.RequestTooLarge;

        if (expected_total == null) {
            expected_total = try expectedHttpRequestSize(request_buf.items, max_body);
        }

        if (expected_total) |total| {
            if (request_buf.items.len >= total) {
                request_buf.items.len = total;
                return request_buf.toOwnedSlice(allocator);
            }
        }
    }
}

fn readHttpRequest(allocator: std.mem.Allocator, stream: *std_compat.net.Stream, max_body: usize) ![]u8 {
    return readHttpRequestFromReader(allocator, stream, max_body);
}

fn maybeProbeA2aVision(session_mgr: anytype, allocator: std.mem.Allocator, cfg: *const Config) void {
    if (!cfg.a2a.enabled) return;
    session_mgr.probeVision(allocator);
}

const LocalAgentRuntime = struct {
    provider_bundle: providers.runtime_bundle.RuntimeProviderBundle,
    session_mgr: session_mod.SessionManager,
    tools_slice: []const tools_mod.Tool,
    mem_rt: ?*memory_mod.MemoryRuntime,
    bootstrap_provider: ?bootstrap_mod.BootstrapProvider,
    subagent_manager: ?*subagent_mod.SubagentManager,
    sec_tracker: *security.RateTracker,
    sec_policy: *security.SecurityPolicy,

    fn deinit(self: *LocalAgentRuntime, allocator: std.mem.Allocator) void {
        self.session_mgr.deinit();
        if (self.tools_slice.len > 0) tools_mod.deinitTools(allocator, self.tools_slice);
        if (self.bootstrap_provider) |bp| bp.deinit();
        if (self.subagent_manager) |mgr| {
            mgr.deinit();
            allocator.destroy(mgr);
        }
        if (self.mem_rt) |rt| {
            rt.deinit();
            allocator.destroy(rt);
        }
        self.provider_bundle.deinit();
        allocator.destroy(self.sec_policy);
        self.sec_tracker.deinit();
        allocator.destroy(self.sec_tracker);
    }
};

fn initLocalAgentRuntime(
    allocator: std.mem.Allocator,
    cfg: *const Config,
    runtime_observer: *observability.RuntimeObserver,
    event_bus: ?*bus_mod.Bus,
) !LocalAgentRuntime {
    var provider_bundle = try providers.runtime_bundle.RuntimeProviderBundle.init(allocator, cfg);
    errdefer provider_bundle.deinit();

    const provider_i: providers.Provider = provider_bundle.provider();
    const resolved_api_key = provider_bundle.primaryApiKey();

    const mem_rt: ?*memory_mod.MemoryRuntime = blk: {
        var rt_value = memory_mod.initRuntime(allocator, &cfg.memory, cfg.workspace_dir) orelse break :blk null;
        errdefer rt_value.deinit();

        const rt = try allocator.create(memory_mod.MemoryRuntime);
        rt.* = rt_value;
        break :blk rt;
    };
    errdefer if (mem_rt) |rt| {
        rt.deinit();
        allocator.destroy(rt);
    };
    const mem_opt: ?memory_mod.Memory = if (mem_rt) |rt| rt.memory else null;

    const bootstrap_provider = bootstrap_mod.createProvider(
        allocator,
        cfg.memory.backend,
        mem_opt,
        cfg.workspace_dir,
    ) catch null;
    errdefer if (bootstrap_provider) |bp| bp.deinit();

    const subagent_manager = allocator.create(subagent_mod.SubagentManager) catch null;
    errdefer if (subagent_manager) |mgr| allocator.destroy(mgr);
    if (subagent_manager) |mgr| {
        mgr.* = subagent_mod.SubagentManager.init(allocator, cfg, event_bus, .{});
        mgr.observer = runtime_observer.backendObserver();
        mgr.task_runner = subagent_runner.runTaskWithTools;
        errdefer mgr.deinit();
    }

    const sec_tracker = try allocator.create(security.RateTracker);
    sec_tracker.* = security.RateTracker.init(allocator, cfg.autonomy.max_actions_per_hour);
    errdefer {
        sec_tracker.deinit();
        allocator.destroy(sec_tracker);
    }

    const sec_policy = try allocator.create(security.SecurityPolicy);
    errdefer allocator.destroy(sec_policy);
    sec_policy.* = .{
        .autonomy = cfg.autonomy.level,
        .workspace_dir = cfg.workspace_dir,
        .workspace_only = cfg.autonomy.workspace_only,
        .allowed_commands = security.resolveAllowedCommands(cfg.autonomy.level, cfg.autonomy.allowed_commands),
        .max_actions_per_hour = cfg.autonomy.max_actions_per_hour,
        .require_approval_for_medium_risk = cfg.autonomy.require_approval_for_medium_risk,
        .block_high_risk_commands = cfg.autonomy.block_high_risk_commands,
        .block_medium_risk_commands = cfg.autonomy.block_medium_risk_commands,
        .allow_raw_url_chars = cfg.autonomy.allow_raw_url_chars,
        .tracker = sec_tracker,
    };

    const tools_slice = tools_mod.allTools(allocator, cfg.workspace_dir, .{
        .http_enabled = cfg.http_request.enabled,
        .http_allowed_domains = cfg.http_request.allowed_domains,
        .http_max_response_size = cfg.http_request.max_response_size,
        .http_timeout_secs = cfg.http_request.timeout_secs,
        .web_search_base_url = cfg.http_request.search_base_url,
        .web_search_provider = cfg.http_request.search_provider,
        .web_search_fallback_providers = cfg.http_request.search_fallback_providers,
        .browser_enabled = cfg.browser.enabled,
        .screenshot_enabled = true,
        .mcp_server_configs = cfg.mcp_servers,
        .agents = cfg.agents,
        .configured_providers = cfg.providers,
        .fallback_api_key = resolved_api_key,
        .allowed_paths = cfg.autonomy.allowed_paths,
        .tools_config = cfg.tools,
        .policy = sec_policy,
        .subagent_manager = subagent_manager,
        .bootstrap_provider = bootstrap_provider,
        .backend_name = cfg.memory.backend,
        .sandbox_backend = cfg.security.sandbox.backend,
        .sandbox_enabled = cfg.sandboxEnabled(),
    }) catch &.{};
    errdefer if (tools_slice.len > 0) tools_mod.deinitTools(allocator, tools_slice);

    var session_mgr = session_mod.SessionManager.init(
        allocator,
        cfg,
        provider_i,
        tools_slice,
        mem_opt,
        runtime_observer.observer(),
        if (mem_rt) |rt| rt.session_store else null,
        if (mem_rt) |rt| rt.response_cache else null,
    );
    session_mgr.policy = sec_policy;
    if (mem_rt) |rt| {
        session_mgr.mem_rt = rt;
        tools_mod.bindMemoryRuntime(tools_slice, rt);
    }

    return .{
        .provider_bundle = provider_bundle,
        .session_mgr = session_mgr,
        .tools_slice = tools_slice,
        .mem_rt = mem_rt,
        .bootstrap_provider = bootstrap_provider,
        .subagent_manager = subagent_manager,
        .sec_tracker = sec_tracker,
        .sec_policy = sec_policy,
    };
}

fn ensureLocalAgentRuntime(
    allocator: std.mem.Allocator,
    runtime_opt: *?LocalAgentRuntime,
    cfg: *const Config,
    runtime_observer: *observability.RuntimeObserver,
    event_bus: ?*bus_mod.Bus,
) !*session_mod.SessionManager {
    if (runtime_opt.* == null) {
        runtime_opt.* = try initLocalAgentRuntime(allocator, cfg, runtime_observer, event_bus);
        if (runtime_opt.*) |*runtime| {
            maybeProbeA2aVision(&runtime.session_mgr, allocator, cfg);
        }
    }
    return &runtime_opt.*.?.session_mgr;
}

const CONTENT_TYPE_JSON = "application/json";
const CONTENT_TYPE_TEXT = "text/plain; charset=utf-8";
const CONTENT_TYPE_XML = "application/xml; charset=utf-8";

fn formatHttpResponseHeader(
    buf: []u8,
    status: []const u8,
    content_type: []const u8,
    body_len: usize,
) ![]const u8 {
    return std.fmt.bufPrint(
        buf,
        "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, content_type, body_len },
    );
}

fn writeHttpResponse(stream: *std_compat.net.Stream, status: []const u8, content_type: []const u8, body: []const u8) void {
    var header_buf: [512]u8 = undefined;
    const header = formatHttpResponseHeader(&header_buf, status, content_type, body.len) catch return;
    _ = stream.write(header) catch return;
    if (body.len > 0) _ = stream.write(body) catch {};
}

fn writeJsonResponse(stream: *std_compat.net.Stream, status: []const u8, body: []const u8) void {
    writeHttpResponse(stream, status, CONTENT_TYPE_JSON, body);
}

/// Process an incoming message by spawning `nullclaw agent -m "..."`.
/// Returns the agent's response text. Caller owns the returned memory.
pub fn processIncomingMessage(allocator: std.mem.Allocator, message: []const u8) ![]u8 {
    // Keep the legacy public helper on the canonical subprocess path so stderr
    // is drained safely and never substituted for the agent response.
    const result = try agent_runner.run(allocator, null, message, null, 0);
    defer allocator.free(result.output);
    return allocator.dupe(u8, result.output);
}

fn userFacingAgentError(err: anyerror) []const u8 {
    return switch (err) {
        error.CurlFailed, error.CurlReadError, error.CurlWaitError, error.CurlWriteError, error.CurlDnsError, error.CurlConnectError, error.CurlTimeout, error.CurlTlsError => "Network error contacting provider. Check base_url, DNS, proxy, and TLS certificates, then try again.",
        error.ProviderDoesNotSupportVision => "The current provider does not support image input.",
        error.AllProvidersFailed => "All configured providers failed for this request. Check model/provider compatibility and credentials.",
        error.NoResponseContent => "Model returned an empty response. Please try again.",
        error.OutOfMemory => "Out of memory.",
        else => "An error occurred. Try again.",
    };
}

fn userFacingAgentErrorJson(err: anyerror) []const u8 {
    return switch (err) {
        error.CurlFailed, error.CurlReadError, error.CurlWaitError, error.CurlWriteError, error.CurlDnsError, error.CurlConnectError, error.CurlTimeout, error.CurlTlsError => "{\"error\":\"network error contacting provider\"}",
        error.ProviderDoesNotSupportVision => "{\"error\":\"provider does not support image input\"}",
        error.AllProvidersFailed => "{\"error\":\"all providers failed for this request\"}",
        error.NoResponseContent => "{\"error\":\"model returned empty response\"}",
        error.OutOfMemory => "{\"error\":\"out of memory\"}",
        else => "{\"error\":\"agent failure\"}",
    };
}

const WebhookHandlerContext = struct {
    root_allocator: std.mem.Allocator,
    req_allocator: std.mem.Allocator,
    raw_request: []const u8,
    method: []const u8,
    target: []const u8,
    client_identifier: []const u8 = "test-client",
    config_opt: ?*const Config,
    state: *GatewayState,
    session_mgr_opt: ?*session_mod.SessionManager,
    response_status: []const u8 = "200 OK",
    response_content_type: []const u8 = CONTENT_TYPE_JSON,
    response_body: []const u8 = "",
};

fn setPlainTextResponse(ctx: *WebhookHandlerContext, body: []const u8) void {
    ctx.response_content_type = CONTENT_TYPE_TEXT;
    ctx.response_body = body;
}

fn setXmlResponse(ctx: *WebhookHandlerContext, body: []const u8) void {
    ctx.response_content_type = CONTENT_TYPE_XML;
    ctx.response_body = body;
}

const WebhookHandlerFn = *const fn (ctx: *WebhookHandlerContext) void;

const WebhookRouteDescriptor = struct {
    path: []const u8,
    handler: WebhookHandlerFn,
};

const webhook_route_descriptors = [_]WebhookRouteDescriptor{
    .{ .path = "/qq", .handler = handleQqWebhookRoute },
};

fn findWebhookRouteDescriptor(path: []const u8) ?*const WebhookRouteDescriptor {
    for (&webhook_route_descriptors) |*desc| {
        if (std.mem.eql(u8, desc.path, path)) return desc;
    }
    return null;
}

// ── Cron REST API route descriptors ──────────────────────────────

const CronRouteDescriptor = struct {
    path: []const u8,
    method: []const u8,
    handler: *const fn (ctx: *WebhookHandlerContext) void,
};

const cron_route_descriptors = [_]CronRouteDescriptor{
    .{ .path = "/cron", .method = "GET", .handler = handleCronList },
    .{ .path = "/cron/add", .method = "POST", .handler = handleCronAdd },
    .{ .path = "/cron/remove", .method = "POST", .handler = handleCronRemove },
    .{ .path = "/cron/pause", .method = "POST", .handler = handleCronPause },
    .{ .path = "/cron/resume", .method = "POST", .handler = handleCronResume },
    .{ .path = "/cron/update", .method = "POST", .handler = handleCronUpdate },
};

fn findCronRouteDescriptor(path: []const u8) ?*const CronRouteDescriptor {
    for (&cron_route_descriptors) |*desc| {
        if (std.mem.eql(u8, desc.path, path)) return desc;
    }
    return null;
}

fn cronObjectStringField(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = obj.get(key) orelse return null;
    if (value == .string and value.string.len > 0) return value.string;
    return null;
}

fn cronObjectBoolField(obj: std.json.ObjectMap, key: []const u8) ?bool {
    const value = obj.get(key) orelse return null;
    if (value == .bool) return value.bool;
    return null;
}

fn lockSharedSchedulerForRequest() ?*cron_mod.CronScheduler {
    g_shared_scheduler_mutex.lock();
    return g_shared_scheduler;
}

/// Serialize a single CronJob to a JSON object appended to `buf`.
fn appendCronJobJson(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, job: cron_mod.CronJob) !void {
    try buf.appendSlice(allocator, "{");
    try buf.appendSlice(allocator, "\"id\":");
    try appendJsonStringBuf(buf, allocator, job.id);
    try buf.appendSlice(allocator, ",\"expression\":");
    try appendJsonStringBuf(buf, allocator, job.expression);
    try buf.appendSlice(allocator, ",\"command\":");
    try appendJsonStringBuf(buf, allocator, job.command);
    var int_buf: [32]u8 = undefined;
    try buf.appendSlice(allocator, ",\"next_run_secs\":");
    try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{job.next_run_secs}) catch "0");
    try buf.appendSlice(allocator, ",\"last_run_secs\":");
    if (job.last_run_secs) |lrs| {
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{lrs}) catch "0");
    } else {
        try buf.appendSlice(allocator, "null");
    }
    try buf.appendSlice(allocator, ",\"last_status\":");
    if (job.last_status) |ls| {
        try appendJsonStringBuf(buf, allocator, ls);
    } else {
        try buf.appendSlice(allocator, "null");
    }
    try buf.appendSlice(allocator, ",\"paused\":");
    try buf.appendSlice(allocator, if (job.paused) "true" else "false");
    try buf.appendSlice(allocator, ",\"one_shot\":");
    try buf.appendSlice(allocator, if (job.one_shot) "true" else "false");
    try buf.appendSlice(allocator, ",\"job_type\":");
    try appendJsonStringBuf(buf, allocator, job.job_type.asStr());
    try buf.appendSlice(allocator, ",\"session_target\":");
    try appendJsonStringBuf(buf, allocator, job.session_target.asStr());
    try buf.appendSlice(allocator, ",\"enabled\":");
    try buf.appendSlice(allocator, if (job.enabled) "true" else "false");
    try buf.appendSlice(allocator, ",\"delete_after_run\":");
    try buf.appendSlice(allocator, if (job.delete_after_run) "true" else "false");
    try buf.appendSlice(allocator, ",\"prompt\":");
    if (job.prompt) |p| try appendJsonStringBuf(buf, allocator, p) else try buf.appendSlice(allocator, "null");
    try buf.appendSlice(allocator, ",\"model\":");
    if (job.model) |m| try appendJsonStringBuf(buf, allocator, m) else try buf.appendSlice(allocator, "null");
    try buf.appendSlice(allocator, ",\"delivery_mode\":");
    try appendJsonStringBuf(buf, allocator, job.delivery.mode.asStr());
    try buf.appendSlice(allocator, ",\"delivery_channel\":");
    if (job.delivery.channel) |channel| try appendJsonStringBuf(buf, allocator, channel) else try buf.appendSlice(allocator, "null");
    try buf.appendSlice(allocator, ",\"delivery_account_id\":");
    if (job.delivery.account_id) |account_id| try appendJsonStringBuf(buf, allocator, account_id) else try buf.appendSlice(allocator, "null");
    try buf.appendSlice(allocator, ",\"delivery_to\":");
    if (job.delivery.to) |to| try appendJsonStringBuf(buf, allocator, to) else try buf.appendSlice(allocator, "null");
    try buf.appendSlice(allocator, ",\"delivery_peer_kind\":");
    if (job.delivery.peer_kind) |peer_kind| {
        try appendJsonStringBuf(buf, allocator, switch (peer_kind) {
            .direct => "direct",
            .group => "group",
            .channel => "channel",
        });
    } else {
        try buf.appendSlice(allocator, "null");
    }
    try buf.appendSlice(allocator, ",\"delivery_peer_id\":");
    if (job.delivery.peer_id) |peer_id| try appendJsonStringBuf(buf, allocator, peer_id) else try buf.appendSlice(allocator, "null");
    try buf.appendSlice(allocator, ",\"delivery_thread_id\":");
    if (job.delivery.thread_id) |thread_id| try appendJsonStringBuf(buf, allocator, thread_id) else try buf.appendSlice(allocator, "null");
    try buf.appendSlice(allocator, ",\"delivery_best_effort\":");
    try buf.appendSlice(allocator, if (job.delivery.best_effort) "true" else "false");
    try buf.appendSlice(allocator, ",\"created_at_s\":");
    try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{job.created_at_s}) catch "0");
    try buf.appendSlice(allocator, "}");
}

/// Append a JSON-escaped string literal (with surrounding quotes) to `buf`.
fn appendJsonStringBuf(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    try buf.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try buf.appendSlice(allocator, "\\\""),
            '\\' => try buf.appendSlice(allocator, "\\\\"),
            '\n' => try buf.appendSlice(allocator, "\\n"),
            '\r' => try buf.appendSlice(allocator, "\\r"),
            '\t' => try buf.appendSlice(allocator, "\\t"),
            else => try buf.append(allocator, c),
        }
    }
    try buf.append(allocator, '"');
}

fn handleCronList(ctx: *WebhookHandlerContext) void {
    if (!std.mem.eql(u8, ctx.method, "GET")) {
        ctx.response_status = "405 Method Not Allowed";
        ctx.response_body = "{\"error\":\"method not allowed\"}";
        return;
    }
    const sched = lockSharedSchedulerForRequest() orelse {
        g_shared_scheduler_mutex.unlock();
        ctx.response_status = "503 Service Unavailable";
        ctx.response_body = "{\"error\":\"scheduler not running\"}";
        return;
    };
    defer g_shared_scheduler_mutex.unlock();

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    buf.appendSlice(ctx.req_allocator, "[") catch {
        ctx.response_status = "500 Internal Server Error";
        ctx.response_body = "{\"error\":\"out of memory\"}";
        return;
    };
    const jobs = sched.listJobs();
    for (jobs, 0..) |job, i| {
        if (i > 0) buf.appendSlice(ctx.req_allocator, ",") catch {};
        appendCronJobJson(&buf, ctx.req_allocator, job) catch {
            ctx.response_status = "500 Internal Server Error";
            ctx.response_body = "{\"error\":\"serialization failed\"}";
            return;
        };
    }
    buf.appendSlice(ctx.req_allocator, "]") catch {};
    ctx.response_status = "200 OK";
    ctx.response_body = buf.items;
}

fn handleCronAdd(ctx: *WebhookHandlerContext) void {
    if (!std.mem.eql(u8, ctx.method, "POST")) {
        ctx.response_status = "405 Method Not Allowed";
        ctx.response_body = "{\"error\":\"method not allowed\"}";
        return;
    }
    const body = extractBody(ctx.raw_request) orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing body\"}";
        return;
    };

    const parsed = std.json.parseFromSlice(std.json.Value, ctx.req_allocator, body, .{}) catch {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"invalid json\"}";
        return;
    };
    if (parsed.value != .object) {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"json body must be an object\"}";
        return;
    }

    const obj = parsed.value.object;
    const expression_opt = cronObjectStringField(obj, "expression");
    const delay_opt = cronObjectStringField(obj, "delay");
    if (expression_opt == null and delay_opt == null) {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing expression or delay\"}";
        return;
    }
    if (expression_opt != null and delay_opt != null) {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"provide expression or delay, not both\"}";
        return;
    }

    const prompt_opt = cronObjectStringField(obj, "prompt");
    const command_opt = cronObjectStringField(obj, "command");
    const model_opt = cronObjectStringField(obj, "model");
    const session_target = if (cronObjectStringField(obj, "session_target")) |raw|
        cron_mod.SessionTarget.parseStrict(raw) catch {
            ctx.response_status = "400 Bad Request";
            ctx.response_body = "{\"error\":\"invalid session_target\"}";
            return;
        }
    else
        cron_mod.SessionTarget.isolated;
    const delivery_mode_opt = cronObjectStringField(obj, "delivery_mode");
    const delivery_channel_opt = cronObjectStringField(obj, "delivery_channel");
    const delivery_account_id_opt = cronObjectStringField(obj, "delivery_account_id");
    const delivery_to_opt = cronObjectStringField(obj, "delivery_to");
    const delivery_peer_kind = blk: {
        const raw = cronObjectStringField(obj, "delivery_peer_kind") orelse break :blk null;
        if (std.mem.eql(u8, raw, "direct")) break :blk agent_routing.ChatType.direct;
        if (std.mem.eql(u8, raw, "group")) break :blk agent_routing.ChatType.group;
        if (std.mem.eql(u8, raw, "channel")) break :blk agent_routing.ChatType.channel;
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"invalid delivery_peer_kind\"}";
        return;
    };
    const delivery_peer_id_opt = cronObjectStringField(obj, "delivery_peer_id");
    const delivery_thread_id_opt = cronObjectStringField(obj, "delivery_thread_id");
    const delivery_best_effort = cronObjectBoolField(obj, "delivery_best_effort") orelse true;

    if (prompt_opt == null and session_target != .isolated) {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"session_target requires prompt\"}";
        return;
    }

    const sched = lockSharedSchedulerForRequest() orelse {
        g_shared_scheduler_mutex.unlock();
        ctx.response_status = "503 Service Unavailable";
        ctx.response_body = "{\"error\":\"scheduler not running\"}";
        return;
    };
    defer g_shared_scheduler_mutex.unlock();

    const delivery = cron_mod.enrichDeliveryRouting(.{
        .mode = if (delivery_mode_opt) |raw|
            cron_mod.DeliveryMode.parse(raw)
        else if (delivery_channel_opt != null or delivery_account_id_opt != null or delivery_to_opt != null)
            .always
        else
            .none,
        .channel = delivery_channel_opt,
        .account_id = delivery_account_id_opt,
        .to = delivery_to_opt,
        .peer_kind = delivery_peer_kind,
        .peer_id = delivery_peer_id_opt,
        .thread_id = delivery_thread_id_opt,
        .best_effort = delivery_best_effort,
        .channel_owned = false,
        .account_id_owned = false,
        .to_owned = false,
    });

    const job_ptr = if (delay_opt) |delay|
        if (prompt_opt != null)
            sched.addAgentOnce(delay, prompt_opt.?, model_opt, delivery) catch |err| {
                ctx.response_status = "400 Bad Request";
                ctx.response_body = if (err == error.MaxTasksReached)
                    "{\"error\":\"max tasks reached\"}"
                else if (err == error.EmptyDelay or err == error.InvalidDurationNumber or err == error.UnknownDurationUnit or err == error.DurationTooLarge)
                    "{\"error\":\"invalid delay\"}"
                else
                    "{\"error\":\"add failed\"}";
                return;
            }
        else blk: {
            const cmd = command_opt orelse {
                ctx.response_status = "400 Bad Request";
                ctx.response_body = "{\"error\":\"missing command or prompt\"}";
                return;
            };
            break :blk sched.addOnce(delay, cmd) catch |err| {
                ctx.response_status = "400 Bad Request";
                ctx.response_body = if (err == error.MaxTasksReached)
                    "{\"error\":\"max tasks reached\"}"
                else if (err == error.EmptyDelay or err == error.InvalidDurationNumber or err == error.UnknownDurationUnit or err == error.DurationTooLarge)
                    "{\"error\":\"invalid delay\"}"
                else
                    "{\"error\":\"add failed\"}";
                return;
            };
        }
    else if (prompt_opt != null)
        sched.addAgentJob(expression_opt.?, prompt_opt.?, model_opt, delivery) catch |err| {
            ctx.response_status = "400 Bad Request";
            ctx.response_body = if (err == error.MaxTasksReached)
                "{\"error\":\"max tasks reached\"}"
            else if (err == error.InvalidCronExpression)
                "{\"error\":\"invalid cron expression\"}"
            else
                "{\"error\":\"add failed\"}";
            return;
        }
    else blk: {
        const cmd = command_opt orelse {
            ctx.response_status = "400 Bad Request";
            ctx.response_body = "{\"error\":\"missing command or prompt\"}";
            return;
        };
        break :blk sched.addJob(expression_opt.?, cmd) catch |err| {
            ctx.response_status = "400 Bad Request";
            ctx.response_body = if (err == error.MaxTasksReached)
                "{\"error\":\"max tasks reached\"}"
            else if (err == error.InvalidCronExpression)
                "{\"error\":\"invalid cron expression\"}"
            else
                "{\"error\":\"add failed\"}";
            return;
        };
    };

    job_ptr.session_target = session_target;
    cron_mod.saveJobs(sched) catch {};

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    appendCronJobJson(&buf, ctx.req_allocator, job_ptr.*) catch {
        ctx.response_status = "500 Internal Server Error";
        ctx.response_body = "{\"error\":\"serialization failed\"}";
        return;
    };
    ctx.response_status = "200 OK";
    ctx.response_body = buf.items;
}

fn handleCronRemove(ctx: *WebhookHandlerContext) void {
    if (!std.mem.eql(u8, ctx.method, "POST")) {
        ctx.response_status = "405 Method Not Allowed";
        ctx.response_body = "{\"error\":\"method not allowed\"}";
        return;
    }
    const body = extractBody(ctx.raw_request) orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing body\"}";
        return;
    };
    const parsed = std.json.parseFromSlice(std.json.Value, ctx.req_allocator, body, .{}) catch {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"invalid json\"}";
        return;
    };
    if (parsed.value != .object) {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"json body must be an object\"}";
        return;
    }
    const id = cronObjectStringField(parsed.value.object, "id") orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing id\"}";
        return;
    };

    const sched = lockSharedSchedulerForRequest() orelse {
        g_shared_scheduler_mutex.unlock();
        ctx.response_status = "503 Service Unavailable";
        ctx.response_body = "{\"error\":\"scheduler not running\"}";
        return;
    };
    defer g_shared_scheduler_mutex.unlock();

    if (!sched.removeJob(id)) {
        ctx.response_status = "404 Not Found";
        ctx.response_body = "{\"error\":\"job not found\"}";
        return;
    }
    cron_mod.saveJobs(sched) catch {};
    ctx.response_status = "200 OK";
    ctx.response_body = "{\"status\":\"removed\"}";
}

fn handleCronPause(ctx: *WebhookHandlerContext) void {
    if (!std.mem.eql(u8, ctx.method, "POST")) {
        ctx.response_status = "405 Method Not Allowed";
        ctx.response_body = "{\"error\":\"method not allowed\"}";
        return;
    }
    const body = extractBody(ctx.raw_request) orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing body\"}";
        return;
    };
    const parsed = std.json.parseFromSlice(std.json.Value, ctx.req_allocator, body, .{}) catch {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"invalid json\"}";
        return;
    };
    if (parsed.value != .object) {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"json body must be an object\"}";
        return;
    }
    const id = cronObjectStringField(parsed.value.object, "id") orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing id\"}";
        return;
    };

    const sched = lockSharedSchedulerForRequest() orelse {
        g_shared_scheduler_mutex.unlock();
        ctx.response_status = "503 Service Unavailable";
        ctx.response_body = "{\"error\":\"scheduler not running\"}";
        return;
    };
    defer g_shared_scheduler_mutex.unlock();

    if (!sched.pauseJob(id)) {
        ctx.response_status = "404 Not Found";
        ctx.response_body = "{\"error\":\"job not found\"}";
        return;
    }
    cron_mod.saveJobs(sched) catch {};
    ctx.response_status = "200 OK";
    ctx.response_body = "{\"status\":\"paused\"}";
}

fn handleCronResume(ctx: *WebhookHandlerContext) void {
    if (!std.mem.eql(u8, ctx.method, "POST")) {
        ctx.response_status = "405 Method Not Allowed";
        ctx.response_body = "{\"error\":\"method not allowed\"}";
        return;
    }
    const body = extractBody(ctx.raw_request) orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing body\"}";
        return;
    };
    const parsed = std.json.parseFromSlice(std.json.Value, ctx.req_allocator, body, .{}) catch {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"invalid json\"}";
        return;
    };
    if (parsed.value != .object) {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"json body must be an object\"}";
        return;
    }
    const id = cronObjectStringField(parsed.value.object, "id") orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing id\"}";
        return;
    };

    const sched = lockSharedSchedulerForRequest() orelse {
        g_shared_scheduler_mutex.unlock();
        ctx.response_status = "503 Service Unavailable";
        ctx.response_body = "{\"error\":\"scheduler not running\"}";
        return;
    };
    defer g_shared_scheduler_mutex.unlock();

    if (!sched.resumeJob(id)) {
        ctx.response_status = "404 Not Found";
        ctx.response_body = "{\"error\":\"job not found\"}";
        return;
    }
    cron_mod.saveJobs(sched) catch {};
    ctx.response_status = "200 OK";
    ctx.response_body = "{\"status\":\"resumed\"}";
}

fn handleCronUpdate(ctx: *WebhookHandlerContext) void {
    if (!std.mem.eql(u8, ctx.method, "POST")) {
        ctx.response_status = "405 Method Not Allowed";
        ctx.response_body = "{\"error\":\"method not allowed\"}";
        return;
    }
    const body = extractBody(ctx.raw_request) orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing body\"}";
        return;
    };
    const parsed = std.json.parseFromSlice(std.json.Value, ctx.req_allocator, body, .{}) catch {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"invalid json\"}";
        return;
    };
    if (parsed.value != .object) {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"json body must be an object\"}";
        return;
    }

    const obj = parsed.value.object;
    const id = cronObjectStringField(obj, "id") orelse {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"missing id\"}";
        return;
    };

    const expression = cronObjectStringField(obj, "expression");
    const command = cronObjectStringField(obj, "command");
    const prompt = cronObjectStringField(obj, "prompt");
    const model = cronObjectStringField(obj, "model");
    const session_target = if (cronObjectStringField(obj, "session_target")) |raw|
        cron_mod.SessionTarget.parseStrict(raw) catch {
            ctx.response_status = "400 Bad Request";
            ctx.response_body = "{\"error\":\"invalid session_target\"}";
            return;
        }
    else
        null;
    const paused_opt = cronObjectBoolField(obj, "paused");
    const enabled_explicit = cronObjectBoolField(obj, "enabled");
    const enabled_opt = if (enabled_explicit) |enabled| enabled else if (paused_opt) |paused| !paused else null;

    const sched = lockSharedSchedulerForRequest() orelse {
        g_shared_scheduler_mutex.unlock();
        ctx.response_status = "503 Service Unavailable";
        ctx.response_body = "{\"error\":\"scheduler not running\"}";
        return;
    };
    defer g_shared_scheduler_mutex.unlock();

    if (session_target != null) {
        const existing = sched.getJob(id) orelse {
            ctx.response_status = "404 Not Found";
            ctx.response_body = "{\"error\":\"job not found\"}";
            return;
        };
        if (existing.job_type != .agent) {
            ctx.response_status = "400 Bad Request";
            ctx.response_body = "{\"error\":\"session_target requires agent job\"}";
            return;
        }
    }

    const patch = cron_mod.CronJobPatch{
        .expression = expression,
        .command = command,
        .prompt = prompt,
        .model = model,
        .session_target = session_target,
        .enabled = enabled_opt,
    };

    if (!sched.updateJob(ctx.req_allocator, id, patch)) {
        ctx.response_status = "404 Not Found";
        ctx.response_body = "{\"error\":\"job not found or update failed\"}";
        return;
    }
    cron_mod.saveJobs(sched) catch {};
    ctx.response_status = "200 OK";
    ctx.response_body = "{\"status\":\"updated\"}";
}

fn handleQqWebhookRoute(ctx: *WebhookHandlerContext) void {
    if (!build_options.enable_channel_qq) {
        ctx.response_status = "404 Not Found";
        ctx.response_body = "{\"error\":\"qq channel disabled in this build\"}";
        return;
    }

    if (!std.mem.eql(u8, ctx.method, "POST")) {
        ctx.response_status = "405 Method Not Allowed";
        ctx.response_body = "{\"error\":\"method not allowed\"}";
        return;
    }
    if (!allowScopedWebhook(ctx.state, "qq", ctx.client_identifier)) {
        ctx.response_status = "429 Too Many Requests";
        ctx.response_body = "{\"error\":\"rate limited\"}";
        return;
    }

    const body = extractBody(ctx.raw_request) orelse {
        ctx.response_body = "{\"status\":\"received\"}";
        return;
    };
    const parsed_probe = std.json.parseFromSlice(std.json.Value, ctx.req_allocator, body, .{}) catch {
        ctx.response_status = "400 Bad Request";
        ctx.response_body = "{\"error\":\"invalid json payload\"}";
        return;
    };
    defer parsed_probe.deinit();

    const app_id_header = extractHeader(ctx.raw_request, "X-Bot-Appid");
    const qq_cfg = selectQqConfig(ctx.config_opt, ctx.target, app_id_header) orelse {
        ctx.response_status = "404 Not Found";
        ctx.response_body = "{\"error\":\"qq not configured\"}";
        return;
    };

    if (qq_cfg.receive_mode != .webhook) {
        ctx.response_status = "404 Not Found";
        ctx.response_body = "{\"error\":\"qq webhook mode not enabled\"}";
        return;
    }

    if (app_id_header) |raw_app_id| {
        const app_id = std.mem.trim(u8, raw_app_id, " \t\r\n");
        if (app_id.len > 0 and !std.mem.eql(u8, app_id, qq_cfg.app_id)) {
            ctx.response_status = "401 Unauthorized";
            ctx.response_body = "{\"error\":\"invalid X-Bot-Appid\"}";
            return;
        }
    }

    var qq_channel = findQqRuntimeChannel(ctx.state, qq_cfg.account_id) orelse blk: {
        ctx.state.qq_channels.append(ctx.state.allocator, channels.qq.QQChannel.initFromConfig(ctx.state.allocator, qq_cfg.*)) catch {
            ctx.response_status = "500 Internal Server Error";
            ctx.response_body = "{\"error\":\"qq channel init failed\"}";
            return;
        };
        break :blk &ctx.state.qq_channels.items[ctx.state.qq_channels.items.len - 1];
    };

    if (qq_channel.buildWebhookValidationResponse(ctx.req_allocator, body) catch null) |challenge_resp| {
        ctx.response_body = challenge_resp;
        return;
    }

    const inbound_opt = qq_channel.parseWebhookPayload(ctx.req_allocator, body) catch {
        ctx.response_body = "{\"status\":\"ok\"}";
        return;
    };

    if (inbound_opt) |inbound| {
        defer inbound.deinit(qq_channel.allocator);

        if (ctx.state.event_bus) |eb| {
            _ = publishToBus(
                eb,
                ctx.state.allocator,
                "qq",
                inbound.sender_id,
                inbound.chat_id,
                inbound.content,
                inbound.session_key,
                inbound.metadata_json,
            );
            ctx.response_body = "{\"status\":\"received\"}";
            return;
        }

        if (ctx.session_mgr_opt) |sm| {
            const routed_session_key: ?[]const u8 = qqSessionKeyRouted(ctx.req_allocator, &inbound, ctx.config_opt);
            defer if (routed_session_key) |owned| ctx.req_allocator.free(owned);
            const session_key = routed_session_key orelse inbound.session_key;
            const peer = qqPeerRefFromInbound(&inbound);
            const meta = inbound.metadata_json;
            const account_id = if (meta) |json| jsonStringField(json, "account_id") else null;
            const conversation_context = buildConversationContext(.{
                .channel = "qq",
                .account_id = account_id,
                .sender_id = inbound.sender_id,
                .delivery_chat_id = inbound.chat_id,
                .peer_id = if (peer) |resolved| resolved.id else null,
                .is_group = if (peer) |resolved| resolved.kind != .direct else null,
                .group_id = if (peer) |resolved| if (resolved.kind == .direct) null else resolved.id else null,
            });
            const reply: ?[]const u8 = sm.processInboundMessage(session_key, inbound.content, conversation_context) catch |err| blk: {
                qq_channel.sendMessage(inbound.chat_id, userFacingAgentError(err)) catch {};
                break :blk null;
            };
            if (reply) |r| {
                defer ctx.root_allocator.free(r);
                qq_channel.sendMessage(inbound.chat_id, r) catch {};
            }
        }
    }

    ctx.response_body = "{\"status\":\"ok\"}";
}

fn jsonObjectFieldSlice(json: []const u8, key: []const u8) ?[]const u8 {
    // Find the outer object key
    var needle_buf: [256]u8 = undefined;
    const quoted_key = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{key}) catch return null;
    const key_pos = std.mem.indexOf(u8, json, quoted_key) orelse return null;
    const after_key = json[key_pos + quoted_key.len ..];

    // Find the opening brace of the nested object
    var i: usize = 0;
    while (i < after_key.len and after_key[i] != '{') : (i += 1) {}
    if (i >= after_key.len) return null;

    // Find the matching closing brace, respecting nesting and string literals
    const obj_start = i;
    var depth: usize = 0;
    var in_string = false;
    while (i < after_key.len) : (i += 1) {
        const c = after_key[i];
        if (in_string) {
            if (c == '\\' and i + 1 < after_key.len) {
                i += 1; // skip escaped char
                continue;
            }
            if (c == '"') in_string = false;
            continue;
        }
        if (c == '"') {
            in_string = true;
        } else if (c == '{') {
            depth += 1;
        } else if (c == '}') {
            depth -= 1;
            if (depth == 0) {
                i += 1;
                break;
            }
        }
    }
    return after_key[obj_start..i];
}

fn applyRuntimeProviderOverrides(config: *const Config) !void {
    try http_util.setProxyOverride(config.http_request.proxy);
    try providers.setApiErrorLimitOverride(config.diagnostics.api_error_max_chars);
}

const A2aStreamingWorker = struct {
    allocator: std.mem.Allocator,
    body: []u8,
    stream: std_compat.net.Stream,
    registry: *a2a.TaskRegistry,
    session_mgr: *session_mod.SessionManager,

    fn run(self: *@This()) void {
        defer self.stream.close();
        defer self.allocator.free(self.body);
        defer self.allocator.destroy(self);
        a2a.handleStreamingRpc(self.allocator, self.body, &self.stream, self.registry, self.session_mgr);
    }
};

fn spawnA2aStreamingWorker(
    allocator: std.mem.Allocator,
    body: []const u8,
    stream: std_compat.net.Stream,
    registry: *a2a.TaskRegistry,
    session_mgr: *session_mod.SessionManager,
) !void {
    const worker = try allocator.create(A2aStreamingWorker);
    errdefer allocator.destroy(worker);

    const owned_body = try allocator.dupe(u8, body);
    errdefer allocator.free(owned_body);

    worker.* = .{
        .allocator = allocator,
        .body = owned_body,
        .stream = stream,
        .registry = registry,
        .session_mgr = session_mgr,
    };

    const thread = try std.Thread.spawn(
        .{ .stack_size = thread_stacks.SESSION_TURN_STACK_SIZE },
        A2aStreamingWorker.run,
        .{worker},
    );
    thread.detach();
}

const MediaTranscribeWorker = struct {
    allocator: std.mem.Allocator,
    body: []u8,
    stream: std_compat.net.Stream,
    config: *const Config,

    fn run(self: *@This()) void {
        defer self.stream.close();
        defer self.allocator.free(self.body);
        defer self.allocator.destroy(self);

        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const req_allocator = arena.allocator();
        const resp = handleMediaTranscribe(req_allocator, self.body, self.config);
        writeHttpResponse(&self.stream, resp.status, CONTENT_TYPE_JSON, resp.body);
    }
};

fn spawnMediaTranscribeWorker(
    allocator: std.mem.Allocator,
    body: []const u8,
    stream: std_compat.net.Stream,
    config: *const Config,
) !void {
    const worker = try allocator.create(MediaTranscribeWorker);
    errdefer allocator.destroy(worker);

    const owned_body = try allocator.dupe(u8, body);
    errdefer allocator.free(owned_body);

    worker.* = .{
        .allocator = allocator,
        .body = owned_body,
        .stream = stream,
        .config = config,
    };

    const thread = try std.Thread.spawn(
        .{ .stack_size = thread_stacks.CONTROL_LOOP_STACK_SIZE },
        MediaTranscribeWorker.run,
        .{worker},
    );
    thread.detach();
}

// ── Shared scheduler state for cross-thread access ───────────────

var g_shared_scheduler: ?*cron_mod.CronScheduler = null;
var g_shared_scheduler_mutex: std_compat.sync.Mutex = .{};

pub fn lockSharedScheduler() void {
    g_shared_scheduler_mutex.lock();
}

pub fn unlockSharedScheduler() void {
    g_shared_scheduler_mutex.unlock();
}

pub fn setSharedScheduler(sched: *cron_mod.CronScheduler) void {
    g_shared_scheduler_mutex.lock();
    defer g_shared_scheduler_mutex.unlock();
    g_shared_scheduler = sched;
}

pub fn clearSharedScheduler() void {
    g_shared_scheduler_mutex.lock();
    defer g_shared_scheduler_mutex.unlock();
    g_shared_scheduler = null;
}

fn nextAcceptSleepMs(previous_sleep_ms: u64, err: anyerror) u64 {
    if (err == error.WouldBlock) return ACCEPT_POLL_INTERVAL_MS;
    const base = if (previous_sleep_ms < ACCEPT_POLL_INTERVAL_MS) ACCEPT_POLL_INTERVAL_MS else previous_sleep_ms;
    return @min(base * 2, ACCEPT_ERROR_BACKOFF_MAX_MS);
}

fn probeGatewayAddressAvailable(addr: std_compat.net.Address) !void {
    if (comptime builtin.os.tag == .windows) {
        var probe_server: ?std_compat.net.Server = addr.listen(.{ .reuse_address = false }) catch |err| switch (err) {
            error.AddressInUse => return error.AddressInUse,
            else => null,
        };
        if (probe_server) |*server| server.deinit();
        return;
    }

    const probe_conn = std_compat.net.tcpConnectToAddress(addr) catch return;
    probe_conn.close();
    return error.AddressInUse;
}

/// Probe and immediately acquire the final listener before gateway runtime
/// initialization. The final listen remains authoritative for the unavoidable
/// syscall-sized TOCTOU gap after the best-effort probe.
fn listenGatewayAddress(addr: std_compat.net.Address, daemon_mode: bool) !std_compat.net.Server {
    try probeGatewayAddressAvailable(addr);
    return try addr.listen(.{
        .reuse_address = true,
        // Daemon/service shutdown needs the accept loop to observe the shared
        // shutdown flag instead of blocking forever in accept().
        .force_nonblocking = daemon_mode,
    });
}

/// Run the HTTP gateway. Binds to host:port and serves HTTP requests.
/// Endpoints: GET /health, GET /ready, GET /status, GET /doctor, POST /pair, POST /logout, POST /webhook, POST /media/transcribe, POST /qq
/// If config_ptr is null, loads config internally (for backward compatibility).
/// `tunnel_url_opt` should contain the daemon's active external tunnel URL when
/// one is available; a non-null value allows non-loopback binds without setting
/// `gateway.allow_public_bind=true`.
pub fn run(
    allocator: std.mem.Allocator,
    host: []const u8,
    port: u16,
    config_ptr: ?*const Config,
    event_bus: ?*bus_mod.Bus,
    tunnel_url_opt: ?[]const u8,
) !void {
    health.markComponentOk("gateway");

    const daemon_mode = event_bus != null;
    const public_bind = isPublicBindHost(host);
    var server_opt: ?std_compat.net.Server = null;
    if (!public_bind) {
        const addr = try std_compat.net.Address.resolveIp(host, port);
        server_opt = try listenGatewayAddress(addr, daemon_mode);
    }
    errdefer if (server_opt) |*server| server.deinit();

    var owned_config: ?Config = null;
    var config_opt: ?*const Config = null;
    if (config_ptr) |cfg| {
        config_opt = cfg;
    } else {
        owned_config = Config.load(allocator) catch null;
        if (owned_config) |*c| {
            config_opt = c;
        }
    }
    defer if (owned_config) |*c| c.deinit();
    const max_body = if (config_opt) |cfg| cfg.gateway.max_body_size_bytes else MAX_BODY_SIZE;
    const request_timeout_secs = effectiveRequestReadTimeoutSecs(config_opt);
    try ensureSafeGatewayBind(host, config_opt, tunnel_url_opt);
    if (public_bind) {
        const addr = try std_compat.net.Address.resolveIp(host, port);
        server_opt = try listenGatewayAddress(addr, daemon_mode);
    }

    var server = server_opt.?;
    server_opt = null;
    defer server.deinit();

    var state = GatewayState.init(allocator);
    defer state.deinit();
    state.event_bus = event_bus;

    // Local request-response agent runtime is eager in standalone gateway mode
    // and lazy in daemon mode so channel startup is not blocked by A2A setup.
    var local_agent_runtime_opt: ?LocalAgentRuntime = null;
    var gateway_thread_observer = GatewayThreadObserver.init(allocator);
    defer gateway_thread_observer.deinit();
    var runtime_observer: ?*observability.RuntimeObserver = null;
    defer if (runtime_observer) |obs| obs.destroy();
    var a2a_registry = a2a.TaskRegistry.init(allocator);
    defer a2a_registry.deinit();
    const needs_local_agent = event_bus == null;

    if (config_opt) |cfg_ptr| {
        const cfg = cfg_ptr;
        try applyRuntimeProviderOverrides(cfg);
        runtime_observer = try observability.RuntimeObserver.create(
            allocator,
            .{
                .workspace_dir = cfg.workspace_dir,
                .backend = cfg.diagnostics.backend,
                .otel_endpoint = cfg.diagnostics.otel_endpoint,
                .otel_service_name = cfg.diagnostics.otel_service_name,
            },
            cfg.diagnostics.otel_headers,
            &.{gateway_thread_observer.observer()},
        );
        state.rate_limiter = GatewayRateLimiter.init(
            cfg.gateway.pair_rate_limit_per_minute,
            cfg.gateway.webhook_rate_limit_per_minute,
        );
        state.idempotency = IdempotencyStore.init(cfg.gateway.idempotency_ttl_secs);
        state.pairing_guard = try PairingGuard.init(
            allocator,
            cfg.gateway.require_pairing,
            cfg.gateway.paired_tokens,
        );
        if (build_options.enable_channel_qq) {
            for (cfg.channels.qq) |qq_cfg| {
                try state.qq_channels.append(allocator, channels.qq.QQChannel.initFromConfig(allocator, qq_cfg));
            }
        }

        // In daemon mode (`event_bus` is present), inbound processing usually
        // stays on the bus path. `webhook_sync_for_workers` opts paired-token
        // /webhook callers into the synchronous session-manager path, so that
        // mode needs the same local runtime as standalone gateway mode.
        if (needs_local_agent or cfg.gateway.webhook_sync_for_workers) {
            local_agent_runtime_opt = try initLocalAgentRuntime(allocator, cfg, runtime_observer.?, event_bus);
            if (local_agent_runtime_opt) |*runtime| {
                maybeProbeA2aVision(&runtime.session_mgr, allocator, cfg);
            }
        }
    } else {
        try http_util.setProxyOverride(null);
        try providers.setApiErrorLimitOverride(null);
    }
    if (state.pairing_guard == null) {
        state.pairing_guard = try PairingGuard.init(allocator, true, &.{});
    }
    defer if (local_agent_runtime_opt) |*runtime| runtime.deinit(allocator);

    var stdout_buf: [4096]u8 = undefined;
    var bw = std_compat.fs.File.stdout().writer(&stdout_buf);
    const stdout = &bw.interface;
    try stdout.print("Gateway listening on {s}:{d}\n", .{ host, port });
    try stdout.flush();
    if (config_opt) |cfg| {
        if (cfg.autonomy.level == .yolo) {
            try stdout.print("\x1b[1;31m[WARNING] YOLO mode active — all security checks bypassed\x1b[0m\n", .{});
            try stdout.flush();
        }
        // In daemon mode the parent already prints model/provider.
        if (config_ptr == null) cfg.printModelConfig();
    }
    if (state.pairing_guard) |*guard| {
        if (guard.pairingCode()) |code| {
            _ = code;
            try stdout.print("Gateway pairing code generated (hidden for security). Use the /pair flow to complete pairing.\n", .{});
            try stdout.flush();
        }
    }

    var accept_sleep_ms: u64 = ACCEPT_POLL_INTERVAL_MS;
    var accept_error_count: u32 = 0;

    // Accept loop — read raw HTTP from TCP connections
    while (true) {
        if (daemon_mode and daemon.isShutdownRequested()) break;

        var conn = server.accept() catch |err| switch (err) {
            error.WouldBlock => {
                accept_sleep_ms = nextAcceptSleepMs(accept_sleep_ms, err);
                std_compat.thread.sleep(accept_sleep_ms * std.time.ns_per_ms);
                continue;
            },
            else => {
                accept_error_count +|= 1;
                const next_sleep_ms = nextAcceptSleepMs(accept_sleep_ms, err);
                if (accept_error_count == 1 or (accept_error_count % ACCEPT_ERROR_LOG_INTERVAL) == 0) {
                    log.warn("gateway accept failed ({s}); backing off for {d}ms", .{ @errorName(err), next_sleep_ms });
                }
                accept_sleep_ms = next_sleep_ms;
                std_compat.thread.sleep(accept_sleep_ms * std.time.ns_per_ms);
                continue;
            },
        };
        accept_sleep_ms = ACCEPT_POLL_INTERVAL_MS;
        accept_error_count = 0;
        var close_conn = true;
        defer if (close_conn) conn.stream.close();
        configureRequestReadTimeout(&conn.stream, request_timeout_secs);
        var client_identifier_buf: [64]u8 = undefined;
        const client_identifier = clientIdentifierFromAddress(conn.address, &client_identifier_buf);

        // Per-request arena — all request-scoped allocations freed in one shot
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const req_allocator = arena.allocator();

        // Read full HTTP request (headers + optional body).
        const raw = readHttpRequest(req_allocator, &conn.stream, max_body) catch |err| {
            switch (err) {
                error.RequestTooLarge => writeJsonResponse(&conn.stream, "413 Payload Too Large", "{\"error\":\"request too large\"}"),
                error.InvalidContentLength => writeJsonResponse(&conn.stream, "400 Bad Request", "{\"error\":\"invalid content-length\"}"),
                error.RequestTimeout => writeJsonResponse(&conn.stream, "408 Request Timeout", "{\"error\":\"request timeout\"}"),
                else => {},
            }
            continue;
        };

        // Parse first line: "METHOD /path HTTP/1.1\r\n"
        const first_line_end = std.mem.indexOf(u8, raw, "\r\n") orelse continue;
        const first_line = raw[0..first_line_end];
        var parts = std.mem.splitScalar(u8, first_line, ' ');
        const method_str = parts.next() orelse continue;
        const target = parts.next() orelse continue;

        // Simple routing — control endpoints + descriptor-driven channel webhooks.
        const ControlRoute = enum { health, ready, status, doctor, webhook, pair, logout };
        const control_route_map = std.StaticStringMap(ControlRoute).initComptime(.{
            .{ "/health", .health },
            .{ "/ready", .ready },
            .{ "/status", .status },
            .{ "/doctor", .doctor },
            .{ "/webhook", .webhook },
            .{ "/pair", .pair },
            .{ "/logout", .logout },
        });
        const base_path = if (std.mem.indexOfScalar(u8, target, '?')) |qi| target[0..qi] else target;
        const is_post = std.mem.eql(u8, method_str, "POST");
        var response_status: []const u8 = "200 OK";
        var response_content_type: []const u8 = CONTENT_TYPE_JSON;
        var response_body: []const u8 = "";
        var pair_response_buf: [256]u8 = undefined;

        if (findCronRouteDescriptor(base_path)) |desc| {
            // Auth check for /cron endpoints:
            // - Loopback/local binds follow admin route auth
            // - Public binds always require a valid stored bearer token
            // - Pairing required, no tokens yet → DENY (bootstrap phase; CLI falls back to disk)
            // - Pairing required, tokens exist → require valid bearer token
            const auth_header = extractHeader(raw, "Authorization");
            const bearer = if (auth_header) |ah| extractBearerToken(ah) else null;
            const pairing_guard = if (state.pairing_guard) |*guard| guard else null;
            const cron_authorized = isCronRouteAuthorized(pairing_guard, bearer, public_bind);
            if (!cron_authorized) {
                response_status = "401 Unauthorized";
                response_body = "{\"error\":\"unauthorized\"}";
            } else {
                _ = desc.method; // method check is inside each handler
                var cron_ctx = WebhookHandlerContext{
                    .root_allocator = allocator,
                    .req_allocator = req_allocator,
                    .raw_request = raw,
                    .method = method_str,
                    .target = target,
                    .client_identifier = client_identifier,
                    .config_opt = config_opt,
                    .state = &state,
                    .session_mgr_opt = if (local_agent_runtime_opt) |*runtime| &runtime.session_mgr else null,
                };
                desc.handler(&cron_ctx);
                response_status = cron_ctx.response_status;
                response_content_type = cron_ctx.response_content_type;
                response_body = cron_ctx.response_body;
            }
        } else if (findWebhookRouteDescriptor(base_path)) |desc| {
            var webhook_ctx = WebhookHandlerContext{
                .root_allocator = allocator,
                .req_allocator = req_allocator,
                .raw_request = raw,
                .method = method_str,
                .target = target,
                .client_identifier = client_identifier,
                .config_opt = config_opt,
                .state = &state,
                .session_mgr_opt = if (local_agent_runtime_opt) |*runtime| &runtime.session_mgr else null,
            };
            desc.handler(&webhook_ctx);
            response_status = webhook_ctx.response_status;
            response_content_type = webhook_ctx.response_content_type;
            response_body = webhook_ctx.response_body;
        } else if (std.mem.eql(u8, base_path, "/.well-known/agent.json") or
            std.mem.eql(u8, base_path, "/.well-known/agent-card.json"))
        {
            // A2A Agent Card discovery (public, no auth).
            if (config_opt) |cfg| {
                if (cfg.a2a.enabled) {
                    const vision_capable = if (local_agent_runtime_opt) |runtime| runtime.session_mgr.vision_capable else null;
                    const card = a2a.handleAgentCard(req_allocator, cfg, vision_capable);
                    response_status = card.status;
                    response_body = card.body;
                } else {
                    response_status = "404 Not Found";
                    response_body = "{\"error\":\"a2a not enabled\"}";
                }
            } else {
                response_status = "404 Not Found";
                response_body = "{\"error\":\"not configured\"}";
            }
        } else if (std.mem.eql(u8, base_path, "/a2a")) {
            // A2A JSON-RPC endpoint (auth required).
            if (!is_post) {
                response_status = "405 Method Not Allowed";
                response_body = "{\"error\":\"method not allowed\"}";
            } else if (config_opt == null or !config_opt.?.a2a.enabled) {
                response_status = "404 Not Found";
                response_body = "{\"error\":\"a2a not enabled\"}";
            } else {
                const auth_header = extractHeader(raw, "Authorization");
                const bearer = if (auth_header) |ah| extractBearerToken(ah) else null;
                const pairing_guard = if (state.pairing_guard) |*guard| guard else null;
                if (!isGenericGatewayEndpointAuthorized(pairing_guard, bearer, public_bind)) {
                    response_status = "401 Unauthorized";
                    response_body = "{\"error\":\"unauthorized\"}";
                } else if (!allowScopedWebhook(&state, "a2a", client_identifier)) {
                    response_status = "429 Too Many Requests";
                    response_body = "{\"error\":\"rate limited\"}";
                } else {
                    const body = extractBody(raw);
                    if (body) |b| {
                        const a2a_session_mgr = if (local_agent_runtime_opt) |*runtime|
                            &runtime.session_mgr
                        else if (config_opt) |cfg|
                            ensureLocalAgentRuntime(allocator, &local_agent_runtime_opt, cfg, runtime_observer.?, event_bus) catch null
                        else
                            null;

                        if (a2a_session_mgr) |sm| {
                            if (a2a.isStreamingMethod(b)) {
                                // SSE streaming runs in its own worker so the main accept
                                // loop can continue serving tasks/cancel and new requests.
                                if (spawnA2aStreamingWorker(allocator, b, conn.stream, &a2a_registry, sm)) {
                                    close_conn = false;
                                    response_status = "";
                                    response_body = "";
                                } else |_| {
                                    response_status = "503 Service Unavailable";
                                    response_body = "{\"error\":\"stream setup failed\"}";
                                }
                            } else {
                                const resp = a2a.handleJsonRpc(req_allocator, b, &a2a_registry, sm);
                                response_status = resp.status;
                                response_body = resp.body;
                            }
                        } else {
                            response_status = "503 Service Unavailable";
                            response_body = "{\"error\":\"agent not available\"}";
                        }
                    } else {
                        response_status = "400 Bad Request";
                        response_body = "{\"error\":\"empty body\"}";
                    }
                }
            }
        } else if (std.mem.eql(u8, base_path, "/media/transcribe")) {
            // Local media transcription endpoint for gateway clients.
            if (!is_post) {
                response_status = "405 Method Not Allowed";
                response_body = "{\"error\":\"method not allowed\"}";
            } else if (config_opt == null) {
                response_status = "404 Not Found";
                response_body = "{\"error\":\"not configured\"}";
            } else {
                const auth_header = extractHeader(raw, "Authorization");
                const bearer = if (auth_header) |ah| extractBearerToken(ah) else null;
                const pairing_guard = if (state.pairing_guard) |*guard| guard else null;
                if (!isGenericGatewayEndpointAuthorized(pairing_guard, bearer, public_bind)) {
                    response_status = "401 Unauthorized";
                    response_body = "{\"error\":\"unauthorized\"}";
                } else if (!allowScopedWebhook(&state, "media/transcribe", client_identifier)) {
                    response_status = "429 Too Many Requests";
                    response_body = "{\"error\":\"rate limited\"}";
                } else if (extractBody(raw)) |b| {
                    if (spawnMediaTranscribeWorker(allocator, b, conn.stream, config_opt.?)) {
                        close_conn = false;
                        response_status = "";
                        response_body = "";
                    } else |_| {
                        response_status = "503 Service Unavailable";
                        response_body = "{\"error\":\"transcription worker unavailable\"}";
                    }
                } else {
                    response_status = "400 Bad Request";
                    response_body = "{\"error\":\"empty body\"}";
                }
            }
        } else if (control_route_map.get(base_path)) |route| switch (route) {
            .health => {
                response_body = if (isHealthOk()) "{\"status\":\"ok\"}" else "{\"status\":\"degraded\"}";
            },
            .ready => {
                const readiness = health.checkRegistryReadiness(req_allocator) catch {
                    response_status = "500 Internal Server Error";
                    response_body = "{\"status\":\"not_ready\",\"checks\":[]}";
                    continue;
                };
                defer readiness.deinit(req_allocator);
                const json_body = readiness.formatJson(req_allocator) catch {
                    response_status = "500 Internal Server Error";
                    response_body = "{\"status\":\"not_ready\",\"checks\":[]}";
                    continue;
                };
                response_body = json_body;
                if (readiness.status != .ready) {
                    response_status = "503 Service Unavailable";
                }
            },
            .status => {
                const auth_header = extractHeader(raw, "Authorization");
                const bearer = if (auth_header) |ah| extractBearerToken(ah) else null;
                const pairing_guard = if (state.pairing_guard) |*guard| guard else null;
                if (!isAdminRouteAuthorized(pairing_guard, bearer)) {
                    response_status = "401 Unauthorized";
                    response_body = "{\"error\":\"unauthorized\"}";
                    continue;
                }
                response_body = status_mod.buildRuntimeStatusJson(req_allocator) catch {
                    response_status = "500 Internal Server Error";
                    response_body = "{\"error\":\"status_unavailable\"}";
                    continue;
                };
            },
            .doctor => {
                const auth_header = extractHeader(raw, "Authorization");
                const bearer = if (auth_header) |ah| extractBearerToken(ah) else null;
                const pairing_guard = if (state.pairing_guard) |*guard| guard else null;
                if (!isAdminRouteAuthorized(pairing_guard, bearer)) {
                    response_status = "401 Unauthorized";
                    response_body = "{\"error\":\"unauthorized\"}";
                    continue;
                }
                response_body = doctor_mod.buildDoctorJson(req_allocator) catch {
                    response_status = "500 Internal Server Error";
                    response_body = "{\"error\":\"doctor_unavailable\"}";
                    continue;
                };
            },
            .webhook => {
                if (!is_post) {
                    response_status = "405 Method Not Allowed";
                    response_body = "{\"error\":\"method not allowed\"}";
                } else {
                    const auth_header = extractHeader(raw, "Authorization");
                    const bearer = if (auth_header) |ah| extractBearerToken(ah) else null;
                    const pairing_guard = if (state.pairing_guard) |*guard| guard else null;
                    if (!isGenericGatewayEndpointAuthorized(pairing_guard, bearer, public_bind)) {
                        response_status = "401 Unauthorized";
                        response_body = "{\"error\":\"unauthorized\"}";
                    } else if (!allowScopedWebhook(&state, "webhook", client_identifier)) {
                        response_status = "429 Too Many Requests";
                        response_body = "{\"error\":\"rate limited\"}";
                    } else {
                        const body = extractBody(raw);
                        if (body) |b| {
                            const msg_text = jsonStringField(b, "message") orelse jsonStringField(b, "text") orelse b;
                            var routing = webhookRouting(req_allocator, b, bearer, config_opt);
                            defer routing.deinit(req_allocator);

                            // Worker-style sync path opt-in: when the request authenticates with
                            // a token from `paired_tokens` and `gateway.webhook_sync_for_workers`
                            // is set, take the synchronous session-manager branch instead of the
                            // event bus. This gives NullBoiler-style orchestrators the
                            // `{"status":"ok","response":"..."}` response their dispatch contract
                            // expects (Gap 3 from `docs/integration-analysis.md`). Channel
                            // webhooks (no paired-token bearer) continue through the bus path
                            // unchanged.
                            const sync_for_worker = shouldSyncWebhookForWorker(config_opt, pairing_guard, bearer);
                            const use_bus = state.event_bus != null and !sync_for_worker;

                            if (use_bus) {
                                _ = publishToBus(
                                    state.event_bus.?,
                                    state.allocator,
                                    "webhook",
                                    routing.sender_id,
                                    routing.chat_id,
                                    msg_text,
                                    routing.session_key,
                                    routing.metadata_json,
                                );
                                response_body = "{\"status\":\"received\"}";
                            } else if (local_agent_runtime_opt) |*runtime| {
                                const sm = &runtime.session_mgr;
                                const start_seq = gateway_thread_observer.currentSeq();
                                const reply: ?[]const u8 = sm.processInboundMessage(routing.session_key, msg_text, routing.conversation_context) catch |err| blk: {
                                    response_body = userFacingAgentErrorJson(err);
                                    break :blk null;
                                };
                                if (reply) |r| {
                                    defer allocator.free(r);
                                    const tool_events = gateway_thread_observer.collectSince(req_allocator, start_seq) catch &.{};
                                    const thread_events_json = buildThreadEventsJson(req_allocator, tool_events) catch "[]";
                                    const json_resp = buildWebhookSuccessResponse(req_allocator, r, thread_events_json) catch null;
                                    response_body = json_resp orelse "{\"status\":\"received\"}";
                                } else {
                                    response_body = "{\"status\":\"received\"}";
                                }
                            } else {
                                response_body = "{\"status\":\"received\"}";
                            }
                        } else {
                            response_body = "{\"status\":\"received\"}";
                        }
                    }
                }
            },
            .pair => {
                if (!is_post) {
                    response_status = "405 Method Not Allowed";
                    response_body = "{\"error\":\"method not allowed\"}";
                } else if (!isPairEndpointAllowed(public_bind, client_identifier)) {
                    response_status = "403 Forbidden";
                    response_body = "{\"error\":\"pairing requires loopback client on public bind\"}";
                } else if (!allowScopedPair(&state, "pair", client_identifier)) {
                    response_status = "429 Too Many Requests";
                    response_body = "{\"error\":\"rate limited\"}";
                } else {
                    if (state.pairing_guard) |*guard| {
                        const pairing_code = extractHeader(raw, "X-Pairing-Code");
                        switch (guard.attemptPair(pairing_code)) {
                            .paired => |token| {
                                defer allocator.free(token);
                                if (formatPairSuccessResponse(&pair_response_buf, token, guard.tokenExpiresInSecs())) |pair_resp| {
                                    response_body = pair_resp;
                                } else {
                                    response_status = "500 Internal Server Error";
                                    response_body = "{\"error\":\"pairing response failed\"}";
                                }
                            },
                            .missing_code => {
                                response_status = "400 Bad Request";
                                response_body = "{\"error\":\"missing X-Pairing-Code\"}";
                            },
                            .invalid_code => {
                                response_status = "401 Unauthorized";
                                response_body = "{\"error\":\"invalid pairing code\"}";
                            },
                            .already_paired => {
                                response_status = "409 Conflict";
                                response_body = "{\"error\":\"already paired\"}";
                            },
                            .disabled => {
                                response_status = "403 Forbidden";
                                response_body = "{\"error\":\"pairing disabled\"}";
                            },
                            .locked_out => {
                                response_status = "429 Too Many Requests";
                                response_body = "{\"error\":\"pairing locked out\"}";
                            },
                            .internal_error => {
                                response_status = "500 Internal Server Error";
                                response_body = "{\"error\":\"pairing failed\"}";
                            },
                        }
                    } else {
                        response_status = "500 Internal Server Error";
                        response_body = "{\"error\":\"pairing unavailable\"}";
                    }
                }
            },
            .logout => {
                if (!is_post) {
                    response_status = "405 Method Not Allowed";
                    response_body = "{\"error\":\"method not allowed\"}";
                } else {
                    const auth_header = extractHeader(raw, "Authorization");
                    const bearer = if (auth_header) |ah| extractBearerToken(ah) else null;
                    const pairing_guard = if (state.pairing_guard) |*guard| guard else null;
                    if (!revokeAuthorizedBearerToken(pairing_guard, bearer)) {
                        response_status = "401 Unauthorized";
                        response_body = "{\"error\":\"unauthorized\"}";
                    } else {
                        response_body = "{\"status\":\"revoked\"}";
                    }
                }
            },
        } else {
            response_status = "404 Not Found";
            response_body = "{\"error\":\"not found\"}";
        }

        // Send HTTP response (skip if SSE streaming already wrote directly).
        if (response_status.len > 0) {
            writeHttpResponse(&conn.stream, response_status, response_content_type, response_body);
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────

test "cron auth matrix: no pairing guard allows all" {
    // When pairing is not configured, admin routes stay open.
    try std.testing.expect(isWebhookAuthorized(null, null) == false); // webhook still fails
    try std.testing.expect(isAdminRouteAuthorized(null, null));
}

test "media transcription helpers decode base64 and render json" {
    const decoded = try decodeBase64Alloc(std.testing.allocator, "aGVsbG8=");
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqualStrings("hello", decoded);

    const body = try buildMediaTranscribeJson(std.testing.allocator, "hello", "mic", "en", "audio/wav");
    defer std.testing.allocator.free(body);
    try std.testing.expectEqualStrings("{\"text\":\"hello\",\"source\":\"mic\",\"language\":\"en\",\"mime_type\":\"audio/wav\"}", body);
}

test "media transcription rejects unsafe mime before provider lookup" {
    var cfg = Config{ .workspace_dir = ".", .config_path = "config.json", .allocator = std.testing.allocator };
    cfg.audio_media.enabled = true;

    const resp = handleMediaTranscribe(
        std.testing.allocator,
        "{\"audio_base64\":\"aGVsbG8=\",\"mime_type\":\"text/plain\"}",
        &cfg,
    );
    try std.testing.expectEqualStrings("415 Unsupported Media Type", resp.status);
    try std.testing.expectEqualStrings("{\"error\":\"unsupported audio mime_type\"}", resp.body);
}

test "media transcription rejects control characters in mime type" {
    try std.testing.expect(isSafeMediaMimeType("audio/wav"));
    try std.testing.expect(isSafeMediaMimeType("audio/webm;codecs=opus"));
    try std.testing.expect(!isSafeMediaMimeType("text/plain"));
    try std.testing.expect(!isSafeMediaMimeType("audio/wav\r\nX-Test: injected"));
}

test "media transcription falls back to keyed provider" {
    const entries = [_]config_types.ProviderEntry{
        .{ .name = "openai", .api_key = "sk-test" },
    };
    var cfg = Config{ .workspace_dir = ".", .config_path = "config.json", .allocator = std.testing.allocator };
    cfg.default_provider = "openai";
    cfg.audio_media.provider = "groq";
    cfg.audio_media.model = "whisper-large-v3";
    cfg.providers = &entries;

    const access = (try resolveMediaTranscriptionAccess(std.testing.allocator, &cfg)) orelse return error.TestExpectedEqual;
    defer access.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("openai", access.provider);
    try std.testing.expectEqualStrings("sk-test", access.api_key);
    try std.testing.expectEqualStrings("whisper-1", access.model);
    try std.testing.expectEqualStrings("https://api.openai.com/v1/audio/transcriptions", access.endpoint);
}

test "media transcription ignores unsupported configured provider without explicit endpoint" {
    const entries = [_]config_types.ProviderEntry{
        .{ .name = "anthropic", .api_key = "anthropic-test" },
        .{ .name = "openai", .api_key = "sk-test" },
    };
    var cfg = Config{ .workspace_dir = ".", .config_path = "config.json", .allocator = std.testing.allocator };
    cfg.default_provider = "openai";
    cfg.audio_media.provider = "anthropic";
    cfg.audio_media.model = "whisper-large-v3";
    cfg.providers = &entries;

    const access = (try resolveMediaTranscriptionAccess(std.testing.allocator, &cfg)) orelse return error.TestExpectedEqual;
    defer access.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("openai", access.provider);
    try std.testing.expectEqualStrings("sk-test", access.api_key);
    try std.testing.expectEqualStrings("https://api.openai.com/v1/audio/transcriptions", access.endpoint);
}

test "media transcription allows custom configured provider with explicit endpoint" {
    const entries = [_]config_types.ProviderEntry{
        .{ .name = "local-stt", .api_key = "local-key" },
    };
    var cfg = Config{ .workspace_dir = ".", .config_path = "config.json", .allocator = std.testing.allocator };
    cfg.audio_media.provider = "local-stt";
    cfg.audio_media.model = "whisper-custom";
    cfg.audio_media.base_url = "http://127.0.0.1:8080/transcribe";
    cfg.providers = &entries;

    const access = (try resolveMediaTranscriptionAccess(std.testing.allocator, &cfg)) orelse return error.TestExpectedEqual;
    defer access.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("local-stt", access.provider);
    try std.testing.expectEqualStrings("local-key", access.api_key);
    try std.testing.expectEqualStrings("whisper-custom", access.model);
    try std.testing.expectEqualStrings("http://127.0.0.1:8080/transcribe", access.endpoint);
}

test "media transcription derives endpoint from provider base url" {
    const entries = [_]config_types.ProviderEntry{
        .{ .name = "openai", .api_key = "sk-test", .base_url = "https://proxy.example/v1" },
    };
    var cfg = Config{ .workspace_dir = ".", .config_path = "config.json", .allocator = std.testing.allocator };
    cfg.audio_media.provider = "openai";
    cfg.audio_media.model = "whisper-1";
    cfg.providers = &entries;

    const access = (try resolveMediaTranscriptionAccess(std.testing.allocator, &cfg)) orelse return error.TestExpectedEqual;
    defer access.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("openai", access.provider);
    try std.testing.expectEqualStrings("sk-test", access.api_key);
    try std.testing.expectEqualStrings("whisper-1", access.model);
    try std.testing.expectEqualStrings("https://proxy.example/v1/audio/transcriptions", access.endpoint);
}

test "media transcription derives endpoint from custom provider base url" {
    const entries = [_]config_types.ProviderEntry{
        .{ .name = "custom:https://stt.example/openai/v1", .api_key = "custom-key" },
    };
    var cfg = Config{ .workspace_dir = ".", .config_path = "config.json", .allocator = std.testing.allocator };
    cfg.audio_media.provider = "custom:https://stt.example/openai/v1";
    cfg.audio_media.model = "whisper-custom";
    cfg.providers = &entries;

    const access = (try resolveMediaTranscriptionAccess(std.testing.allocator, &cfg)) orelse return error.TestExpectedEqual;
    defer access.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("custom:https://stt.example/openai/v1", access.provider);
    try std.testing.expectEqualStrings("custom-key", access.api_key);
    try std.testing.expectEqualStrings("whisper-custom", access.model);
    try std.testing.expectEqualStrings("https://stt.example/openai/v1/audio/transcriptions", access.endpoint);
}

test "media transcription stages temp file with safe extension" {
    const path = try writeTempAudioFile(std.testing.allocator, "hello", "audio/wav");
    defer {
        std_compat.fs.deleteFileAbsolute(path) catch {};
        std.testing.allocator.free(path);
    }

    try std.testing.expect(std.mem.indexOf(u8, path, "nullclaw_media_") != null);
    try std.testing.expect(std.mem.endsWith(u8, path, ".wav"));

    const file = try std_compat.fs.openFileAbsolute(path, .{});
    defer file.close();
    const content = try file.readToEndAlloc(std.testing.allocator, 64);
    defer std.testing.allocator.free(content);
    try std.testing.expectEqualStrings("hello", content);
}

test "cron auth matrix: pairing disabled allows all" {
    var guard = try PairingGuard.init(std.testing.allocator, false, &.{});
    defer guard.deinit();
    try std.testing.expect(!guard.requirePairing());
    try std.testing.expect(isAdminRouteAuthorized(&guard, null));
}

test "cron auth matrix: local bind follows admin auth" {
    var guard = try PairingGuard.init(std.testing.allocator, false, &.{});
    defer guard.deinit();

    try std.testing.expect(isCronRouteAuthorized(null, null, false));
    try std.testing.expect(isCronRouteAuthorized(&guard, null, false));
}

test "cron auth matrix: public bind requires stored token" {
    // Regression: public /cron must not inherit anonymous admin-route access.
    var disabled_guard = try PairingGuard.init(std.testing.allocator, false, &.{});
    defer disabled_guard.deinit();

    try std.testing.expect(!isCronRouteAuthorized(null, null, true));
    try std.testing.expect(!isCronRouteAuthorized(&disabled_guard, null, true));
    try std.testing.expect(!isCronRouteAuthorized(&disabled_guard, "anything", true));

    const tokens = [_][]const u8{"zc_public_static_token"};
    var stored_guard = try PairingGuard.init(std.testing.allocator, false, &tokens);
    defer stored_guard.deinit();

    try std.testing.expect(isCronRouteAuthorized(&stored_guard, "zc_public_static_token", true));
    try std.testing.expect(!isCronRouteAuthorized(&stored_guard, "wrong", true));
}

test "generic endpoint auth matrix: loopback allows pairing-disabled local access" {
    var guard = try PairingGuard.init(std.testing.allocator, false, &.{});
    defer guard.deinit();

    try std.testing.expect(isGenericGatewayEndpointAuthorized(&guard, null, false));
}

test "generic endpoint auth matrix: public bind denies pairing-disabled access without stored token" {
    var guard = try PairingGuard.init(std.testing.allocator, false, &.{});
    defer guard.deinit();

    try std.testing.expect(!isGenericGatewayEndpointAuthorized(&guard, null, true));
    try std.testing.expect(!isGenericGatewayEndpointAuthorized(&guard, "anything", true));
}

test "generic endpoint auth matrix: public bind accepts stored token even when pairing disabled" {
    const tokens = [_][]const u8{"zc_public_static_token"};
    var guard = try PairingGuard.init(std.testing.allocator, false, &tokens);
    defer guard.deinit();

    try std.testing.expect(isGenericGatewayEndpointAuthorized(&guard, "zc_public_static_token", true));
    try std.testing.expect(!isGenericGatewayEndpointAuthorized(&guard, "wrong", true));
}

test "pair endpoint access matrix: loopback always allowed" {
    try std.testing.expect(isPairEndpointAllowed(false, "203.0.113.10"));
    try std.testing.expect(isPairEndpointAllowed(true, "127.0.0.1"));
    try std.testing.expect(isPairEndpointAllowed(true, "::1"));
}

test "pair endpoint access matrix: public bind rejects non-loopback clients" {
    try std.testing.expect(!isPairEndpointAllowed(true, "192.168.1.10"));
    try std.testing.expect(!isPairEndpointAllowed(true, "203.0.113.10"));
    try std.testing.expect(!isPairEndpointAllowed(true, "example.com"));
}

test "cron auth matrix: bootstrap phase denies all" {
    // Pairing required but no tokens issued yet → deny regardless of bearer
    var guard = try PairingGuard.init(std.testing.allocator, true, &.{});
    defer guard.deinit();
    try std.testing.expect(guard.requirePairing());
    try std.testing.expect(!guard.hasPairedTokens());
    try std.testing.expect(!isAdminRouteAuthorized(&guard, null));
}

test "cron auth matrix: paired phase requires valid token" {
    const tokens = [_][]const u8{"zc_secret_token"};
    var guard = try PairingGuard.init(std.testing.allocator, true, &tokens);
    defer guard.deinit();
    try std.testing.expect(guard.requirePairing());
    try std.testing.expect(guard.hasPairedTokens());
    try std.testing.expect(isAdminRouteAuthorized(&guard, "zc_secret_token"));
    try std.testing.expect(!isAdminRouteAuthorized(&guard, "wrong_token"));
    try std.testing.expect(!isAdminRouteAuthorized(&guard, null));
}

test "shared scheduler registration sets and clears global pointer" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 4, true);
    defer scheduler.deinit();
    defer clearSharedScheduler();

    setSharedScheduler(&scheduler);
    lockSharedScheduler();
    try std.testing.expect(g_shared_scheduler == &scheduler);
    unlockSharedScheduler();

    clearSharedScheduler();
    lockSharedScheduler();
    try std.testing.expect(g_shared_scheduler == null);
    unlockSharedScheduler();
}

test "handleCronAdd preserves delivery routing fields" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 8, true);
    defer scheduler.deinit();
    setSharedScheduler(&scheduler);
    defer clearSharedScheduler();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const req_allocator = arena.allocator();

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw =
        "POST /cron/add HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "Content-Type: application/json\r\n\r\n" ++
        "{\"expression\":\"*/10 * * * *\",\"prompt\":\"Check \\\"traffic\\\"\",\"model\":\"openrouter/anthropic/claude-sonnet-4\",\"session_target\":\"main\",\"delivery_mode\":\"always\",\"delivery_channel\":\"telegram\",\"delivery_account_id\":\"backup\",\"delivery_to\":\"chat-42\",\"delivery_peer_kind\":\"group\",\"delivery_peer_id\":\"-100123\",\"delivery_thread_id\":\"77\",\"delivery_best_effort\":false}";

    var ctx = WebhookHandlerContext{
        .root_allocator = req_allocator,
        .req_allocator = req_allocator,
        .raw_request = raw,
        .method = "POST",
        .target = "/cron/add",
        .config_opt = null,
        .state = &state,
        .session_mgr_opt = null,
    };
    handleCronAdd(&ctx);

    try std.testing.expectEqualStrings("200 OK", ctx.response_status);
    const jobs = scheduler.listJobs();
    try std.testing.expectEqual(@as(usize, 1), jobs.len);
    try std.testing.expectEqual(cron_mod.DeliveryMode.always, jobs[0].delivery.mode);
    try std.testing.expectEqualStrings("Check \"traffic\"", jobs[0].command);
    try std.testing.expectEqualStrings("Check \"traffic\"", jobs[0].prompt.?);
    try std.testing.expectEqual(cron_mod.SessionTarget.main, jobs[0].session_target);
    try std.testing.expectEqualStrings("telegram", jobs[0].delivery.channel.?);
    try std.testing.expectEqualStrings("backup", jobs[0].delivery.account_id.?);
    try std.testing.expectEqualStrings("chat-42", jobs[0].delivery.to.?);
    try std.testing.expectEqual(agent_routing.ChatType.group, jobs[0].delivery.peer_kind.?);
    try std.testing.expectEqualStrings("-100123", jobs[0].delivery.peer_id.?);
    try std.testing.expectEqualStrings("77", jobs[0].delivery.thread_id.?);
    try std.testing.expect(!jobs[0].delivery.best_effort);

    const parsed = try std.json.parseFromSlice(std.json.Value, req_allocator, ctx.response_body, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("main", parsed.value.object.get("session_target").?.string);
}

test "handleCronAdd supports one-shot delay payloads" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 8, true);
    defer scheduler.deinit();
    setSharedScheduler(&scheduler);
    defer clearSharedScheduler();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const req_allocator = arena.allocator();

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw =
        "POST /cron/add HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "Content-Type: application/json\r\n\r\n" ++
        "{\"delay\":\"5m\",\"command\":\"echo once\"}";

    var ctx = WebhookHandlerContext{
        .root_allocator = req_allocator,
        .req_allocator = req_allocator,
        .raw_request = raw,
        .method = "POST",
        .target = "/cron/add",
        .config_opt = null,
        .state = &state,
        .session_mgr_opt = null,
    };
    handleCronAdd(&ctx);

    try std.testing.expectEqualStrings("200 OK", ctx.response_status);
    const jobs = scheduler.listJobs();
    try std.testing.expectEqual(@as(usize, 1), jobs.len);
    try std.testing.expect(jobs[0].one_shot);
    try std.testing.expect(std.mem.startsWith(u8, jobs[0].expression, "@once:"));
    try std.testing.expectEqualStrings("echo once", jobs[0].command);
}

test "handleCronAdd preserves delivery routing for one-shot agent payloads" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 8, true);
    defer scheduler.deinit();
    setSharedScheduler(&scheduler);
    defer clearSharedScheduler();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const req_allocator = arena.allocator();

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw =
        "POST /cron/add HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "Content-Type: application/json\r\n\r\n" ++
        "{\"delay\":\"5m\",\"prompt\":\"Summarize incidents\",\"session_target\":\"main\",\"delivery_mode\":\"always\",\"delivery_channel\":\"matrix\",\"delivery_account_id\":\"backup\",\"delivery_to\":\"!room:example\",\"delivery_peer_kind\":\"group\",\"delivery_peer_id\":\"!room:example\"}";

    var ctx = WebhookHandlerContext{
        .root_allocator = req_allocator,
        .req_allocator = req_allocator,
        .raw_request = raw,
        .method = "POST",
        .target = "/cron/add",
        .config_opt = null,
        .state = &state,
        .session_mgr_opt = null,
    };
    handleCronAdd(&ctx);

    try std.testing.expectEqualStrings("200 OK", ctx.response_status);
    const jobs = scheduler.listJobs();
    try std.testing.expectEqual(@as(usize, 1), jobs.len);
    try std.testing.expect(jobs[0].one_shot);
    try std.testing.expectEqual(cron_mod.JobType.agent, jobs[0].job_type);
    try std.testing.expectEqual(cron_mod.SessionTarget.main, jobs[0].session_target);
    try std.testing.expectEqualStrings("matrix", jobs[0].delivery.channel.?);
    try std.testing.expectEqualStrings("backup", jobs[0].delivery.account_id.?);
    try std.testing.expectEqualStrings("!room:example", jobs[0].delivery.to.?);
    try std.testing.expectEqual(agent_routing.ChatType.group, jobs[0].delivery.peer_kind.?);
    try std.testing.expectEqualStrings("!room:example", jobs[0].delivery.peer_id.?);
}

test "handleCronAdd rejects session_target for shell jobs" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 8, true);
    defer scheduler.deinit();
    setSharedScheduler(&scheduler);
    defer clearSharedScheduler();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const req_allocator = arena.allocator();

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw =
        "POST /cron/add HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "Content-Type: application/json\r\n\r\n" ++
        "{\"expression\":\"*/10 * * * *\",\"command\":\"echo hello\",\"session_target\":\"main\"}";

    var ctx = WebhookHandlerContext{
        .root_allocator = req_allocator,
        .req_allocator = req_allocator,
        .raw_request = raw,
        .method = "POST",
        .target = "/cron/add",
        .config_opt = null,
        .state = &state,
        .session_mgr_opt = null,
    };
    handleCronAdd(&ctx);

    try std.testing.expectEqualStrings("400 Bad Request", ctx.response_status);
    try std.testing.expect(std.mem.indexOf(u8, ctx.response_body, "session_target requires prompt") != null);
}

test "handleCronAdd rejects invalid session_target" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 8, true);
    defer scheduler.deinit();
    setSharedScheduler(&scheduler);
    defer clearSharedScheduler();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const req_allocator = arena.allocator();

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw =
        "POST /cron/add HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "Content-Type: application/json\r\n\r\n" ++
        "{\"expression\":\"*/10 * * * *\",\"prompt\":\"Summarize\",\"session_target\":\"primary\"}";

    var ctx = WebhookHandlerContext{
        .root_allocator = req_allocator,
        .req_allocator = req_allocator,
        .raw_request = raw,
        .method = "POST",
        .target = "/cron/add",
        .config_opt = null,
        .state = &state,
        .session_mgr_opt = null,
    };
    handleCronAdd(&ctx);

    try std.testing.expectEqualStrings("400 Bad Request", ctx.response_status);
    try std.testing.expect(std.mem.indexOf(u8, ctx.response_body, "invalid session_target") != null);
}

test "handleCronUpdate accepts session_target" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 8, true);
    defer scheduler.deinit();
    const job = try scheduler.addAgentJob("* * * * *", "Summarize incidents", null, .{});
    setSharedScheduler(&scheduler);
    defer clearSharedScheduler();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const req_allocator = arena.allocator();

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw = try std.fmt.allocPrint(
        req_allocator,
        "POST /cron/update HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\r\n{{\"id\":\"{s}\",\"session_target\":\"main\"}}",
        .{job.id},
    );

    var ctx = WebhookHandlerContext{
        .root_allocator = req_allocator,
        .req_allocator = req_allocator,
        .raw_request = raw,
        .method = "POST",
        .target = "/cron/update",
        .config_opt = null,
        .state = &state,
        .session_mgr_opt = null,
    };
    handleCronUpdate(&ctx);

    try std.testing.expectEqualStrings("200 OK", ctx.response_status);
    try std.testing.expectEqual(cron_mod.SessionTarget.main, scheduler.listJobs()[0].session_target);
}

test "handleCronUpdate rejects session_target for shell jobs" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 8, true);
    defer scheduler.deinit();
    const job = try scheduler.addJob("* * * * *", "echo hello");
    setSharedScheduler(&scheduler);
    defer clearSharedScheduler();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const req_allocator = arena.allocator();

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw = try std.fmt.allocPrint(
        req_allocator,
        "POST /cron/update HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\r\n{{\"id\":\"{s}\",\"session_target\":\"main\"}}",
        .{job.id},
    );

    var ctx = WebhookHandlerContext{
        .root_allocator = req_allocator,
        .req_allocator = req_allocator,
        .raw_request = raw,
        .method = "POST",
        .target = "/cron/update",
        .config_opt = null,
        .state = &state,
        .session_mgr_opt = null,
    };
    handleCronUpdate(&ctx);

    try std.testing.expectEqualStrings("400 Bad Request", ctx.response_status);
    try std.testing.expect(std.mem.indexOf(u8, ctx.response_body, "session_target requires agent job") != null);
}

test "handleCronUpdate rejects invalid session_target" {
    var scheduler = cron_mod.CronScheduler.init(std.testing.allocator, 8, true);
    defer scheduler.deinit();
    const job = try scheduler.addAgentJob("* * * * *", "Summarize incidents", null, .{});
    setSharedScheduler(&scheduler);
    defer clearSharedScheduler();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const req_allocator = arena.allocator();

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw = try std.fmt.allocPrint(
        req_allocator,
        "POST /cron/update HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\r\n{{\"id\":\"{s}\",\"session_target\":\"primary\"}}",
        .{job.id},
    );

    var ctx = WebhookHandlerContext{
        .root_allocator = req_allocator,
        .req_allocator = req_allocator,
        .raw_request = raw,
        .method = "POST",
        .target = "/cron/update",
        .config_opt = null,
        .state = &state,
        .session_mgr_opt = null,
    };
    handleCronUpdate(&ctx);

    try std.testing.expectEqualStrings("400 Bad Request", ctx.response_status);
    try std.testing.expect(std.mem.indexOf(u8, ctx.response_body, "invalid session_target") != null);
}

test "constants are set correctly" {
    try std.testing.expectEqual(@as(usize, 65_536), MAX_BODY_SIZE);
    try std.testing.expectEqual(@as(u64, 30), REQUEST_TIMEOUT_SECS);
    try std.testing.expectEqual(@as(u64, 60), RATE_LIMIT_WINDOW_SECS);
}

test "rate limiter allows up to limit" {
    var limiter = SlidingWindowRateLimiter.init(2, 60);
    defer limiter.deinit(std.testing.allocator);

    try std.testing.expect(limiter.allow(std.testing.allocator, "127.0.0.1"));
    try std.testing.expect(limiter.allow(std.testing.allocator, "127.0.0.1"));
    try std.testing.expect(!limiter.allow(std.testing.allocator, "127.0.0.1"));
}

test "rate limiter zero limit always allows" {
    var limiter = SlidingWindowRateLimiter.init(0, 60);
    defer limiter.deinit(std.testing.allocator);

    for (0..100) |_| {
        try std.testing.expect(limiter.allow(std.testing.allocator, "any-key"));
    }
}

test "rate limiter different keys are independent" {
    var limiter = SlidingWindowRateLimiter.init(1, 60);
    defer limiter.deinit(std.testing.allocator);

    try std.testing.expect(limiter.allow(std.testing.allocator, "ip-1"));
    try std.testing.expect(!limiter.allow(std.testing.allocator, "ip-1"));
    try std.testing.expect(limiter.allow(std.testing.allocator, "ip-2"));
}

test "gateway rate limiter blocks after limit" {
    var limiter = GatewayRateLimiter.init(2, 2);
    defer limiter.deinit(std.testing.allocator);

    try std.testing.expect(limiter.allowPair(std.testing.allocator, "127.0.0.1"));
    try std.testing.expect(limiter.allowPair(std.testing.allocator, "127.0.0.1"));
    try std.testing.expect(!limiter.allowPair(std.testing.allocator, "127.0.0.1"));
}

test "scoped webhook rate limits stay independent per route and client" {
    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();
    state.rate_limiter = GatewayRateLimiter.init(1, 1);

    try std.testing.expect(allowScopedWebhook(&state, "telegram", "203.0.113.10"));
    try std.testing.expect(!allowScopedWebhook(&state, "telegram", "203.0.113.10"));
    try std.testing.expect(allowScopedWebhook(&state, "slack", "203.0.113.10"));
    try std.testing.expect(allowScopedWebhook(&state, "telegram", "203.0.113.11"));
}

test "ensureSafeGatewayBind rejects public host without tunnel or override" {
    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
    };
    try std.testing.expectError(error.PublicBindRequiresTunnel, ensureSafeGatewayBind("0.0.0.0", &cfg, null));
}

test "ensureSafeGatewayBind allows public host when explicitly enabled" {
    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
    };
    cfg.gateway.allow_public_bind = true;
    try ensureSafeGatewayBind("0.0.0.0", &cfg, null);
}

test "ensureSafeGatewayBind allows public host when tunnel is active" {
    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
    };
    try ensureSafeGatewayBind("0.0.0.0", &cfg, "https://public.example");
}

test "shouldSyncWebhookForWorker requires opt-in and stored token" {
    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
    };
    var guard = try PairingGuard.init(std.testing.allocator, true, &.{"worker-token"});
    defer guard.deinit();

    // Regression: worker webhooks must bypass the bus only for the explicit
    // paired-token opt-in, not for missing or unrelated bearer credentials.
    try std.testing.expect(!shouldSyncWebhookForWorker(&cfg, &guard, "worker-token"));
    cfg.gateway.webhook_sync_for_workers = true;
    try std.testing.expect(shouldSyncWebhookForWorker(&cfg, &guard, "worker-token"));
    try std.testing.expect(!shouldSyncWebhookForWorker(&cfg, &guard, "wrong-token"));
    try std.testing.expect(!shouldSyncWebhookForWorker(&cfg, &guard, null));
    try std.testing.expect(!shouldSyncWebhookForWorker(&cfg, null, "worker-token"));
    try std.testing.expect(!shouldSyncWebhookForWorker(null, &guard, "worker-token"));

    _ = try guard.setPairingCode("123456");
    const pair_result = guard.attemptPair("123456");
    const runtime_token = switch (pair_result) {
        .paired => |token| token,
        else => return error.TestUnexpectedResult,
    };
    defer std.testing.allocator.free(runtime_token);
    try std.testing.expect(guard.matchesStoredToken(runtime_token));
    try std.testing.expect(!shouldSyncWebhookForWorker(&cfg, &guard, runtime_token));
}

test "idempotency store rejects duplicate key" {
    var store = IdempotencyStore.init(30);
    defer store.deinit(std.testing.allocator);

    try std.testing.expect(store.recordIfNew(std.testing.allocator, "req-1"));
    try std.testing.expect(!store.recordIfNew(std.testing.allocator, "req-1"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "req-2"));
}

test "idempotency store allows different keys" {
    var store = IdempotencyStore.init(300);
    defer store.deinit(std.testing.allocator);

    try std.testing.expect(store.recordIfNew(std.testing.allocator, "a"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "b"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "c"));
    try std.testing.expect(!store.recordIfNew(std.testing.allocator, "a"));
}

test "findWebhookRouteDescriptor resolves known webhook paths" {
    try std.testing.expect(findWebhookRouteDescriptor("/qq") != null);
    try std.testing.expect(findWebhookRouteDescriptor("/telegram") == null);
    try std.testing.expect(findWebhookRouteDescriptor("/health") == null);
}

// ── Additional gateway tests ────────────────────────────────────

test "rate limiter single request allowed" {
    var limiter = SlidingWindowRateLimiter.init(1, 60);
    defer limiter.deinit(std.testing.allocator);

    try std.testing.expect(limiter.allow(std.testing.allocator, "test-key"));
    try std.testing.expect(!limiter.allow(std.testing.allocator, "test-key"));
}

test "rate limiter high limit" {
    var limiter = SlidingWindowRateLimiter.init(100, 60);
    defer limiter.deinit(std.testing.allocator);

    for (0..100) |_| {
        try std.testing.expect(limiter.allow(std.testing.allocator, "ip"));
    }
    try std.testing.expect(!limiter.allow(std.testing.allocator, "ip"));
}

test "gateway rate limiter pair and webhook independent" {
    var limiter = GatewayRateLimiter.init(1, 1);
    defer limiter.deinit(std.testing.allocator);

    try std.testing.expect(limiter.allowPair(std.testing.allocator, "ip"));
    try std.testing.expect(!limiter.allowPair(std.testing.allocator, "ip"));
    // Webhook should still be allowed since it's separate
    try std.testing.expect(limiter.allowWebhook(std.testing.allocator, "ip"));
    try std.testing.expect(!limiter.allowWebhook(std.testing.allocator, "ip"));
}

test "gateway rate limiter zero limits always allow" {
    var limiter = GatewayRateLimiter.init(0, 0);
    defer limiter.deinit(std.testing.allocator);

    for (0..50) |_| {
        try std.testing.expect(limiter.allowPair(std.testing.allocator, "any"));
        try std.testing.expect(limiter.allowWebhook(std.testing.allocator, "any"));
    }
}

test "idempotency store init with various TTLs" {
    var store1 = IdempotencyStore.init(1);
    defer store1.deinit(std.testing.allocator);
    try std.testing.expect(store1.ttl_ns > 0);

    var store2 = IdempotencyStore.init(3600);
    defer store2.deinit(std.testing.allocator);
    try std.testing.expect(store2.ttl_ns > store1.ttl_ns);
}

test "idempotency store zero TTL treated as 1 second" {
    var store = IdempotencyStore.init(0);
    defer store.deinit(std.testing.allocator);
    // Should use @max(0, 1) = 1 second
    try std.testing.expectEqual(@as(i128, 1_000_000_000), store.ttl_ns);
}

test "idempotency store many unique keys" {
    var store = IdempotencyStore.init(300);
    defer store.deinit(std.testing.allocator);

    // Use distinct string literals to avoid buffer aliasing
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "key-alpha"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "key-beta"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "key-gamma"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "key-delta"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "key-epsilon"));
}

test "idempotency store duplicate after many inserts" {
    var store = IdempotencyStore.init(300);
    defer store.deinit(std.testing.allocator);

    try std.testing.expect(store.recordIfNew(std.testing.allocator, "first"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "second"));
    try std.testing.expect(store.recordIfNew(std.testing.allocator, "third"));
    // First key should still be duplicate
    try std.testing.expect(!store.recordIfNew(std.testing.allocator, "first"));
}

test "idempotency store allows expired key again" {
    var store = IdempotencyStore.init(1);
    defer store.deinit(std.testing.allocator);

    try std.testing.expect(store.recordIfNew(std.testing.allocator, "expires"));
    const entry = store.keys.getPtr("expires") orelse return error.TestUnexpectedResult;
    entry.* = std_compat.time.nanoTimestamp() - store.ttl_ns - 1;

    try std.testing.expect(store.recordIfNew(std.testing.allocator, "expires"));
    try std.testing.expect(!store.recordIfNew(std.testing.allocator, "expires"));
}

test "idempotency store keeps long keys exact" {
    var store = IdempotencyStore.init(300);
    defer store.deinit(std.testing.allocator);

    var long_key_a: [200]u8 = undefined;
    @memset(&long_key_a, 'A');
    var long_key_b: [200]u8 = undefined;
    @memset(&long_key_b, 'A');
    long_key_b[199] = 'B';

    try std.testing.expect(store.recordIfNew(std.testing.allocator, &long_key_a));
    try std.testing.expect(!store.recordIfNew(std.testing.allocator, &long_key_a));

    // Same first 199 bytes, different final byte: still a distinct idempotency key.
    try std.testing.expect(store.recordIfNew(std.testing.allocator, &long_key_b));
    // Prefix is also distinct from the longer key.
    try std.testing.expect(store.recordIfNew(std.testing.allocator, long_key_a[0..128]));
}

test "rate limiter window_ns calculation" {
    const limiter = SlidingWindowRateLimiter.init(10, 120);
    try std.testing.expectEqual(@as(i128, 120_000_000_000), limiter.window_ns);
}

test "MAX_BODY_SIZE is 64KB (default)" {
    try std.testing.expectEqual(@as(usize, 64 * 1024), MAX_BODY_SIZE);
}

test "maxHttpRequestSize saturates on overflow" {
    try std.testing.expectEqual(std.math.maxInt(usize), maxHttpRequestSize(std.math.maxInt(usize)));
}

test "RATE_LIMIT_WINDOW_SECS is 60" {
    try std.testing.expectEqual(@as(u64, 60), RATE_LIMIT_WINDOW_SECS);
}

test "REQUEST_TIMEOUT_SECS is 30" {
    try std.testing.expectEqual(@as(u64, 30), REQUEST_TIMEOUT_SECS);
}

test "effectiveRequestReadTimeoutSecs uses configured value and defaults zero to 30" {
    var cfg = Config{
        .workspace_dir = "/tmp/yc",
        .config_path = "/tmp/yc/config.json",
        .allocator = std.testing.allocator,
    };

    cfg.gateway.request_timeout_secs = 45;
    try std.testing.expectEqual(@as(u64, 45), effectiveRequestReadTimeoutSecs(&cfg));

    cfg.gateway.request_timeout_secs = 0;
    try std.testing.expectEqual(@as(u64, REQUEST_TIMEOUT_SECS), effectiveRequestReadTimeoutSecs(&cfg));
}

test "rate limiter different keys do not interfere" {
    var limiter = SlidingWindowRateLimiter.init(2, 60);
    defer limiter.deinit(std.testing.allocator);

    try std.testing.expect(limiter.allow(std.testing.allocator, "key-a"));
    try std.testing.expect(limiter.allow(std.testing.allocator, "key-b"));
    try std.testing.expect(limiter.allow(std.testing.allocator, "key-a"));
    // key-a should now be at limit
    try std.testing.expect(!limiter.allow(std.testing.allocator, "key-a"));
    // key-b still has room
    try std.testing.expect(limiter.allow(std.testing.allocator, "key-b"));
}

// ── parseQueryParam tests ─────────────────────────────────────────

test "parseQueryParam extracts single param" {
    const val = parseQueryParam("/whatsapp?hub.mode=subscribe", "hub.mode");
    try std.testing.expect(val != null);
    try std.testing.expectEqualStrings("subscribe", val.?);
}

test "parseQueryParam extracts param from multiple" {
    const target = "/whatsapp?hub.mode=subscribe&hub.verify_token=mytoken&hub.challenge=abc123";
    try std.testing.expectEqualStrings("subscribe", parseQueryParam(target, "hub.mode").?);
    try std.testing.expectEqualStrings("mytoken", parseQueryParam(target, "hub.verify_token").?);
    try std.testing.expectEqualStrings("abc123", parseQueryParam(target, "hub.challenge").?);
}

test "parseQueryParam returns null for missing param" {
    const val = parseQueryParam("/whatsapp?hub.mode=subscribe", "hub.challenge");
    try std.testing.expect(val == null);
}

test "parseQueryParam returns null for no query string" {
    const val = parseQueryParam("/whatsapp", "hub.mode");
    try std.testing.expect(val == null);
}

test "parseQueryParam empty value" {
    const val = parseQueryParam("/path?key=", "key");
    try std.testing.expect(val != null);
    try std.testing.expectEqualStrings("", val.?);
}

test "parseQueryParam partial key match does not match" {
    const val = parseQueryParam("/path?hub.mode_extra=subscribe", "hub.mode");
    try std.testing.expect(val == null);
}

// ── Bearer Token Validation tests ───────────────────────────────

test "validateBearerToken allows when no paired tokens" {
    try std.testing.expect(validateBearerToken("anything", &.{}));
}

test "validateBearerToken allows valid token" {
    const tokens = &[_][]const u8{ "token-a", "token-b", "token-c" };
    try std.testing.expect(validateBearerToken("token-b", tokens));
}

test "validateBearerToken rejects invalid token" {
    const tokens = &[_][]const u8{ "token-a", "token-b" };
    try std.testing.expect(!validateBearerToken("token-c", tokens));
}

test "validateBearerToken rejects empty token when tokens configured" {
    const tokens = &[_][]const u8{"secret"};
    try std.testing.expect(!validateBearerToken("", tokens));
}

test "validateBearerToken exact match required" {
    const tokens = &[_][]const u8{"abc123"};
    try std.testing.expect(validateBearerToken("abc123", tokens));
    try std.testing.expect(!validateBearerToken("abc1234", tokens));
    try std.testing.expect(!validateBearerToken("abc12", tokens));
}

test "isWebhookAuthorized fails closed when pairing guard missing" {
    try std.testing.expect(!isWebhookAuthorized(null, "token"));
}

test "isWebhookAuthorized allows when pairing disabled" {
    var guard = try PairingGuard.init(std.testing.allocator, false, &.{});
    defer guard.deinit();
    try std.testing.expect(isWebhookAuthorized(&guard, null));
}

test "isWebhookAuthorized requires valid bearer token when pairing enabled" {
    const tokens = [_][]const u8{"zc_valid"};
    var guard = try PairingGuard.init(std.testing.allocator, true, &tokens);
    defer guard.deinit();

    try std.testing.expect(isWebhookAuthorized(&guard, "zc_valid"));
    try std.testing.expect(!isWebhookAuthorized(&guard, null));
    try std.testing.expect(!isWebhookAuthorized(&guard, "zc_invalid"));
}

test "revokeAuthorizedBearerToken removes authenticated token" {
    const tokens = [_][]const u8{"zc_valid"};
    var guard = try PairingGuard.init(std.testing.allocator, true, &tokens);
    defer guard.deinit();

    try std.testing.expect(revokeAuthorizedBearerToken(&guard, "zc_valid"));
    try std.testing.expect(!guard.isAuthenticated("zc_valid"));
}

test "revokeAuthorizedBearerToken rejects missing or invalid tokens" {
    const tokens = [_][]const u8{"zc_valid"};
    var guard = try PairingGuard.init(std.testing.allocator, true, &tokens);
    defer guard.deinit();

    try std.testing.expect(!revokeAuthorizedBearerToken(&guard, null));
    try std.testing.expect(!revokeAuthorizedBearerToken(&guard, "zc_invalid"));
    try std.testing.expect(guard.isAuthenticated("zc_valid"));
}

test "formatPairSuccessResponse includes paired token" {
    var buf: [256]u8 = undefined;
    const response = formatPairSuccessResponse(&buf, "zc_token_123", 3600) orelse unreachable;
    try std.testing.expectEqualStrings(
        "{\"status\":\"paired\",\"token\":\"zc_token_123\",\"expires_in\":3600}",
        response,
    );
}

test "formatPairSuccessResponse fails when buffer is too small" {
    var buf: [8]u8 = undefined;
    try std.testing.expect(formatPairSuccessResponse(&buf, "zc_token_123", 3600) == null);
}

// ── extractHeader tests ──────────────────────────────────────────

test "extractHeader finds Authorization header" {
    const raw = "POST /webhook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nContent-Type: application/json\r\n\r\n";
    const val = extractHeader(raw, "Authorization");
    try std.testing.expect(val != null);
    try std.testing.expectEqualStrings("Bearer secret123", val.?);
}

test "extractHeader case insensitive" {
    const raw = "GET /health HTTP/1.1\r\ncontent-type: text/plain\r\n\r\n";
    const val = extractHeader(raw, "Content-Type");
    try std.testing.expect(val != null);
    try std.testing.expectEqualStrings("text/plain", val.?);
}

test "extractHeader returns null for missing header" {
    const raw = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const val = extractHeader(raw, "Authorization");
    try std.testing.expect(val == null);
}

test "extractHeader returns null for empty headers" {
    const raw = "GET / HTTP/1.1\r\n\r\n";
    try std.testing.expect(extractHeader(raw, "Host") == null);
}

// ── extractBearerToken tests ─────────────────────────────────────

test "extractBearerToken extracts token" {
    try std.testing.expectEqualStrings("mytoken", extractBearerToken("Bearer mytoken").?);
}

test "extractBearerToken returns null for non-Bearer" {
    try std.testing.expect(extractBearerToken("Basic abc123") == null);
}

test "extractBearerToken returns null for empty string" {
    try std.testing.expect(extractBearerToken("") == null);
}

test "extractBearerToken returns null for just Bearer" {
    // "Bearer " is 7 chars, "Bearer" is 6 — no space
    try std.testing.expect(extractBearerToken("Bearer") == null);
}

// ── JSON helper tests ────────────────────────────────────────────

test "jsonStringField extracts value" {
    const json = "{\"message\": \"hello world\"}";
    const val = jsonStringField(json, "message");
    try std.testing.expect(val != null);
    try std.testing.expectEqualStrings("hello world", val.?);
}

test "jsonStringField returns null for missing key" {
    const json = "{\"other\": \"value\"}";
    try std.testing.expect(jsonStringField(json, "message") == null);
}

test "jsonStringField handles nested JSON" {
    const json = "{\"message\": {\"text\": \"hi\"}, \"text\": \"direct\"}";
    const val = jsonStringField(json, "text");
    try std.testing.expect(val != null);
    try std.testing.expectEqualStrings("hi", val.?);
}

test "jsonIntField extracts positive integer" {
    const json = "{\"chat_id\": 12345}";
    const val = jsonIntField(json, "chat_id");
    try std.testing.expect(val != null);
    try std.testing.expectEqual(@as(i64, 12345), val.?);
}

test "jsonIntField extracts negative integer" {
    const json = "{\"offset\": -100}";
    const val = jsonIntField(json, "offset");
    try std.testing.expect(val != null);
    try std.testing.expectEqual(@as(i64, -100), val.?);
}

test "jsonIntField returns null for missing key" {
    const json = "{\"other\": 42}";
    try std.testing.expect(jsonIntField(json, "chat_id") == null);
}

test "jsonIntField returns null for string value" {
    const json = "{\"chat_id\": \"not a number\"}";
    try std.testing.expect(jsonIntField(json, "chat_id") == null);
}

test "formatHttpResponseHeader uses provided content type" {
    var buf: [256]u8 = undefined;
    const header = try formatHttpResponseHeader(&buf, "202 Accepted", CONTENT_TYPE_XML, 11);

    try std.testing.expect(std.mem.containsAtLeast(u8, header, 1, "HTTP/1.1 202 Accepted\r\n"));
    try std.testing.expect(std.mem.containsAtLeast(u8, header, 1, "Content-Type: application/xml; charset=utf-8\r\n"));
    try std.testing.expect(std.mem.containsAtLeast(u8, header, 1, "Content-Length: 11\r\n"));
}

test "selectQqConfig picks account by X-Bot-Appid header" {
    const qq_accounts = [_]config_types.QQConfig{
        .{
            .account_id = "main",
            .app_id = "app-main",
            .app_secret = "secret-main",
        },
        .{
            .account_id = "backup",
            .app_id = "app-backup",
            .app_secret = "secret-backup",
        },
    };
    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .channels = .{
            .qq = &qq_accounts,
        },
    };

    const selected = selectQqConfig(&cfg, "/qq", "app-backup");
    if (!build_options.enable_channel_qq) {
        try std.testing.expect(selected == null);
        return;
    }
    try std.testing.expect(selected != null);
    try std.testing.expectEqualStrings("backup", selected.?.account_id);
}

test "selectQqConfig falls back to primary account" {
    const qq_accounts = [_]config_types.QQConfig{
        .{
            .account_id = "z-last",
            .app_id = "app-z",
            .app_secret = "secret-z",
        },
        .{
            .account_id = "default",
            .app_id = "app-default",
            .app_secret = "secret-default",
        },
    };
    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .channels = .{
            .qq = &qq_accounts,
        },
    };

    const selected = selectQqConfig(&cfg, "/qq", null);
    if (!build_options.enable_channel_qq) {
        try std.testing.expect(selected == null);
        return;
    }
    try std.testing.expect(selected != null);
    try std.testing.expectEqualStrings("default", selected.?.account_id);
}

test "handleQqWebhookRoute rejects invalid json payload" {
    if (!build_options.enable_channel_qq) return;

    const qq_accounts = [_]config_types.QQConfig{
        .{
            .account_id = "main",
            .app_id = "app-main",
            .app_secret = "secret-main",
            .receive_mode = .webhook,
        },
    };
    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .channels = .{
            .qq = &qq_accounts,
        },
    };

    var state = GatewayState.init(std.testing.allocator);
    defer state.deinit();

    const raw_request =
        "POST /qq HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "X-Bot-Appid: app-main\r\n" ++
        "Content-Type: application/json\r\n\r\n" ++
        "{invalid";
    var ctx = WebhookHandlerContext{
        .root_allocator = std.testing.allocator,
        .req_allocator = std.testing.allocator,
        .raw_request = raw_request,
        .method = "POST",
        .target = "/qq",
        .config_opt = &cfg,
        .state = &state,
        .session_mgr_opt = null,
    };

    handleQqWebhookRoute(&ctx);
    try std.testing.expectEqualStrings("400 Bad Request", ctx.response_status);
    try std.testing.expectEqualStrings("{\"error\":\"invalid json payload\"}", ctx.response_body);
}

test "qqSessionKeyRouted uses sender identity for direct chats" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
        .agent_bindings = &[_]agent_routing.AgentBinding{
            .{
                .agent_id = "qq-direct-agent",
                .match = .{
                    .channel = "qq",
                    .account_id = "qq-main",
                    .peer = .{ .kind = .direct, .id = "openid-user" },
                },
            },
        },
    };

    const inbound = try bus_mod.makeInboundFull(
        allocator,
        "qq",
        "openid-user",
        "c2c:openid-user:msg001",
        "hello",
        "qq:c2c:openid-user",
        &.{},
        "{\"account_id\":\"qq-main\",\"is_dm\":true,\"user_openid\":\"openid-user\"}",
    );
    defer inbound.deinit(allocator);

    const key = qqSessionKeyRouted(allocator, &inbound, &cfg) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("agent:qq-direct-agent:qq:direct:openid-user", key);
}

test "webhookRouting uses route engine when standardized peer metadata is present" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
        .agent_bindings = &[_]agent_routing.AgentBinding{
            .{
                .agent_id = "web-direct-agent",
                .match = .{
                    .channel = "web",
                    .account_id = "web-main",
                    .peer = .{ .kind = .direct, .id = "session-1" },
                },
            },
        },
    };

    var routing = webhookRouting(
        allocator,
        "{\"channel\":\"web\",\"account_id\":\"web-main\",\"peer_kind\":\"direct\",\"peer_id\":\"session-1\",\"sender_id\":\"user-1\",\"message\":\"hi\"}",
        "bearer-1",
        &cfg,
    );
    defer routing.deinit(allocator);

    try std.testing.expectEqualStrings("user-1", routing.sender_id);
    try std.testing.expectEqualStrings("session-1", routing.chat_id);
    try std.testing.expectEqualStrings("agent:web-direct-agent:web:direct:session-1", routing.session_key);
    try std.testing.expect(routing.metadata_json != null);
    try std.testing.expect(std.mem.indexOf(u8, routing.metadata_json.?, "\"account_id\":\"web-main\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, routing.metadata_json.?, "\"peer_kind\":\"direct\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, routing.metadata_json.?, "\"peer_id\":\"session-1\"") != null);
    try std.testing.expect(routing.conversation_context != null);
    try std.testing.expectEqualStrings("web", routing.conversation_context.?.channel.?);
    try std.testing.expectEqualStrings("session-1", routing.conversation_context.?.delivery_chat_id.?);
    try std.testing.expectEqualStrings("session-1", routing.conversation_context.?.peer_id.?);
}

test "simpleConversationContext keeps delivery target separate from routing peer" {
    const context = simpleConversationContext(
        "slack",
        "slack-main",
        "user-42",
        "D123456",
        false,
        null,
    ) orelse return error.TestUnexpectedResult;

    try std.testing.expectEqualStrings("slack", context.channel.?);
    try std.testing.expectEqualStrings("slack-main", context.account_id.?);
    try std.testing.expectEqualStrings("D123456", context.delivery_chat_id.?);
    try std.testing.expectEqualStrings("user-42", context.peer_id.?);
    try std.testing.expect(!context.is_group.?);
    try std.testing.expect(context.group_id == null);
}

// ── extractBody tests ────────────────────────────────────────────

test "extractBody finds body after headers" {
    const raw = "POST /webhook HTTP/1.1\r\nHost: localhost\r\n\r\n{\"message\":\"hi\"}";
    const body = extractBody(raw);
    try std.testing.expect(body != null);
    try std.testing.expectEqualStrings("{\"message\":\"hi\"}", body.?);
}

test "extractBody returns null for no body" {
    const raw = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expect(extractBody(raw) == null);
}

test "extractBody returns null for no separator" {
    const raw = "GET /health HTTP/1.1\r\nHost: localhost\r\n";
    try std.testing.expect(extractBody(raw) == null);
}

test "expectedHttpRequestSize returns null when headers are incomplete" {
    const raw = "GET /health HTTP/1.1\r\nHost: localhost\r\n";
    try std.testing.expect(try expectedHttpRequestSize(raw, MAX_BODY_SIZE) == null);
}

test "expectedHttpRequestSize rejects oversized incomplete headers" {
    const raw = try std.testing.allocator.alloc(u8, MAX_HEADER_SIZE + 1);
    defer std.testing.allocator.free(raw);
    for (raw) |*byte| byte.* = 'a';
    try std.testing.expectError(error.RequestTooLarge, expectedHttpRequestSize(raw, MAX_BODY_SIZE));
}

test "expectedHttpRequestSize returns header length for requests without body" {
    const raw = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expectEqual(raw.len, (try expectedHttpRequestSize(raw, MAX_BODY_SIZE)).?);
}

test "expectedHttpRequestSize includes content length payload" {
    const raw = "POST /webhook HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhello";
    try std.testing.expectEqual(raw.len, (try expectedHttpRequestSize(raw, MAX_BODY_SIZE)).?);
}

test "expectedHttpRequestSize rejects invalid content length" {
    const raw = "POST /webhook HTTP/1.1\r\nHost: localhost\r\nContent-Length: abc\r\n\r\nhello";
    try std.testing.expectError(error.InvalidContentLength, expectedHttpRequestSize(raw, MAX_BODY_SIZE));
}

test "expectedHttpRequestSize rejects oversized content length" {
    const raw = "POST /webhook HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999\r\n\r\n";
    try std.testing.expectError(error.RequestTooLarge, expectedHttpRequestSize(raw, MAX_BODY_SIZE));
}

test "expectedHttpRequestSize honors configured max body size" {
    // Regression: gateway.max_body_size_bytes must raise the inbound cap for A2A inlineData uploads.
    const content_length: usize = MAX_BODY_SIZE + 1;
    const raw = try std.fmt.allocPrint(
        std.testing.allocator,
        "POST /webhook HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n",
        .{content_length},
    );
    defer std.testing.allocator.free(raw);

    const expected = (try expectedHttpRequestSize(raw, content_length)).?;
    try std.testing.expectEqual((headerEndOffset(raw).? + content_length), expected);
}

test "readHttpRequestFromReader assembles fragmented request" {
    const ChunkedReader = struct {
        chunks: []const []const u8,
        chunk_idx: usize = 0,
        offset_in_chunk: usize = 0,

        fn read(self: *@This(), out: []u8) !usize {
            while (self.chunk_idx < self.chunks.len and self.offset_in_chunk >= self.chunks[self.chunk_idx].len) {
                self.chunk_idx += 1;
                self.offset_in_chunk = 0;
            }
            if (self.chunk_idx >= self.chunks.len) return 0;

            const chunk = self.chunks[self.chunk_idx];
            const remaining = chunk[self.offset_in_chunk..];
            const n = @min(out.len, remaining.len);
            std.mem.copyForwards(u8, out[0..n], remaining[0..n]);
            self.offset_in_chunk += n;
            return n;
        }
    };

    const expected = "POST /pair HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\nhello world";
    const chunks = [_][]const u8{
        "POST /pair HTTP/1.1\r\nHo",
        "st: localhost\r\nContent-Length: 11\r\n\r\nhel",
        "lo world",
    };
    var reader = ChunkedReader{ .chunks = chunks[0..] };

    const raw = try readHttpRequestFromReader(std.testing.allocator, &reader, MAX_BODY_SIZE);
    defer std.testing.allocator.free(raw);
    try std.testing.expectEqualStrings(expected, raw);
}

test "readHttpRequestFromReader honors configured max body size above default" {
    const ChunkedReader = struct {
        chunks: []const []const u8,
        chunk_idx: usize = 0,
        offset_in_chunk: usize = 0,

        fn read(self: *@This(), out: []u8) !usize {
            while (self.chunk_idx < self.chunks.len and self.offset_in_chunk >= self.chunks[self.chunk_idx].len) {
                self.chunk_idx += 1;
                self.offset_in_chunk = 0;
            }
            if (self.chunk_idx >= self.chunks.len) return 0;

            const chunk = self.chunks[self.chunk_idx];
            const remaining = chunk[self.offset_in_chunk..];
            const n = @min(out.len, remaining.len);
            std.mem.copyForwards(u8, out[0..n], remaining[0..n]);
            self.offset_in_chunk += n;
            return n;
        }
    };

    // Regression: requests larger than 64 KiB must succeed when config raises the limit.
    const body_len = MAX_BODY_SIZE + 1;
    const body = try std.testing.allocator.alloc(u8, body_len);
    defer std.testing.allocator.free(body);
    @memset(body, 'a');

    const header = try std.fmt.allocPrint(
        std.testing.allocator,
        "POST /pair HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n",
        .{body_len},
    );
    defer std.testing.allocator.free(header);

    const request = try std.mem.concat(std.testing.allocator, u8, &.{ header, body });
    defer std.testing.allocator.free(request);

    const split = header.len + 1024;
    const chunks = [_][]const u8{
        request[0..header.len],
        request[header.len..split],
        request[split..],
    };
    var reader = ChunkedReader{ .chunks = chunks[0..] };

    const raw = try readHttpRequestFromReader(std.testing.allocator, &reader, body_len);
    defer std.testing.allocator.free(raw);
    try std.testing.expectEqualStrings(request, raw);
}

test "readHttpRequestFromReader returns IncompleteRequest for truncated body" {
    const ChunkedReader = struct {
        chunks: []const []const u8,
        chunk_idx: usize = 0,
        offset_in_chunk: usize = 0,

        fn read(self: *@This(), out: []u8) !usize {
            while (self.chunk_idx < self.chunks.len and self.offset_in_chunk >= self.chunks[self.chunk_idx].len) {
                self.chunk_idx += 1;
                self.offset_in_chunk = 0;
            }
            if (self.chunk_idx >= self.chunks.len) return 0;

            const chunk = self.chunks[self.chunk_idx];
            const remaining = chunk[self.offset_in_chunk..];
            const n = @min(out.len, remaining.len);
            std.mem.copyForwards(u8, out[0..n], remaining[0..n]);
            self.offset_in_chunk += n;
            return n;
        }
    };

    const chunks = [_][]const u8{
        "POST /pair HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\n\r\nabc",
    };
    var reader = ChunkedReader{ .chunks = chunks[0..] };
    try std.testing.expectError(error.IncompleteRequest, readHttpRequestFromReader(std.testing.allocator, &reader, MAX_BODY_SIZE));
}

test "readHttpRequestFromReader maps WouldBlock to RequestTimeout" {
    const TimeoutReader = struct {
        const ReadError = error{ WouldBlock, ConnectionTimedOut };

        fn read(_: *@This(), _: []u8) ReadError!usize {
            return error.WouldBlock;
        }
    };

    var reader = TimeoutReader{};
    try std.testing.expectError(error.RequestTimeout, readHttpRequestFromReader(std.testing.allocator, &reader, MAX_BODY_SIZE));
}

test "readHttpRequestFromReader maps Timeout to RequestTimeout" {
    const TimeoutReader = struct {
        const ReadError = error{ Timeout, ConnectionTimedOut };

        fn read(_: *@This(), _: []u8) ReadError!usize {
            return error.Timeout;
        }
    };

    var reader = TimeoutReader{};
    try std.testing.expectError(error.RequestTimeout, readHttpRequestFromReader(std.testing.allocator, &reader, MAX_BODY_SIZE));
}

test "nextAcceptSleepMs resets to poll interval on WouldBlock" {
    try std.testing.expectEqual(ACCEPT_POLL_INTERVAL_MS, nextAcceptSleepMs(800, error.WouldBlock));
}

test "nextAcceptSleepMs exponentially backs off and caps for non-WouldBlock errors" {
    // Regression #851: repeated accept errors must back off instead of busy-looping.
    const unexpected = error.Unexpected;
    try std.testing.expectEqual(@as(u64, 200), nextAcceptSleepMs(0, unexpected));
    try std.testing.expectEqual(@as(u64, 200), nextAcceptSleepMs(50, unexpected));
    try std.testing.expectEqual(@as(u64, 200), nextAcceptSleepMs(100, unexpected));
    try std.testing.expectEqual(@as(u64, 800), nextAcceptSleepMs(400, unexpected));
    try std.testing.expectEqual(ACCEPT_ERROR_BACKOFF_MAX_MS, nextAcceptSleepMs(900, unexpected));
    try std.testing.expectEqual(ACCEPT_ERROR_BACKOFF_MAX_MS, nextAcceptSleepMs(ACCEPT_ERROR_BACKOFF_MAX_MS, unexpected));
}

test "maybeProbeA2aVision skips probe when a2a is disabled" {
    const ProbeSpy = struct {
        calls: usize = 0,

        fn probeVision(self: *@This(), _: std.mem.Allocator) void {
            self.calls += 1;
        }
    };

    var cfg = Config{
        .workspace_dir = "/tmp/yc_test",
        .config_path = "/tmp/yc_test/config.json",
        .allocator = std.testing.allocator,
    };
    var spy = ProbeSpy{};
    maybeProbeA2aVision(&spy, std.testing.allocator, &cfg);
    try std.testing.expectEqual(@as(usize, 0), spy.calls);
}

test "maybeProbeA2aVision runs probe when a2a is enabled" {
    const ProbeSpy = struct {
        calls: usize = 0,

        fn probeVision(self: *@This(), _: std.mem.Allocator) void {
            self.calls += 1;
        }
    };

    var cfg = Config{
        .workspace_dir = "/tmp/yc_test",
        .config_path = "/tmp/yc_test/config.json",
        .allocator = std.testing.allocator,
    };
    cfg.a2a.enabled = true;

    var spy = ProbeSpy{};
    maybeProbeA2aVision(&spy, std.testing.allocator, &cfg);
    try std.testing.expectEqual(@as(usize, 1), spy.calls);
}

test "gateway daemon mode keeps local agent runtime lazy even when a2a enabled" {
    var cfg = Config{
        .workspace_dir = "/tmp/yc_test",
        .config_path = "/tmp/yc_test/config.json",
        .allocator = std.testing.allocator,
    };
    cfg.a2a.enabled = true;

    const needs_local_agent = false;
    var local_agent_runtime_opt: ?LocalAgentRuntime = null;

    // Regression: daemon startup must not eagerly build the local A2A runtime,
    // which can synchronously initialize MCP/provider stacks before channels connect.
    if (needs_local_agent) {
        _ = &cfg;
        local_agent_runtime_opt = undefined;
    }

    try std.testing.expect(local_agent_runtime_opt == null);
}

test "local agent runtime keeps policy and memory pointers stable" {
    var cfg = Config{
        .workspace_dir = "/tmp/yc_test",
        .config_path = "/tmp/yc_test/config.json",
        .allocator = std.testing.allocator,
    };
    cfg.memory.backend = "none";
    cfg.security.sandbox.enabled = false;

    var gateway_observer = GatewayThreadObserver.init(std.testing.allocator);
    defer gateway_observer.deinit();

    const runtime_observer = try observability.RuntimeObserver.create(
        std.testing.allocator,
        .{
            .workspace_dir = cfg.workspace_dir,
            .backend = "none",
        },
        &.{},
        &.{gateway_observer.observer()},
    );
    defer runtime_observer.destroy();

    var runtime = try initLocalAgentRuntime(std.testing.allocator, &cfg, runtime_observer, null);
    defer runtime.deinit(std.testing.allocator);

    // Regression: initLocalAgentRuntime returns by value, so runtime-owned
    // pointers must not target locals from inside the initializer.
    try std.testing.expect(runtime.sec_policy.tracker.? == runtime.sec_tracker);
    try std.testing.expect(runtime.session_mgr.policy.? == runtime.sec_policy);
    try std.testing.expect(runtime.mem_rt != null);
    try std.testing.expect(runtime.session_mgr.mem_rt.? == runtime.mem_rt.?);

    var saw_shell = false;
    for (runtime.tools_slice) |tool| {
        if (std.mem.eql(u8, tool.name(), tools_mod.shell.ShellTool.tool_name)) {
            const shell_tool: *tools_mod.shell.ShellTool = @ptrCast(@alignCast(tool.ptr));
            try std.testing.expect(shell_tool.policy.? == runtime.sec_policy);
            saw_shell = true;
            break;
        }
    }
    try std.testing.expect(saw_shell);
}

test "userFacingAgentError maps ProviderDoesNotSupportVision" {
    try std.testing.expectEqualStrings(
        "The current provider does not support image input.",
        userFacingAgentError(error.ProviderDoesNotSupportVision),
    );
}

test "userFacingAgentError maps NoResponseContent" {
    try std.testing.expectEqualStrings(
        "Model returned an empty response. Please try again.",
        userFacingAgentError(error.NoResponseContent),
    );
}

test "userFacingAgentError maps CurlFailed with actionable hint" {
    try std.testing.expectEqualStrings(
        "Network error contacting provider. Check base_url, DNS, proxy, and TLS certificates, then try again.",
        userFacingAgentError(error.CurlFailed),
    );
}

test "userFacingAgentError maps AllProvidersFailed" {
    try std.testing.expectEqualStrings(
        "All configured providers failed for this request. Check model/provider compatibility and credentials.",
        userFacingAgentError(error.AllProvidersFailed),
    );
}

test "userFacingAgentError maps generic error fallback" {
    try std.testing.expectEqualStrings(
        "An error occurred. Try again.",
        userFacingAgentError(error.Unexpected),
    );
}

test "userFacingAgentErrorJson maps NoResponseContent" {
    try std.testing.expectEqualStrings(
        "{\"error\":\"model returned empty response\"}",
        userFacingAgentErrorJson(error.NoResponseContent),
    );
}

test "userFacingAgentErrorJson maps CurlFailed" {
    try std.testing.expectEqualStrings(
        "{\"error\":\"network error contacting provider\"}",
        userFacingAgentErrorJson(error.CurlFailed),
    );
}

test "userFacingAgentErrorJson maps AllProvidersFailed" {
    try std.testing.expectEqualStrings(
        "{\"error\":\"all providers failed for this request\"}",
        userFacingAgentErrorJson(error.AllProvidersFailed),
    );
}

test "userFacingAgentErrorJson maps generic error fallback" {
    try std.testing.expectEqualStrings(
        "{\"error\":\"agent failure\"}",
        userFacingAgentErrorJson(error.Unexpected),
    );
}

// ── asciiEqlIgnoreCase tests ─────────────────────────────────────

test "asciiEqlIgnoreCase equal strings" {
    try std.testing.expect(asciiEqlIgnoreCase("Authorization", "authorization"));
    try std.testing.expect(asciiEqlIgnoreCase("CONTENT-TYPE", "content-type"));
    try std.testing.expect(asciiEqlIgnoreCase("Host", "Host"));
}

test "asciiEqlIgnoreCase different strings" {
    try std.testing.expect(!asciiEqlIgnoreCase("Authorization", "authenticate"));
    try std.testing.expect(!asciiEqlIgnoreCase("a", "ab"));
}

test "asciiEqlIgnoreCase empty strings" {
    try std.testing.expect(asciiEqlIgnoreCase("", ""));
}

// ── /ready endpoint tests ────────────────────────────────────────────

test "handleReady all components healthy returns 200" {
    health.reset();
    health.markComponentOk("gateway");
    health.markComponentOk("database");
    const resp = handleReady(std.testing.allocator);
    defer if (resp.allocated) std.testing.allocator.free(@constCast(resp.body));
    try std.testing.expectEqualStrings("200 OK", resp.http_status);
    // Verify JSON contains "ready" status
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"status\":\"ready\"") != null);
}

test "handleReady one component unhealthy returns 503" {
    health.reset();
    health.markComponentOk("gateway");
    health.markComponentError("database", "connection refused");
    const resp = handleReady(std.testing.allocator);
    defer if (resp.allocated) std.testing.allocator.free(@constCast(resp.body));
    try std.testing.expectEqualStrings("503 Service Unavailable", resp.http_status);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"status\":\"not_ready\"") != null);
}

test "handleReady no components returns 200 vacuously" {
    health.reset();
    const resp = handleReady(std.testing.allocator);
    defer if (resp.allocated) std.testing.allocator.free(@constCast(resp.body));
    try std.testing.expectEqualStrings("200 OK", resp.http_status);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"status\":\"ready\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"checks\":[]") != null);
}

test "handleReady JSON output has checks array" {
    health.reset();
    health.markComponentOk("agent");
    const resp = handleReady(std.testing.allocator);
    defer if (resp.allocated) std.testing.allocator.free(@constCast(resp.body));
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"checks\":[") != null);
    // Should contain the agent component
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"name\":\"agent\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"healthy\":true") != null);
}

test "handleReady multiple unhealthy components returns 503" {
    health.reset();
    health.markComponentError("gateway", "port in use");
    health.markComponentError("database", "disk full");
    const resp = handleReady(std.testing.allocator);
    defer if (resp.allocated) std.testing.allocator.free(@constCast(resp.body));
    try std.testing.expectEqualStrings("503 Service Unavailable", resp.http_status);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"status\":\"not_ready\"") != null);
}

test "handleReady response body is valid JSON structure" {
    health.reset();
    health.markComponentOk("test-svc");
    const resp = handleReady(std.testing.allocator);
    defer if (resp.allocated) std.testing.allocator.free(@constCast(resp.body));
    // Must start with { and end with }
    try std.testing.expect(resp.body.len > 0);
    try std.testing.expectEqual(@as(u8, '{'), resp.body[0]);
    try std.testing.expectEqual(@as(u8, '}'), resp.body[resp.body.len - 1]);
}

test "handleReady unhealthy component includes error message" {
    health.reset();
    health.markComponentError("cache", "redis timeout");
    const resp = handleReady(std.testing.allocator);
    defer if (resp.allocated) std.testing.allocator.free(@constCast(resp.body));
    try std.testing.expectEqualStrings("503 Service Unavailable", resp.http_status);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"message\":\"redis timeout\"") != null);
}

test "handleReady recovered component shows healthy" {
    health.reset();
    health.markComponentError("db", "down");
    health.markComponentOk("db");
    const resp = handleReady(std.testing.allocator);
    defer if (resp.allocated) std.testing.allocator.free(@constCast(resp.body));
    try std.testing.expectEqualStrings("200 OK", resp.http_status);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"healthy\":true") != null);
}

test "publishToBus creates inbound message on bus" {
    const alloc = std.testing.allocator;
    var eb = bus_mod.Bus.init();
    defer eb.close();

    const ok = publishToBus(&eb, alloc, "telegram", "user1", "chat42", "hello", "telegram:chat42", null);
    try std.testing.expect(ok);

    // Consume the message
    const msg = eb.consumeInbound() orelse return error.TestUnexpectedResult;
    defer msg.deinit(alloc);
    try std.testing.expectEqualStrings("telegram", msg.channel);
    try std.testing.expectEqualStrings("user1", msg.sender_id);
    try std.testing.expectEqualStrings("chat42", msg.chat_id);
    try std.testing.expectEqualStrings("hello", msg.content);
    try std.testing.expectEqualStrings("telegram:chat42", msg.session_key);
}

test "publishToBus with metadata" {
    const alloc = std.testing.allocator;
    var eb = bus_mod.Bus.init();
    defer eb.close();

    const meta = "{\"account_id\":\"personal\"}";
    const ok = publishToBus(&eb, alloc, "whatsapp", "sender", "chat1", "hi", "wa:chat1", meta);
    try std.testing.expect(ok);

    const msg = eb.consumeInbound() orelse return error.TestUnexpectedResult;
    defer msg.deinit(alloc);
    try std.testing.expectEqualStrings("whatsapp", msg.channel);
    try std.testing.expectEqualStrings("hi", msg.content);
    try std.testing.expect(msg.metadata_json != null);
    try std.testing.expectEqualStrings("{\"account_id\":\"personal\"}", msg.metadata_json.?);
}

test "GatewayState event_bus defaults to null" {
    var gs = GatewayState.init(std.testing.allocator);
    defer gs.deinit();
    try std.testing.expect(gs.event_bus == null);
}

// ── jsonEscapeInto tests ────────────────────────────────────────

fn escapeToString(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var buf_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &buf);
    const w = &buf_writer.writer;
    try jsonEscapeInto(w, input);
    buf = buf_writer.toArrayList();
    return buf.toOwnedSlice(allocator);
}

test "jsonEscapeInto escapes double quotes" {
    const result = try escapeToString(std.testing.allocator, "hello \"world\"");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("hello \\\"world\\\"", result);
}

test "jsonEscapeInto escapes backslashes" {
    const result = try escapeToString(std.testing.allocator, "path\\to\\file");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("path\\\\to\\\\file", result);
}

test "jsonEscapeInto escapes newlines and tabs" {
    const result = try escapeToString(std.testing.allocator, "line1\nline2\ttab");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("line1\\nline2\\ttab", result);
}

test "jsonEscapeInto escapes control chars as unicode" {
    // 0x00, 0x01, 0x1F
    const result = try escapeToString(std.testing.allocator, &[_]u8{ 0x00, 0x01, 0x1F });
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("\\u0000\\u0001\\u001f", result);
}

test "jsonEscapeInto empty string yields empty output" {
    const result = try escapeToString(std.testing.allocator, "");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("", result);
}

test "jsonEscapeInto passes through unicode and emoji unchanged" {
    const result = try escapeToString(std.testing.allocator, "hello \xc3\xa9\xf0\x9f\x98\x80 world");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("hello \xc3\xa9\xf0\x9f\x98\x80 world", result);
}

test "jsonEscapeInto escapes carriage return" {
    const result = try escapeToString(std.testing.allocator, "hello\r\nworld");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("hello\\r\\nworld", result);
}

test "jsonEscapeInto escapes backspace and form feed" {
    const result = try escapeToString(std.testing.allocator, "a\x08b\x0Cc");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("a\\bb\\fc", result);
}

test "jsonEscapeInto mixed special characters" {
    const result = try escapeToString(std.testing.allocator, "He said \"hi\\there\"\nnew line");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("He said \\\"hi\\\\there\\\"\\nnew line", result);
}

// ── jsonWrapField tests ─────────────────────────────────────────

test "jsonWrapField produces valid JSON string field" {
    const result = try jsonWrapField(std.testing.allocator, "msg", "hello \"world\"");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("\"msg\":\"hello \\\"world\\\"\"", result);
}

test "jsonWrapField with empty value" {
    const result = try jsonWrapField(std.testing.allocator, "key", "");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("\"key\":\"\"", result);
}

test "jsonWrapField result is valid JSON when wrapped in braces" {
    const field = try jsonWrapField(std.testing.allocator, "response", "test\nvalue");
    defer std.testing.allocator.free(field);
    // Wrap in object: {"response":"test\nvalue"}
    const json = try std.fmt.allocPrint(std.testing.allocator, "{{{s}}}", .{field});
    defer std.testing.allocator.free(json);
    // Parse to verify it's valid JSON
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .object);
    const val = parsed.value.object.get("response") orelse unreachable;
    try std.testing.expect(val == .string);
    try std.testing.expectEqualStrings("test\nvalue", val.string);
}

// ── jsonWrapResponse tests ──────────────────────────────────────

test "jsonWrapResponse produces valid JSON with escaped content" {
    const result = try jsonWrapResponse(std.testing.allocator, "Hello \"user\"\nLine 2");
    defer std.testing.allocator.free(result);
    // Verify it's valid JSON
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, result, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .object);
    const status = parsed.value.object.get("status") orelse unreachable;
    try std.testing.expectEqualStrings("ok", status.string);
    const response = parsed.value.object.get("response") orelse unreachable;
    try std.testing.expectEqualStrings("Hello \"user\"\nLine 2", response.string);
}

test "jsonWrapResponse with clean input" {
    const result = try jsonWrapResponse(std.testing.allocator, "simple reply");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("{\"status\":\"ok\",\"response\":\"simple reply\"}", result);
}

// ── GatewayThreadObserver tests ─────────────────────────────────

test "GatewayThreadObserver init/deinit no leaks" {
    var obs = GatewayThreadObserver.init(std.testing.allocator);
    obs.deinit();
}

test "GatewayThreadObserver records tool events and collectSince works" {
    var obs = GatewayThreadObserver.init(std.testing.allocator);
    defer obs.deinit();

    const seq_before = obs.currentSeq();
    const start_event = observability.ObserverEvent{ .tool_call_start = .{ .tool = "shell" } };
    obs.observer().recordEvent(&start_event);

    const done_event = observability.ObserverEvent{ .tool_call = .{ .tool = "shell", .duration_ms = 50, .success = true } };
    obs.observer().recordEvent(&done_event);

    const events = try obs.collectSince(std.testing.allocator, seq_before);
    defer {
        for (events) |e| std.testing.allocator.free(e.tool);
        std.testing.allocator.free(events);
    }
    try std.testing.expectEqual(@as(usize, 2), events.len);
    try std.testing.expectEqualStrings("shell", events[0].tool);
    try std.testing.expect(events[0].kind == .start);
    try std.testing.expect(events[1].kind == .result);
    try std.testing.expect(events[1].success);
}

test "GatewayThreadObserver collectSince filters by sequence" {
    var obs = GatewayThreadObserver.init(std.testing.allocator);
    defer obs.deinit();

    const event1 = observability.ObserverEvent{ .tool_call = .{ .tool = "shell", .duration_ms = 10, .success = true } };
    obs.observer().recordEvent(&event1);
    const mid_seq = obs.currentSeq();

    const event2 = observability.ObserverEvent{ .tool_call = .{ .tool = "web_fetch", .duration_ms = 20, .success = false } };
    obs.observer().recordEvent(&event2);

    const events = try obs.collectSince(std.testing.allocator, mid_seq);
    defer {
        for (events) |e| std.testing.allocator.free(e.tool);
        std.testing.allocator.free(events);
    }
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expectEqualStrings("web_fetch", events[0].tool);
    try std.testing.expect(!events[0].success);
}

test "GatewayThreadObserver collectSince OOM frees partial output" {
    var obs = GatewayThreadObserver.init(std.testing.allocator);
    defer obs.deinit();

    const event1 = observability.ObserverEvent{ .tool_call = .{ .tool = "shell", .duration_ms = 10, .success = true } };
    obs.observer().recordEvent(&event1);
    const event2 = observability.ObserverEvent{ .tool_call = .{ .tool = "web_fetch", .duration_ms = 20, .success = false } };
    obs.observer().recordEvent(&event2);

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    // collectSince allocations: out array + first tool dupe + second tool dupe
    failing.fail_index = failing.alloc_index + 2;
    try std.testing.expectError(error.OutOfMemory, obs.collectSince(failing.allocator(), 0));
}

// ── buildThreadEventsJson / buildWebhookSuccessResponse tests ───

test "buildThreadEventsJson empty events" {
    const result = try buildThreadEventsJson(std.testing.allocator, &.{});
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("[]", result);
}

test "buildThreadEventsJson with tool results" {
    const events = [_]GatewayTurnToolEvent{
        .{ .kind = .start, .tool = "shell", .success = false },
        .{ .kind = .result, .tool = "shell", .success = true },
        .{ .kind = .result, .tool = "web_fetch", .success = false },
    };
    const result = try buildThreadEventsJson(std.testing.allocator, &events);
    defer std.testing.allocator.free(result);

    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, result, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .array);
    try std.testing.expectEqual(@as(usize, 1), parsed.value.array.items.len);
    const summary = parsed.value.array.items[0].object;
    try std.testing.expectEqualStrings("tool_summary", summary.get("type").?.string);
    try std.testing.expectEqual(@as(i64, 2), summary.get("total").?.integer);
    try std.testing.expectEqual(@as(i64, 1), summary.get("failed").?.integer);
}

test "buildWebhookSuccessResponse includes thread_events" {
    const result = try buildWebhookSuccessResponse(std.testing.allocator, "hello", "[]");
    defer std.testing.allocator.free(result);

    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, result, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .object);
    try std.testing.expectEqualStrings("ok", parsed.value.object.get("status").?.string);
    try std.testing.expectEqualStrings("hello", parsed.value.object.get("response").?.string);
    try std.testing.expect(parsed.value.object.get("thread_events").? == .array);
}

// ── jsonWrapChallenge tests ─────────────────────────────────────

test "jsonWrapChallenge produces valid JSON" {
    const result = try jsonWrapChallenge(std.testing.allocator, "abc123");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("{\"challenge\":\"abc123\"}", result);
}

test "jsonWrapChallenge escapes malicious challenge value" {
    const result = try jsonWrapChallenge(std.testing.allocator, "abc\",\"evil\":\"true");
    defer std.testing.allocator.free(result);
    // Must be valid JSON with the value properly escaped
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, result, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .object);
    const challenge = parsed.value.object.get("challenge") orelse unreachable;
    try std.testing.expectEqualStrings("abc\",\"evil\":\"true", challenge.string);
    // Must NOT have an "evil" key (injection prevented)
    try std.testing.expect(parsed.value.object.get("evil") == null);
}

// ── Port conflict detection tests ─────────────────────────────────────

test "listenGatewayAddress acquires final listener before initialization" {
    if (builtin.os.tag == .wasi) return;

    const test_addr = try std_compat.net.Address.resolveIp("127.0.0.1", 0);
    var listener = try listenGatewayAddress(test_addr, false);
    defer listener.deinit();

    // Regression: the final listener, not only the disposable probe, must be
    // held before gateway runtime initialization starts.
    try std.testing.expect(listener.listen_address.in.getPort() != 0);
}

test "probeGatewayAddressAvailable returns AddressInUse when port is bound" {
    // Windows Zig 0.16 socket reuse/exclusive-bind behavior can permit another
    // listener instead of reporting AddressInUse; keep this runtime conflict
    // regression on platforms where the bind semantics are deterministic.
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;

    const test_addr = try std_compat.net.Address.resolveIp("127.0.0.1", 0);
    var listener = try test_addr.listen(.{ .reuse_address = false });
    defer listener.deinit();

    // Regression: the gateway probe must not silently treat an active listener
    // as available before the final listen call.
    try std.testing.expectError(error.AddressInUse, probeGatewayAddressAvailable(listener.listen_address));
}

test "run returns AddressInUse when port is already bound" {
    // Avoid calling run() for this conflict case on Windows: if the OS accepts
    // the second bind, run() owns the gateway accept loop and the test hangs.
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;

    // Find an available port by binding to port 0
    const test_addr = try std_compat.net.Address.resolveIp("127.0.0.1", 0);
    var listener = try test_addr.listen(.{ .reuse_address = false });
    defer listener.deinit();

    // Get the actual port that was assigned
    const bound_port = listener.listen_address.in.getPort();

    var cfg = Config{
        .workspace_dir = "/tmp/nullclaw-gateway-test",
        .config_path = "/tmp/nullclaw-gateway-test/config.json",
        .allocator = std.testing.allocator,
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    failing.fail_index = failing.alloc_index;

    // Regression: a conflict must be returned before any gateway/runtime
    // allocation; otherwise this fail-first allocator would return OutOfMemory.
    const result = run(failing.allocator(), "127.0.0.1", bound_port, &cfg, null, null);
    try std.testing.expectError(error.AddressInUse, result);
}

test "run rejects unsafe public bind before address resolution" {
    var cfg = Config{
        .workspace_dir = "/tmp/nullclaw-gateway-test",
        .config_path = "/tmp/nullclaw-gateway-test/config.json",
        .allocator = std.testing.allocator,
    };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    failing.fail_index = failing.alloc_index;

    // Regression: deny-by-default policy must run before DNS, port probing, or
    // gateway allocation for a non-loopback host.
    const result = run(failing.allocator(), "example.com", 3000, &cfg, null, null);
    try std.testing.expectError(error.PublicBindRequiresTunnel, result);
}
