/// --probe-channel-health subcommand: validate channel credentials.
///
/// Usage: nullclaw --probe-channel-health --channel qq --account default [--timeout-secs 10]
///
/// Returns JSON to stdout:
///   {"channel":"qq","account":"default","live_ok":false,"reason":"missing_bot_token"}
const std = @import("std");
const std_compat = @import("compat");
const config_mod = @import("config.zig");
const channel_catalog = @import("channel_catalog.zig");
const http_util = @import("http_util.zig");

const ProbeResult = struct {
    channel: []const u8,
    account: []const u8,
    live_ok: bool,
    reason: []const u8,
};

const ReadConfigError = error{
    ConfigLoadFailed,
    ConfigReadFailed,
    ConfigParseFailed,
    ConfigRootNotObject,
    MissingChannels,
    InvalidChannels,
};

const ParsedChannels = struct {
    parsed: std.json.Parsed(std.json.Value),
    channels: std.json.ObjectMap,
};

fn ok(channel: []const u8, account: []const u8) ProbeResult {
    return .{
        .channel = channel,
        .account = account,
        .live_ok = true,
        .reason = "ok",
    };
}

fn fail(channel: []const u8, account: []const u8, reason: []const u8) ProbeResult {
    return .{
        .channel = channel,
        .account = account,
        .live_ok = false,
        .reason = reason,
    };
}

fn channelSupportsAccounts(channel_type: []const u8) bool {
    inline for (std.meta.fields(config_mod.ChannelsConfig)) |field| {
        if (std.mem.eql(u8, channel_type, field.name)) {
            return switch (@typeInfo(field.type)) {
                .pointer => |ptr| ptr.size == .slice,
                else => false,
            };
        }
    }
    return false;
}

fn objectHasNonObjectValue(obj: std.json.ObjectMap) bool {
    var it = obj.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.* != .object) return true;
    }
    return false;
}

fn firstObjectAccount(obj: std.json.ObjectMap) ?std.json.ObjectMap {
    var it = obj.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.* == .object) return entry.value_ptr.*.object;
    }
    return null;
}

fn pickAccountObject(obj: std.json.ObjectMap, requested: []const u8, channel_type: []const u8) ?std.json.ObjectMap {
    if (obj.get(requested)) |v| {
        if (v == .object) return v.object;
    }
    if (std.mem.eql(u8, requested, "default")) {
        if (obj.get("default")) |v| {
            if (v == .object) return v.object;
        }
        if (obj.get("main")) |v| {
            if (v == .object) return v.object;
        }
    }
    if (obj.get(channel_type)) |v| {
        if (v == .object) return v.object;
    }
    if (obj.count() == 1) return firstObjectAccount(obj);
    return null;
}

fn resolveChannelAccountObject(
    channels_obj: std.json.ObjectMap,
    channel_type: []const u8,
    account_name: []const u8,
) ?std.json.ObjectMap {
    const channel_value = channels_obj.get(channel_type) orelse return null;
    if (channel_value != .object) return null;
    const channel_obj = channel_value.object;

    // Canonical config format: {"accounts": {"default": {...}}}
    if (channel_obj.get("accounts")) |accounts_val| {
        if (accounts_val == .object) {
            if (pickAccountObject(accounts_val.object, account_name, channel_type)) |obj| {
                return obj;
            }
        }
    }

    // Multi-account channels in wizard payload format: {"default": {...}}
    if (channelSupportsAccounts(channel_type)) {
        return pickAccountObject(channel_obj, account_name, channel_type);
    }

    // Single-account channels in canonical format: {"secret": "..."}
    if (objectHasNonObjectValue(channel_obj)) {
        return channel_obj;
    }

    // Single-account channels in wizard payload format: {"webhook": {"secret": "..."}}
    return pickAccountObject(channel_obj, account_name, channel_type) orelse firstObjectAccount(channel_obj);
}

fn trimWhitespace(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

fn nonEmptyString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = obj.get(key) orelse return null;
    if (value != .string) return null;
    const trimmed = trimWhitespace(value.string);
    if (trimmed.len == 0) return null;
    return trimmed;
}

fn boolOrDefault(obj: std.json.ObjectMap, key: []const u8, fallback: bool) bool {
    const value = obj.get(key) orelse return fallback;
    if (value == .bool) return value.bool;
    return fallback;
}

fn timeoutString(buf: []u8, timeout_secs: u64) []const u8 {
    return std.fmt.bufPrint(buf, "{d}", .{timeout_secs}) catch "10";
}

fn classifyProbeError(err: anyerror) []const u8 {
    if (err == error.CurlFailed) return "auth_check_failed";
    if (err == error.CurlReadError or
        err == error.CurlWriteError or
        err == error.CurlWaitError or
        err == error.CurlDnsError or
        err == error.CurlConnectError or
        err == error.CurlTimeout or
        err == error.CurlTlsError)
    {
        return "network_error";
    }

    const name = @errorName(err);
    if (std.mem.indexOf(u8, name, "Timeout") != null or
        std.mem.indexOf(u8, name, "Network") != null or
        std.mem.indexOf(u8, name, "Connection") != null)
    {
        return "network_error";
    }
    return "probe_failed";
}

fn responseHasNonEmptyStringField(allocator: std.mem.Allocator, response: []const u8, key: []const u8) bool {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, response, .{}) catch return false;
    defer parsed.deinit();
    if (parsed.value != .object) return false;
    const field = parsed.value.object.get(key) orelse return false;
    if (field != .string) return false;
    return trimWhitespace(field.string).len > 0;
}

fn extractJsonStringFieldOwned(allocator: std.mem.Allocator, response: []const u8, key: []const u8) ?[]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, response, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;

    const field = parsed.value.object.get(key) orelse return null;
    if (field != .string) return null;

    const value = trimWhitespace(field.string);
    if (value.len == 0) return null;
    return allocator.dupe(u8, value) catch null;
}

fn timeoutSeconds(timeout_secs: u64) i64 {
    const effective_secs = if (timeout_secs == 0) 10 else timeout_secs;
    return if (effective_secs >= std.math.maxInt(i64)) std.math.maxInt(i64) else @intCast(effective_secs);
}

fn probeQQ(
    allocator: std.mem.Allocator,
    channel: []const u8,
    account: []const u8,
    cfg: std.json.ObjectMap,
    timeout_secs: u64,
) ProbeResult {
    const app_id = nonEmptyString(cfg, "app_id") orelse return fail(channel, account, "missing_app_id");
    const app_secret = nonEmptyString(cfg, "app_secret") orelse return fail(channel, account, "missing_app_secret");
    _ = nonEmptyString(cfg, "bot_token") orelse return fail(channel, account, "missing_bot_token");

    var body_buf: [2048]u8 = undefined;
    const body = std.fmt.bufPrint(&body_buf, "{{\"appId\":{f},\"clientSecret\":{f}}}", .{
        std.json.fmt(app_id, .{}),
        std.json.fmt(app_secret, .{}),
    }) catch {
        return fail(channel, account, "probe_setup_failed");
    };

    var timeout_buf: [32]u8 = undefined;
    const timeout = timeoutString(&timeout_buf, timeout_secs);

    const token_resp = http_util.curlPostWithProxy(
        allocator,
        "https://bots.qq.com/app/getAppAccessToken",
        body,
        &.{},
        null,
        timeout,
    ) catch |err| {
        return fail(channel, account, classifyProbeError(err));
    };
    defer allocator.free(token_resp);

    const access_token = extractJsonStringFieldOwned(allocator, token_resp, "access_token") orelse {
        return fail(channel, account, "invalid_app_credentials");
    };
    defer allocator.free(access_token);

    const sandbox = boolOrDefault(cfg, "sandbox", false);
    const gateway_url = if (sandbox)
        "https://sandbox.api.sgroup.qq.com/gateway"
    else
        "https://api.sgroup.qq.com/gateway";

    var header_buf: [2048]u8 = undefined;
    const auth_header = std.fmt.bufPrint(&header_buf, "Authorization: QQBot {s}", .{access_token}) catch {
        return fail(channel, account, "probe_setup_failed");
    };

    const gateway_resp = http_util.curlGet(allocator, gateway_url, &.{auth_header}, timeout) catch |err| {
        return fail(channel, account, classifyProbeError(err));
    };
    defer allocator.free(gateway_resp);

    if (!responseHasNonEmptyStringField(allocator, gateway_resp, "url")) {
        return fail(channel, account, "gateway_resolution_failed");
    }
    return ok(channel, account);
}

fn validateConfigOnlyChannel(channel: []const u8, account: []const u8, cfg: std.json.ObjectMap) ProbeResult {
    if (std.mem.eql(u8, channel, "qq")) {
        _ = nonEmptyString(cfg, "app_id") orelse return fail(channel, account, "missing_app_id");
        _ = nonEmptyString(cfg, "app_secret") orelse return fail(channel, account, "missing_app_secret");
        _ = nonEmptyString(cfg, "bot_token") orelse return fail(channel, account, "missing_bot_token");
        return ok(channel, account);
    }

    // webhook and any future channels default to config-only success.
    return ok(channel, account);
}

fn probeChannel(
    allocator: std.mem.Allocator,
    channels_obj: std.json.ObjectMap,
    channel: []const u8,
    account: []const u8,
    timeout_secs: u64,
) ProbeResult {
    if (std.mem.eql(u8, channel, "cli")) {
        const cli_enabled = switch (channels_obj.get("cli") orelse std.json.Value{ .bool = true }) {
            .bool => |enabled| enabled,
            else => true,
        };
        if (!cli_enabled) return fail(channel, account, "channel_disabled");
        return ok(channel, account);
    }

    const meta = channel_catalog.findByKey(channel) orelse return fail(channel, account, "unknown_channel");
    if (!channel_catalog.isBuildEnabled(meta.id)) {
        return fail(channel, account, "channel_disabled_in_build");
    }

    const account_obj = resolveChannelAccountObject(channels_obj, channel, account) orelse return fail(channel, account, "account_not_found");

    if (std.mem.eql(u8, channel, "qq")) {
        return probeQQ(allocator, channel, account, account_obj, timeout_secs);
    }
    return validateConfigOnlyChannel(channel, account, account_obj);
}

fn readChannelsObject(allocator: std.mem.Allocator) ReadConfigError!ParsedChannels {
    var cfg = config_mod.Config.load(allocator) catch return error.ConfigLoadFailed;
    defer cfg.deinit();

    const file = std_compat.fs.openFileAbsolute(cfg.config_path, .{}) catch return error.ConfigReadFailed;
    defer file.close();

    const content = file.readToEndAlloc(allocator, 1024 * 512) catch return error.ConfigReadFailed;
    defer allocator.free(content);

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, content, .{ .allocate = .alloc_always }) catch return error.ConfigParseFailed;

    if (parsed.value != .object) {
        parsed.deinit();
        return error.ConfigRootNotObject;
    }
    const channels_value = parsed.value.object.get("channels") orelse {
        parsed.deinit();
        return error.MissingChannels;
    };
    if (channels_value != .object) {
        parsed.deinit();
        return error.InvalidChannels;
    }

    return .{
        .parsed = parsed,
        .channels = channels_value.object,
    };
}

fn writeResult(result: ProbeResult) !void {
    var buf: [4096]u8 = undefined;
    var bw = std_compat.fs.File.stdout().writer(&buf);
    const out = &bw.interface;

    try out.writeAll("{\"channel\":");
    try out.print("{f}", .{std.json.fmt(result.channel, .{})});
    try out.writeAll(",\"account\":");
    try out.print("{f}", .{std.json.fmt(result.account, .{})});
    try out.print(",\"live_ok\":{}", .{result.live_ok});
    try out.writeAll(",\"status\":\"");
    try out.writeAll(if (result.live_ok) "ok" else "error");
    try out.writeAll("\",\"reason\":");
    try out.print("{f}", .{std.json.fmt(result.reason, .{})});
    try out.writeAll("}\n");
    try bw.interface.flush();
}

pub fn run(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var channel: ?[]const u8 = null;
    var account: ?[]const u8 = null;
    var timeout_secs: u64 = 10;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--channel") and i + 1 < args.len) {
            channel = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--account") and i + 1 < args.len) {
            account = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--timeout-secs") and i + 1 < args.len) {
            timeout_secs = std.fmt.parseInt(u64, args[i + 1], 10) catch 10;
            i += 1;
        }
    }

    const ch = channel orelse {
        try writeResult(fail("unknown", account orelse "default", "missing_channel_arg"));
        return;
    };
    const acc = account orelse "default";

    var parsed_channels = readChannelsObject(allocator) catch |err| {
        const reason = switch (err) {
            error.ConfigLoadFailed => "config_load_failed",
            error.ConfigReadFailed => "config_read_failed",
            error.ConfigParseFailed => "config_parse_failed",
            error.ConfigRootNotObject => "config_root_invalid",
            error.MissingChannels => "channel_not_configured",
            error.InvalidChannels => "channels_section_invalid",
        };
        try writeResult(fail(ch, acc, reason));
        return;
    };
    defer parsed_channels.parsed.deinit();

    try writeResult(probeChannel(allocator, parsed_channels.channels, ch, acc, timeout_secs));
}

test "channelSupportsAccounts differentiates account models" {
    try std.testing.expect(channelSupportsAccounts("qq"));
    try std.testing.expect(!channelSupportsAccounts("webhook"));
    try std.testing.expect(!channelSupportsAccounts("cli"));
}

test "classifyProbeError maps specific curl network errors" {
    try std.testing.expectEqualStrings("network_error", classifyProbeError(error.CurlDnsError));
    try std.testing.expectEqualStrings("network_error", classifyProbeError(error.CurlConnectError));
    try std.testing.expectEqualStrings("network_error", classifyProbeError(error.CurlTimeout));
    try std.testing.expectEqualStrings("network_error", classifyProbeError(error.CurlTlsError));
}

test "resolveChannelAccountObject handles canonical accounts wrapper" {
    const allocator = std.testing.allocator;
    const payload =
        \\{
        \\  "channels": {
        \\    "qq": {
        \\      "accounts": {
        \\        "default": { "app_id": "a" }
        \\      }
        \\    }
        \\  }
        \\}
    ;

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, payload, .{ .allocate = .alloc_always });
    defer parsed.deinit();

    const channels_obj = parsed.value.object.get("channels").?.object;
    const account_obj = resolveChannelAccountObject(channels_obj, "qq", "default");
    try std.testing.expect(account_obj != null);
    try std.testing.expectEqualStrings("a", account_obj.?.get("app_id").?.string);
}

test "resolveChannelAccountObject handles wizard account map" {
    const allocator = std.testing.allocator;
    const payload =
        \\{
        \\  "channels": {
        \\    "qq": {
        \\      "default": { "app_id": "a" }
        \\    }
        \\  }
        \\}
    ;

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, payload, .{ .allocate = .alloc_always });
    defer parsed.deinit();

    const channels_obj = parsed.value.object.get("channels").?.object;
    const account_obj = resolveChannelAccountObject(channels_obj, "qq", "default");
    try std.testing.expect(account_obj != null);
    try std.testing.expectEqualStrings("a", account_obj.?.get("app_id").?.string);
}

test "resolveChannelAccountObject handles single-account wizard shape" {
    const allocator = std.testing.allocator;
    const payload =
        \\{
        \\  "channels": {
        \\    "webhook": {
        \\      "webhook": { "secret": "s" }
        \\    }
        \\  }
        \\}
    ;

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, payload, .{ .allocate = .alloc_always });
    defer parsed.deinit();

    const channels_obj = parsed.value.object.get("channels").?.object;
    const account_obj = resolveChannelAccountObject(channels_obj, "webhook", "webhook");
    try std.testing.expect(account_obj != null);
    try std.testing.expectEqualStrings("s", account_obj.?.get("secret").?.string);
}
