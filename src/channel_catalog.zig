const std = @import("std");
const build_options = @import("build_options");
const Config = @import("config.zig").Config;

pub const ChannelId = enum {
    cli,
    webhook,
    qq,
};

pub const ChannelMeta = struct {
    id: ChannelId,
    key: []const u8,
    label: []const u8,
    configured_message: []const u8,
    listener_mode: ListenerMode,
};

pub const ListenerMode = enum {
    none,
    gateway_loop,
    webhook_only,
};

pub const known_channels = [_]ChannelMeta{
    .{ .id = .cli, .key = "cli", .label = "CLI", .configured_message = "CLI enabled", .listener_mode = .none },
    .{ .id = .webhook, .key = "webhook", .label = "Webhook", .configured_message = "Webhook configured", .listener_mode = .none },
    .{ .id = .qq, .key = "qq", .label = "QQ", .configured_message = "QQ configured", .listener_mode = .gateway_loop },
};

pub fn isBuildEnabled(channel_id: ChannelId) bool {
    return switch (channel_id) {
        .cli, .webhook => true,
        .qq => build_options.enable_channel_qq,
    };
}

pub fn isBuildEnabledByKey(comptime key: []const u8) bool {
    if (comptime std.mem.eql(u8, key, "qq")) return build_options.enable_channel_qq;
    return true;
}

pub fn configuredCount(cfg: *const Config, channel_id: ChannelId) usize {
    return switch (channel_id) {
        .cli => if (cfg.channels.cli) 1 else 0,
        .webhook => if (cfg.channels.webhook != null) 1 else 0,
        .qq => cfg.channels.qq.len,
    };
}

pub fn isConfigured(cfg: *const Config, channel_id: ChannelId) bool {
    return isBuildEnabled(channel_id) and configuredCount(cfg, channel_id) > 0;
}

pub fn statusText(cfg: *const Config, meta: ChannelMeta, buf: []u8) []const u8 {
    if (!isBuildEnabled(meta.id)) return "disabled in build";

    const count = configuredCount(cfg, meta.id);
    if (meta.id == .cli) {
        return if (count > 0) "enabled" else "disabled";
    }
    if (count == 0) return "not configured";
    if (count == 1) return "configured";
    return std.fmt.bufPrint(buf, "configured ({d} accounts)", .{count}) catch "configured";
}

pub fn findByKey(key: []const u8) ?ChannelMeta {
    for (known_channels) |meta| {
        if (std.mem.eql(u8, meta.key, key)) return meta;
    }
    return null;
}

pub fn hasAnyConfigured(cfg: *const Config, include_cli: bool) bool {
    for (known_channels) |meta| {
        if (!include_cli and meta.id == .cli) continue;
        if (!isBuildEnabled(meta.id)) continue;
        if (isConfigured(cfg, meta.id)) return true;
    }
    return false;
}

pub fn contributesToDaemonSupervision(channel_id: ChannelId) bool {
    const meta = findById(channel_id) orelse return false;
    return meta.listener_mode != .none;
}

pub fn requiresRuntime(channel_id: ChannelId) bool {
    const meta = findById(channel_id) orelse return false;
    return switch (meta.listener_mode) {
        .gateway_loop, .webhook_only => true,
        .none => false,
    };
}

pub fn hasSupervisedChannels(cfg: *const Config) bool {
    for (known_channels) |meta| {
        if (!isBuildEnabled(meta.id)) continue;
        if (!contributesToDaemonSupervision(meta.id)) continue;
        if (isConfigured(cfg, meta.id)) return true;
    }
    return false;
}

pub fn hasRuntimeDependentChannels(cfg: *const Config) bool {
    for (known_channels) |meta| {
        if (!isBuildEnabled(meta.id)) continue;
        if (!requiresRuntime(meta.id)) continue;
        if (isConfigured(cfg, meta.id)) return true;
    }
    return false;
}

pub fn isChannelStartSupported(channel_id: ChannelId) bool {
    if (!isBuildEnabled(channel_id)) return false;
    const meta = findById(channel_id) orelse return false;
    return meta.listener_mode != .none and channel_id != .webhook;
}

pub fn findById(channel_id: ChannelId) ?ChannelMeta {
    for (known_channels) |meta| {
        if (meta.id == channel_id) return meta;
    }
    return null;
}

test "configuredCount handles array and optional channels" {
    const cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .channels = .{
            .qq = &[_]@import("config_types.zig").QQConfig{
                .{ .account_id = "main" },
                .{ .account_id = "backup" },
            },
            .webhook = .{ .port = 8080 },
        },
    };

    try std.testing.expectEqual(@as(usize, 2), configuredCount(&cfg, .qq));
    try std.testing.expectEqual(@as(usize, 1), configuredCount(&cfg, .webhook));
}

test "hasSupervisedChannels excludes webhook and cli" {
    const cfg_webhook_only = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .channels = .{
            .cli = true,
            .webhook = .{ .port = 8080 },
        },
    };
    try std.testing.expect(!hasSupervisedChannels(&cfg_webhook_only));

    const cfg_qq = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .channels = .{
            .qq = &[_]@import("config_types.zig").QQConfig{
                .{ .account_id = "main" },
            },
        },
    };
    try std.testing.expectEqual(isBuildEnabled(.qq), hasSupervisedChannels(&cfg_qq));
}

test "hasRuntimeDependentChannels includes inbound listeners only" {
    const cfg_qq = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .channels = .{
            .qq = &[_]@import("config_types.zig").QQConfig{
                .{ .account_id = "main" },
            },
        },
    };
    try std.testing.expectEqual(isBuildEnabled(.qq), hasRuntimeDependentChannels(&cfg_qq));
}

test "findByKey finds known channels" {
    const qq = findByKey("qq");
    try std.testing.expect(qq != null);
    try std.testing.expectEqual(ChannelId.qq, qq.?.id);
    try std.testing.expectEqualStrings("QQ", qq.?.label);
    try std.testing.expect(findByKey("unknown") == null);
    try std.testing.expect(findByKey("telegram") == null);
}

test "every known_channel has non-empty unique key and label" {
    var seen = std.StringHashMap(void).init(std.testing.allocator);
    defer seen.deinit();

    for (known_channels) |meta| {
        try std.testing.expect(meta.key.len > 0);
        try std.testing.expect(meta.label.len > 0);
        try std.testing.expect(meta.configured_message.len > 0);

        const gop = try seen.getOrPut(meta.key);
        try std.testing.expect(!gop.found_existing);
    }
}

test "every enabled channel has non-empty configured_message text" {
    for (known_channels) |meta| {
        if (!isBuildEnabled(meta.id)) continue;
        try std.testing.expect(meta.configured_message.len > 0);
        const has_label = std.ascii.indexOfIgnoreCase(meta.configured_message, meta.label) != null;
        const has_configured = std.ascii.indexOfIgnoreCase(meta.configured_message, "configured") != null or
            std.ascii.indexOfIgnoreCase(meta.configured_message, "enabled") != null;
        try std.testing.expect(has_label or has_configured);
    }
}

test "channel listener modes preserve daemon lifecycle semantics" {
    // CLI and the generic webhook endpoint do not need the channel supervisor
    // or an agent runtime.
    try std.testing.expect(!contributesToDaemonSupervision(.cli));
    try std.testing.expect(!requiresRuntime(.cli));
    try std.testing.expect(!contributesToDaemonSupervision(.webhook));
    try std.testing.expect(!requiresRuntime(.webhook));

    // QQ manages its own websocket loop and requires an agent runtime so
    // inbound messages can be routed into sessions.
    try std.testing.expect(contributesToDaemonSupervision(.qq));
    try std.testing.expect(requiresRuntime(.qq));
}
