const std = @import("std");
const Config = @import("config.zig").Config;
const agent_routing = @import("agent_routing.zig");

pub const InboundMetadata = struct {
    account_id: ?[]const u8 = null,
    peer_kind: ?agent_routing.ChatType = null,
    peer_id: ?[]const u8 = null,
    message_id: ?[]const u8 = null,
    replace_message: ?bool = null,
    guild_id: ?[]const u8 = null,
    team_id: ?[]const u8 = null,
    channel_id: ?[]const u8 = null,
    thread_id: ?[]const u8 = null,
    typing_recipient: ?[]const u8 = null,
    is_dm: ?bool = null,
    is_group: ?bool = null,
    sender_username: ?[]const u8 = null,
    sender_display_name: ?[]const u8 = null,
};

pub const InboundRouteInput = struct {
    channel_name: []const u8,
    sender_id: []const u8,
    chat_id: []const u8,
};

pub const InboundRouteDescriptor = struct {
    channel_name: ?[]const u8 = null,
    matches_fn: ?*const fn (config: *const Config, channel_name: []const u8) bool = null,
    default_account_id: *const fn (config: *const Config, channel_name: []const u8) ?[]const u8,
    derive_peer: *const fn (input: InboundRouteInput, meta: InboundMetadata) ?agent_routing.PeerRef,
};

pub fn parsePeerKind(raw: []const u8) ?agent_routing.ChatType {
    if (std.mem.eql(u8, raw, "direct")) return .direct;
    if (std.mem.eql(u8, raw, "group")) return .group;
    if (std.mem.eql(u8, raw, "channel")) return .channel;
    return null;
}

fn defaultQQAccount(config: *const Config, _: []const u8) ?[]const u8 {
    if (config.channels.qqPrimary()) |qc| return qc.account_id;
    return null;
}

fn stripPrefix(value: []const u8, prefix: []const u8) []const u8 {
    if (std.mem.startsWith(u8, value, prefix)) return value[prefix.len..];
    return value;
}

fn deriveQQPeer(input: InboundRouteInput, meta: InboundMetadata) ?agent_routing.PeerRef {
    // QQ group message: chat_id = "group:<group_openid>:<msg_id>".
    // The session key must be scoped to the group (drop the per-message msg_id)
    // so all messages in a group share one conversation.
    if (std.mem.startsWith(u8, input.chat_id, "group:")) {
        const rest = input.chat_id["group:".len..];
        const group_id = if (std.mem.indexOfScalar(u8, rest, ':')) |idx|
            rest[0..idx]
        else
            rest;
        return .{ .kind = .group, .id = group_id };
    }

    // QQ C2C (private) message: chat_id = "c2c:<user_openid>:<msg_id>".
    if (std.mem.startsWith(u8, input.chat_id, "c2c:")) {
        const rest = input.chat_id["c2c:".len..];
        const user_id = if (std.mem.indexOfScalar(u8, rest, ':')) |idx|
            rest[0..idx]
        else
            rest;
        return .{ .kind = .direct, .id = user_id };
    }

    const is_dm = meta.is_dm orelse std.mem.startsWith(u8, input.chat_id, "dm:");
    if (is_dm) return .{ .kind = .direct, .id = input.sender_id };

    const raw_channel = meta.channel_id orelse input.chat_id;
    const channel_id = stripPrefix(raw_channel, "channel:");
    return .{ .kind = .channel, .id = channel_id };
}

pub const inbound_route_descriptors = [_]InboundRouteDescriptor{
    .{
        .channel_name = "qq",
        .default_account_id = defaultQQAccount,
        .derive_peer = deriveQQPeer,
    },
};

pub fn derivePeerForStaticChannel(input: InboundRouteInput, meta: InboundMetadata) ?agent_routing.PeerRef {
    for (&inbound_route_descriptors) |*desc| {
        if (desc.channel_name) |name| {
            if (std.mem.eql(u8, name, input.channel_name)) {
                return desc.derive_peer(input, meta);
            }
        }
    }
    return null;
}

pub fn findInboundRouteDescriptor(config: *const Config, channel_name: []const u8) ?*const InboundRouteDescriptor {
    for (&inbound_route_descriptors) |*desc| {
        if (desc.channel_name) |name| {
            if (std.mem.eql(u8, name, channel_name)) return desc;
        } else if (desc.matches_fn) |matches| {
            if (matches(config, channel_name)) return desc;
        }
    }
    return null;
}

test "parsePeerKind handles supported values" {
    try std.testing.expectEqual(agent_routing.ChatType.direct, parsePeerKind("direct").?);
    try std.testing.expectEqual(agent_routing.ChatType.group, parsePeerKind("group").?);
    try std.testing.expectEqual(agent_routing.ChatType.channel, parsePeerKind("channel").?);
    try std.testing.expect(parsePeerKind("invalid") == null);
}

test "qq inbound routing scopes group/c2c session to peer (drops msg_id)" {
    const cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .channels = .{
            .qq = &[_]@import("config_types.zig").QQConfig{
                .{ .account_id = "main" },
            },
        },
    };

    const desc = findInboundRouteDescriptor(&cfg, "qq") orelse return error.TestUnexpectedResult;

    // Group message: chat_id = "group:<group_openid>:<msg_id>" -> kind=group, id=group_openid (msg_id stripped)
    const group_peer = (desc.derive_peer(.{
        .channel_name = "qq",
        .sender_id = "sender-1",
        .chat_id = "group:GROUP_OPENID:ROBOT1.0_msg123",
    }, .{ .is_group = true })) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(agent_routing.ChatType.group, group_peer.kind);
    try std.testing.expectEqualStrings("GROUP_OPENID", group_peer.id);

    // C2C (private) message: chat_id = "c2c:<user_openid>:<msg_id>" -> kind=direct, id=user_openid
    const c2c_peer = (desc.derive_peer(.{
        .channel_name = "qq",
        .sender_id = "sender-1",
        .chat_id = "c2c:USER_OPENID:ROBOT1.0_msg456",
    }, .{ .is_dm = true })) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(agent_routing.ChatType.direct, c2c_peer.kind);
    try std.testing.expectEqualStrings("USER_OPENID", c2c_peer.id);
}
