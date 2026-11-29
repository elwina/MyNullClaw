//! Backend Registry — comptime descriptors for all memory backends.
//!
//! Each backend declares its name, capabilities, path requirements, and
//! factory function.  The path resolver (`resolvePaths`) centralises the
//! `joinZ` logic that was previously duplicated across 6 entry points.

const std = @import("std");
const std_compat = @import("compat");
const build_options = @import("build_options");
const root = @import("../root.zig");
const memory_lru = @import("memory_lru.zig");

// ── Capability & descriptor types ────────────────────────────────

pub const BackendCapabilities = struct {
    supports_keyword_rank: bool, // FTS5 BM25
    supports_session_store: bool, // saveMessage / loadMessages
    supports_transactions: bool, // BEGIN / COMMIT
    supports_outbox: bool, // durable vector-sync
};

pub const BackendDescriptor = struct {
    name: []const u8,
    label: []const u8,
    auto_save_default: bool,
    capabilities: BackendCapabilities,
    needs_db_path: bool, // sqlite → true
    needs_workspace: bool, // markdown → true
    create: *const fn (std.mem.Allocator, BackendConfig) anyerror!BackendInstance,
};

pub const BackendConfig = struct {
    db_path: ?[*:0]const u8,
    workspace_dir: []const u8,
};

pub const BackendInstance = struct {
    memory: root.Memory,
    session_store: ?root.SessionStore,
};

// ── Comptime registry ────────────────────────────────────────────

const sqlite_backend = BackendDescriptor{
    .name = "sqlite",
    .label = "SQLite with FTS5 search (recommended)",
    .auto_save_default = true,
    .capabilities = .{ .supports_keyword_rank = true, .supports_session_store = true, .supports_transactions = true, .supports_outbox = true },
    .needs_db_path = true,
    .needs_workspace = false,
    .create = &createSqlite,
};

const markdown_backend = BackendDescriptor{
    .name = "markdown",
    .label = "Markdown files — simple, human-readable",
    .auto_save_default = true,
    .capabilities = .{ .supports_keyword_rank = false, .supports_session_store = false, .supports_transactions = false, .supports_outbox = false },
    .needs_db_path = false,
    .needs_workspace = true,
    .create = &createMarkdown,
};

const memory_backend = BackendDescriptor{
    .name = "memory",
    .label = "In-memory LRU — no persistence, ideal for testing",
    .auto_save_default = false,
    .capabilities = .{ .supports_keyword_rank = false, .supports_session_store = false, .supports_transactions = false, .supports_outbox = false },
    .needs_db_path = false,
    .needs_workspace = false,
    .create = &createMemoryLru,
};

const none_backend = BackendDescriptor{
    .name = "none",
    .label = "None — disable persistent memory",
    .auto_save_default = false,
    .capabilities = .{ .supports_keyword_rank = false, .supports_session_store = false, .supports_transactions = false, .supports_outbox = false },
    .needs_db_path = false,
    .needs_workspace = false,
    .create = &createNone,
};

const hybrid_backends = if (build_options.enable_memory_sqlite) [_]BackendDescriptor{
    .{
        .name = "hybrid",
        .label = "Hybrid: SQLite + Markdown",
        .auto_save_default = true,
        .capabilities = .{
            .supports_keyword_rank = true,
            .supports_session_store = true,
            .supports_transactions = true,
            .supports_outbox = true,
        },
        .needs_db_path = true,
        .needs_workspace = true,
        .create = &createHybrid,
    },
} else [0]BackendDescriptor{};

const markdown_backends = if (build_options.enable_memory_markdown) [_]BackendDescriptor{
    markdown_backend,
} else [0]BackendDescriptor{};

const memory_backends = if (build_options.enable_memory_memory) [_]BackendDescriptor{
    memory_backend,
} else [0]BackendDescriptor{};

const none_backends = if (build_options.enable_memory_none) [_]BackendDescriptor{
    none_backend,
} else [0]BackendDescriptor{};

const sqlite_backends = if (build_options.enable_memory_sqlite) [_]BackendDescriptor{
    sqlite_backend,
} else [0]BackendDescriptor{};

pub const all = hybrid_backends ++ markdown_backends ++ memory_backends ++ none_backends ++ sqlite_backends;
pub const known_backend_names = [_][]const u8{
    "hybrid",
    "none",
    "markdown",
    "memory",
    "sqlite",
};
pub const known_backends_csv = "hybrid, none, markdown, memory, sqlite";

// ── Lookup ───────────────────────────────────────────────────────

pub fn findBackend(name: []const u8) ?*const BackendDescriptor {
    for (&all) |*desc| {
        if (std.mem.eql(u8, desc.name, name)) return desc;
    }
    return null;
}

pub fn isKnownBackend(name: []const u8) bool {
    for (known_backend_names) |known| {
        if (std.mem.eql(u8, known, name)) return true;
    }
    return false;
}

pub fn engineTokenForBackend(name: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, name, "hybrid")) return "sqlite";
    if (std.mem.eql(u8, name, "none")) return "none";
    if (std.mem.eql(u8, name, "markdown")) return "markdown";
    if (std.mem.eql(u8, name, "memory")) return "memory";
    if (std.mem.eql(u8, name, "sqlite")) return "sqlite";
    return null;
}

pub fn formatEnabledBackends(allocator: std.mem.Allocator) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var out_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &out);

    for (&all, 0..) |desc, i| {
        if (i != 0) try out_writer.writer.writeAll(", ");
        try out_writer.writer.writeAll(desc.name);
    }
    if (all.len == 0) {
        try out_writer.writer.writeAll("(none)");
    }
    out = out_writer.toArrayList();
    return out.toOwnedSlice(allocator);
}

// ── Path resolver ────────────────────────────────────────────────

pub fn resolvePaths(
    allocator: std.mem.Allocator,
    desc: *const BackendDescriptor,
    workspace_dir: []const u8,
) !BackendConfig {
    const db_path: ?[*:0]const u8 = if (desc.needs_db_path)
        try std_compat.fs.path.joinZ(allocator, &.{ workspace_dir, "memory.db" })
    else
        null;
    errdefer if (db_path) |p| allocator.free(std.mem.span(p));

    return .{
        .db_path = db_path,
        .workspace_dir = workspace_dir,
    };
}

// ── Factory wrappers ─────────────────────────────────────────────

fn createHybrid(allocator: std.mem.Allocator, cfg: BackendConfig) !BackendInstance {
    return createSqlite(allocator, cfg);
}

fn createSqlite(allocator: std.mem.Allocator, cfg: BackendConfig) !BackendInstance {
    const impl_ = try allocator.create(root.SqliteMemory);
    errdefer allocator.destroy(impl_);
    impl_.* = try root.SqliteMemory.init(allocator, cfg.db_path.?);
    impl_.owns_self = true;
    return .{ .memory = impl_.memory(), .session_store = impl_.sessionStore() };
}

fn createMarkdown(allocator: std.mem.Allocator, cfg: BackendConfig) !BackendInstance {
    const impl_ = try allocator.create(root.MarkdownMemory);
    errdefer allocator.destroy(impl_);
    impl_.* = try root.MarkdownMemory.init(allocator, cfg.workspace_dir);
    impl_.owns_self = true;
    return .{ .memory = impl_.memory(), .session_store = null };
}

fn createMemoryLru(allocator: std.mem.Allocator, _: BackendConfig) !BackendInstance {
    const impl_ = try allocator.create(memory_lru.InMemoryLruMemory);
    impl_.* = memory_lru.InMemoryLruMemory.init(allocator, 1000);
    impl_.owns_self = true;
    return .{ .memory = impl_.memory(), .session_store = null };
}

fn createNone(allocator: std.mem.Allocator, _: BackendConfig) !BackendInstance {
    const impl_ = try allocator.create(root.NoneMemory);
    impl_.* = root.NoneMemory.init();
    impl_.allocator = allocator;
    return .{ .memory = impl_.memory(), .session_store = null };
}

// ── Tests ────────────────────────────────────────────────────────

test "registry length" {
    const expected: usize =
        @as(usize, @intFromBool(build_options.enable_memory_sqlite)) + // hybrid
        @as(usize, @intFromBool(build_options.enable_memory_markdown)) +
        @as(usize, @intFromBool(build_options.enable_memory_memory)) +
        @as(usize, @intFromBool(build_options.enable_memory_none)) +
        @as(usize, @intFromBool(build_options.enable_memory_sqlite));
    try std.testing.expectEqual(expected, all.len);
}

test "findBackend sqlite" {
    if (!build_options.enable_memory_sqlite) {
        try std.testing.expect(findBackend("sqlite") == null);
        return;
    }
    const desc = findBackend("sqlite") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("sqlite", desc.name);
    try std.testing.expect(desc.capabilities.supports_keyword_rank);
    try std.testing.expect(desc.capabilities.supports_session_store);
    try std.testing.expect(desc.capabilities.supports_transactions);
    try std.testing.expect(desc.capabilities.supports_outbox);
    try std.testing.expect(desc.needs_db_path);
    try std.testing.expect(!desc.needs_workspace);
    try std.testing.expect(desc.auto_save_default);
}

test "findBackend markdown" {
    if (!build_options.enable_memory_markdown) {
        try std.testing.expect(findBackend("markdown") == null);
        return;
    }
    const desc = findBackend("markdown") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("markdown", desc.name);
    try std.testing.expect(!desc.capabilities.supports_keyword_rank);
    try std.testing.expect(!desc.capabilities.supports_session_store);
    try std.testing.expect(!desc.needs_db_path);
    try std.testing.expect(desc.needs_workspace);
    try std.testing.expect(desc.auto_save_default);
}

test "findBackend memory" {
    if (!build_options.enable_memory_memory) {
        try std.testing.expect(findBackend("memory") == null);
        return;
    }
    const desc = findBackend("memory") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("memory", desc.name);
    try std.testing.expect(!desc.capabilities.supports_keyword_rank);
    try std.testing.expect(!desc.capabilities.supports_session_store);
    try std.testing.expect(!desc.capabilities.supports_transactions);
    try std.testing.expect(!desc.capabilities.supports_outbox);
    try std.testing.expect(!desc.needs_db_path);
    try std.testing.expect(!desc.needs_workspace);
    try std.testing.expect(!desc.auto_save_default);
}

test "findBackend none" {
    if (!build_options.enable_memory_none) {
        try std.testing.expect(findBackend("none") == null);
        return;
    }
    const desc = findBackend("none") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("none", desc.name);
    try std.testing.expect(!desc.capabilities.supports_keyword_rank);
    try std.testing.expect(!desc.capabilities.supports_session_store);
    try std.testing.expect(!desc.needs_db_path);
    try std.testing.expect(!desc.needs_workspace);
    try std.testing.expect(!desc.auto_save_default);
}

test "findBackend unknown returns null" {
    try std.testing.expect(findBackend("nonexistent") == null);
}

test "findBackend empty returns null" {
    try std.testing.expect(findBackend("") == null);
}

// Regression: remote/optional engines (api, lucid, redis, lancedb, postgres,
// clickhouse, kg) were removed in the minimal-claw slimming; they must stay unknown.
test "removed engines are no longer known backends" {
    for ([_][]const u8{ "api", "lucid", "redis", "lancedb", "postgres", "clickhouse", "kg" }) |name| {
        try std.testing.expect(!isKnownBackend(name));
        try std.testing.expect(findBackend(name) == null);
        try std.testing.expect(engineTokenForBackend(name) == null);
    }
}

test "isKnownBackend validates canonical backend names" {
    for (known_backend_names) |name| {
        try std.testing.expect(isKnownBackend(name));
    }
    try std.testing.expect(!isKnownBackend("unknown_backend"));
}

test "engineTokenForBackend maps known names and rejects unknown" {
    try std.testing.expectEqualStrings("none", engineTokenForBackend("none").?);
    try std.testing.expectEqualStrings("markdown", engineTokenForBackend("markdown").?);
    try std.testing.expectEqualStrings("sqlite", engineTokenForBackend("sqlite").?);
    try std.testing.expectEqualStrings("sqlite", engineTokenForBackend("hybrid").?);
    try std.testing.expect(engineTokenForBackend("unknown_backend") == null);
}

test "formatEnabledBackends reflects compiled registry" {
    const rendered = try formatEnabledBackends(std.testing.allocator);
    defer std.testing.allocator.free(rendered);

    if (all.len == 0) {
        try std.testing.expectEqualStrings("(none)", rendered);
        return;
    }
    for (&all) |desc| {
        try std.testing.expect(std.mem.indexOf(u8, rendered, desc.name) != null);
    }
}

test "resolvePaths sqlite has db_path" {
    if (!build_options.enable_memory_sqlite) {
        try std.testing.expect(findBackend("sqlite") == null);
        return;
    }
    const desc = findBackend("sqlite") orelse return error.TestUnexpectedResult;
    const cfg = try resolvePaths(std.testing.allocator, desc, "/tmp/ws");
    defer if (cfg.db_path) |p| std.testing.allocator.free(std.mem.span(p));

    try std.testing.expect(cfg.db_path != null);
    const path_slice = std.mem.span(cfg.db_path.?);
    try std.testing.expect(std.mem.endsWith(u8, path_slice, "memory.db"));
    try std.testing.expectEqualStrings("/tmp/ws", cfg.workspace_dir);
}

test "resolvePaths markdown has no db_path" {
    if (!build_options.enable_memory_markdown) {
        try std.testing.expect(findBackend("markdown") == null);
        return;
    }
    const desc = findBackend("markdown") orelse return error.TestUnexpectedResult;
    const cfg = try resolvePaths(std.testing.allocator, desc, "/tmp/ws");

    try std.testing.expect(cfg.db_path == null);
    try std.testing.expectEqualStrings("/tmp/ws", cfg.workspace_dir);
}

test "resolvePaths none has no db_path" {
    if (!build_options.enable_memory_none) {
        try std.testing.expect(findBackend("none") == null);
        return;
    }
    const desc = findBackend("none") orelse return error.TestUnexpectedResult;
    const cfg = try resolvePaths(std.testing.allocator, desc, "/tmp/ws");

    try std.testing.expect(cfg.db_path == null);
    try std.testing.expectEqualStrings("/tmp/ws", cfg.workspace_dir);
}

test "createNone produces working memory" {
    if (!build_options.enable_memory_none) {
        try std.testing.expect(findBackend("none") == null);
        return;
    }
    const instance = try createNone(std.testing.allocator, .{
        .db_path = null,
        .workspace_dir = "/tmp",
    });
    defer instance.memory.deinit();

    try std.testing.expectEqualStrings("none", instance.memory.name());
    try std.testing.expectEqual(@as(usize, 0), try instance.memory.count());
    try std.testing.expect(instance.memory.healthCheck());
}

test "createNone returns session_store null" {
    if (!build_options.enable_memory_none) {
        try std.testing.expect(findBackend("none") == null);
        return;
    }
    const instance = try createNone(std.testing.allocator, .{
        .db_path = null,
        .workspace_dir = "/tmp",
    });
    defer instance.memory.deinit();

    try std.testing.expect(instance.session_store == null);
}
