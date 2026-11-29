//! Channel Loop — shared runtime for channel message processing.
//!
//! Contains `ChannelRuntime` (shared dependencies for message processing)
//! and startup credential checks used by the daemon and CLI.

const std = @import("std");
const Config = @import("config.zig").Config;
const session_mod = @import("session.zig");
const providers = @import("providers/root.zig");
const memory_mod = @import("memory/root.zig");
const bootstrap_mod = @import("bootstrap/root.zig");
const observability = @import("observability.zig");
const tools_mod = @import("tools/root.zig");
const security = @import("security/policy.zig");
const subagent_mod = @import("subagent.zig");
const subagent_runner = @import("subagent_runner.zig");
const provider_runtime = @import("providers/runtime_bundle.zig");
const provider_probe = @import("provider_probe.zig");

fn hasNonEmptyCredential(value: ?[]const u8) bool {
    const credential = value orelse return false;
    return std.mem.trim(u8, credential, " \t\r\n").len > 0;
}

fn providerHasStartupCredentials(
    allocator: std.mem.Allocator,
    config: *const Config,
    provider_name: []const u8,
) bool {
    const resolved_key = providers.resolveApiKeyFromConfig(
        allocator,
        provider_name,
        config.providers,
    ) catch null;
    defer if (resolved_key) |key| allocator.free(key);

    if (hasNonEmptyCredential(resolved_key)) return true;

    var holder = providers.holderFromConfig(
        allocator,
        config,
        provider_name,
        null,
    );
    defer holder.deinit();

    return switch (holder) {
        .ollama => true,
        .claude_cli, .codex_cli, .gemini_cli => true,
        .openai_codex => |provider| provider.access_token != null,
        .gemini => |provider| provider.auth != null,
        .vertex => |provider| provider.auth != null and provider.base != null,
        .compatible => !provider_probe.providerRequiresApiKey(provider_name, config.getProviderBaseUrl(provider_name)),
        else => false,
    };
}

fn hasReliabilityCredentialFallback(
    allocator: std.mem.Allocator,
    config: *const Config,
) bool {
    for (config.reliability.api_keys) |key| {
        if (std.mem.trim(u8, key, " \t\r\n").len > 0) return true;
    }

    for (config.reliability.fallback_providers) |provider_name| {
        if (providerHasStartupCredentials(allocator, config, provider_name)) return true;
    }

    return false;
}

pub fn hasStartupProviderCredentials(
    allocator: std.mem.Allocator,
    config: *const Config,
) bool {
    if (providerHasStartupCredentials(allocator, config, config.default_provider)) return true;
    return hasReliabilityCredentialFallback(allocator, config);
}

pub const ChannelRuntime = struct {
    allocator: std.mem.Allocator,
    config: *const Config,
    session_mgr: session_mod.SessionManager,
    provider_bundle: provider_runtime.RuntimeProviderBundle,
    tools: []const tools_mod.Tool,
    mem_rt: ?memory_mod.MemoryRuntime,
    bootstrap_provider: ?bootstrap_mod.BootstrapProvider,
    runtime_observer: *observability.RuntimeObserver,
    subagent_manager: ?*subagent_mod.SubagentManager,
    policy_tracker: *security.RateTracker,
    security_policy: *security.SecurityPolicy,

    /// Initialize the runtime from config — mirrors main.zig:702-786 setup.
    pub fn init(allocator: std.mem.Allocator, config: *const Config) !*ChannelRuntime {
        var runtime_provider = try provider_runtime.RuntimeProviderBundle.init(allocator, config);
        errdefer runtime_provider.deinit();

        const provider_i = runtime_provider.provider();
        const resolved_key = runtime_provider.primaryApiKey();

        const subagent_manager = allocator.create(subagent_mod.SubagentManager) catch null;
        errdefer if (subagent_manager) |mgr| allocator.destroy(mgr);
        if (subagent_manager) |mgr| {
            mgr.* = subagent_mod.SubagentManager.init(allocator, config, null, .{});
            mgr.task_runner = subagent_runner.runTaskWithTools;
            errdefer {
                mgr.deinit();
            }
        }

        // Security policy (same behavior as direct channel loops in main.zig).
        const policy_tracker = try allocator.create(security.RateTracker);
        errdefer allocator.destroy(policy_tracker);
        policy_tracker.* = security.RateTracker.init(allocator, config.autonomy.max_actions_per_hour);
        errdefer policy_tracker.deinit();

        const security_policy = try allocator.create(security.SecurityPolicy);
        errdefer allocator.destroy(security_policy);
        security_policy.* = .{
            .autonomy = config.autonomy.level,
            .workspace_dir = config.workspace_dir,
            .workspace_only = config.autonomy.workspace_only,
            .allowed_commands = security.resolveAllowedCommands(config.autonomy.level, config.autonomy.allowed_commands),
            .max_actions_per_hour = config.autonomy.max_actions_per_hour,
            .require_approval_for_medium_risk = config.autonomy.require_approval_for_medium_risk,
            .block_high_risk_commands = config.autonomy.block_high_risk_commands,
            .block_medium_risk_commands = config.autonomy.block_medium_risk_commands,
            .allow_raw_url_chars = config.autonomy.allow_raw_url_chars,
            .tracker = policy_tracker,
        };

        // Optional memory backend
        var mem_rt = memory_mod.initRuntime(allocator, &config.memory, config.workspace_dir);
        errdefer if (mem_rt) |*rt| rt.deinit();
        const mem_opt: ?memory_mod.Memory = if (mem_rt) |rt| rt.memory else null;

        const bootstrap_provider: ?bootstrap_mod.BootstrapProvider = bootstrap_mod.createProvider(
            allocator,
            config.memory.backend,
            mem_opt,
            config.workspace_dir,
        ) catch null;
        errdefer if (bootstrap_provider) |bp| bp.deinit();

        // Tools
        const tools = tools_mod.allTools(allocator, config.workspace_dir, .{
            .http_enabled = config.http_request.enabled,
            .http_allowed_domains = config.http_request.allowed_domains,
            .http_max_response_size = config.http_request.max_response_size,
            .http_timeout_secs = config.http_request.timeout_secs,
            .web_search_base_url = config.http_request.search_base_url,
            .web_search_provider = config.http_request.search_provider,
            .web_search_fallback_providers = config.http_request.search_fallback_providers,
            .browser_enabled = config.browser.enabled,
            .screenshot_enabled = true,
            .mcp_server_configs = config.mcp_servers,
            .agents = config.agents,
            .configured_providers = config.providers,
            .fallback_api_key = resolved_key,
            .tools_config = config.tools,
            .allowed_paths = config.autonomy.allowed_paths,
            .policy = security_policy,
            .subagent_manager = subagent_manager,
            .bootstrap_provider = bootstrap_provider,
            .backend_name = config.memory.backend,
            .sandbox_backend = config.security.sandbox.backend,
            .sandbox_enabled = config.sandboxEnabled(),
        }) catch &.{};
        errdefer if (tools.len > 0) tools_mod.deinitTools(allocator, tools);

        const runtime_observer = try observability.RuntimeObserver.create(
            allocator,
            .{
                .workspace_dir = config.workspace_dir,
                .backend = config.diagnostics.backend,
                .otel_endpoint = config.diagnostics.otel_endpoint,
                .otel_service_name = config.diagnostics.otel_service_name,
            },
            config.diagnostics.otel_headers,
            &.{},
        );
        errdefer runtime_observer.destroy();
        const obs = runtime_observer.observer();
        if (subagent_manager) |mgr| {
            mgr.observer = runtime_observer.backendObserver();
        }

        // Session manager
        var session_mgr = session_mod.SessionManager.init(allocator, config, provider_i, tools, mem_opt, obs, if (mem_rt) |rt| rt.session_store else null, if (mem_rt) |*rt| rt.response_cache else null);
        session_mgr.policy = security_policy;

        // Self — heap-allocated so pointers remain stable
        const self = try allocator.create(ChannelRuntime);
        self.* = .{
            .allocator = allocator,
            .config = config,
            .session_mgr = session_mgr,
            .provider_bundle = runtime_provider,
            .tools = tools,
            .mem_rt = mem_rt,
            .bootstrap_provider = bootstrap_provider,
            .runtime_observer = runtime_observer,
            .subagent_manager = subagent_manager,
            .policy_tracker = policy_tracker,
            .security_policy = security_policy,
        };
        // Wire MemoryRuntime pointer into SessionManager for /doctor diagnostics
        // and into memory tools for retrieval pipeline + vector sync.
        // self is heap-allocated so the pointer is stable.
        if (self.mem_rt) |*rt| {
            self.session_mgr.mem_rt = rt;
            tools_mod.bindMemoryRuntime(tools, rt);
        }
        return self;
    }

    pub fn deinit(self: *ChannelRuntime) void {
        const alloc = self.allocator;
        self.session_mgr.deinit();
        if (self.tools.len > 0) tools_mod.deinitTools(alloc, self.tools);
        if (self.bootstrap_provider) |bp| bp.deinit();
        if (self.subagent_manager) |mgr| {
            mgr.deinit();
            alloc.destroy(mgr);
        }
        if (self.mem_rt) |*rt| rt.deinit();
        self.provider_bundle.deinit();
        self.policy_tracker.deinit();
        alloc.destroy(self.security_policy);
        alloc.destroy(self.policy_tracker);
        self.runtime_observer.destroy();
        alloc.destroy(self);
    }
};
