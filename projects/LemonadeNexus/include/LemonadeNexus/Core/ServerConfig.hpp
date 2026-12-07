#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nexus::core {

struct ServerConfig {
    // Network
    uint16_t    http_port{9100};
    uint16_t    udp_port{51940};  // mesh + hole-punch (shared UDP port)
    uint16_t    gossip_port{9102};
    uint16_t    stun_port{3478};
    uint16_t    relay_port{9103};
    uint16_t    dns_port{5335};          // internal DNS listen port (behind NAT)
    uint16_t    public_dns_port{53};     // DNS port advertised to clients (NAT-mapped to dns_port)
    std::string bind_address{"0.0.0.0"};
    std::string public_ip;              // public-facing IP for DNS glue records (auto-detected if empty)
    std::string region;                 // cloud region code (e.g. "us-east", auto-detected if empty)
    std::string mesh_interface{"nexus0"}; // BoringTun dataplane instance name

    // Storage
    std::string data_root{"data"};

    // Auth
    std::string rp_id{"lemonade-nexus.local"};
    std::string jwt_secret; // empty = auto-generate & persist

    // Server identity
    std::string root_pubkey; // hex Ed25519 pubkey of the root management key

    // Pinned Genesis bootstrap anchor (base64 Ed25519). Verification anchor
    // only: its authority ends at Epoch 1 activation (architecture 14).
    // Mandatory for a normal daemon start; empty is valid only in the CLI
    // modes that establish it.
    std::string genesis_pubkey;

    // Gossip
    std::vector<std::string> seed_peers; // ["host:port", ...]

    // Rate limiting
    uint32_t rate_limit_rpm{120};
    uint32_t rate_limit_burst{20};

    // Logging
    std::string log_level{"info"};

    // ACME certificate provider
    std::string acme_provider{"letsencrypt"}; // "letsencrypt", "letsencrypt_staging", "zerossl"
    std::string acme_eab_kid;                // ZeroSSL External Account Binding Key ID
    std::string acme_eab_hmac_key;           // ZeroSSL EAB HMAC key (base64url)
    std::string dns_provider{"local"};       // "local" = self-hosted authoritative DNS, "cloudflare" = API fallback

    // Server hostname (used for ACME TLS cert: <hostname>.srv.<dns_base_domain>)
    std::string server_hostname;             // e.g. "central" -> "central.srv.lemonade-nexus.io"

    // DNS resolution
    std::string dns_base_domain{"lemonade-nexus.io"};
    std::string dns_ns_hostname;            // this server's NS hostname (e.g. "ns1.lemonade-nexus.io")

    // Deprecated, parse-only: release authority is the Genesis-delegated key
    // in the packaged approval; never consulted as a trust input.
    std::string release_signing_pubkey;

    // GitHub release manifest fetching (auto-fetch signed manifests for older versions)
    std::string github_releases_url;              // e.g. "https://api.github.com/repos/owner/repo/releases"
    uint32_t    manifest_fetch_interval_sec{3600}; // how often to check GitHub (default 1 hour)
    std::string minimum_version;                   // optional semver floor, e.g. "1.2.0"

    // Dynamic DNS (Namecheap)
    std::string ddns_domain;                  // base domain, e.g. "example.com"
    std::string ddns_password;                // Namecheap DDNS password (root server only)
    uint32_t    ddns_update_interval_sec{300};
    bool        ddns_enabled{false};

    /// Serve the transport bridge (Network/TransportBridge.hpp) on the
    /// public HTTPS listener: WebSocket routes to this server's mesh
    /// transport port and relay port, for clients on networks that block
    /// UDP. Default off.
    bool        transport_bridge{false};
    /// Other public routes to this server's bridge dataplane route, absolute
    /// "wss://" URLs (for example through a tunnel provider). Clients try
    /// them in order after the route on the public listener.
    std::vector<std::string> transport_bridge_urls;
    /// Bridge connections at once, and per client address. Behind a TCP
    /// pass-through proxy (SNI routing) every client has the proxy's
    /// address: raise the per-address limit there.
    std::size_t transport_bridge_max_connections{32};
    std::size_t transport_bridge_max_per_ip{4};
    /// Peer addresses of a trusted reverse proxy (a local cloudflared). A
    /// bridge connection from one of them is counted against the client
    /// address in its CF-Connecting-IP header.
    std::vector<std::string> transport_bridge_trusted_proxies{"127.0.0.1", "::1"};

    /// Operator admission list for new devices (CESARops fork). Empty URL = open
    /// registration as upstream. "http://host:port" of the gate service.
    std::string admission_gate_url;
    /// File that holds the bearer token for the gate's /v1 routes (mode 0600, not in a repo).
    std::string admission_token_file;
    /// File that holds the token for POST /api/admission/kick and GET /api/admission/members
    /// on the private listener. Unset: those routes are not registered.
    std::string admission_kick_token_file;

    // First-run CLI mode: initialize the data directory (identity + gossip
    // keypairs), print onboarding info (pubkeys, node ID, next steps), and exit.
    bool        first_run{false};

    // --- Operator trust (LEMONADE_NEXUS_OPERATOR_TRUST builds only) ---------
    // OPERATOR TRUST, NOT HARDWARE TRUST: base64 Ed25519 root key that signs
    // servers in under AttestationProfileId::OperatorEnrolled. A default build
    // ignores it with a warning. See docs/Operator-Trust.md.
    std::string operator_root_pubkey;
    std::vector<std::string> operator_approved_binaries;   // hex SHA-256 pins, optional
    // CLI modes: --operator-keygen <file> ; --operator-enroll <node-gossip-b64>
    // [--operator-keyfile <file>] [--operator-enroll-out <file>] [--operator-binary-sha256 <hex>]
    std::string operator_keygen_path;
    std::string operator_enroll_node_pubkey;
    std::string operator_enroll_keyfile;
    std::string operator_enroll_out;
    std::string operator_enroll_binary_sha256;

    // Enrollment CLI mode (non-empty = run enrollment and exit)
    std::string enroll_server_pubkey;
    std::string enroll_server_id;
    std::string enroll_tpm_ak_pubkey;  // base64 DER SPKI platform binding key to pin in the cert
    std::string enroll_tpm_ek_cert_path; // optional path to the joining TPM's EK cert (PEM)
    std::string revoke_server_pubkey;
    bool        verify_platform{false};    // run the platform evidence probe and exit
    std::string verify_platform_blob;      // optional: verify a captured HCL blob instead of this host's

    // Manifest CLI mode
    std::string add_manifest_path;  // path to a release manifest JSON to import

    // Tree merge ceremony (design A9), root-side and server-side CLI modes.
    std::string sign_tree_merge_preimage;   // --sign-tree-merge <preimage> <signature-out>
    std::string sign_tree_merge_out;
    std::string install_tree_merge_path;    // --install-tree-merge <commit.json>

    // Runtime-only: path the config was loaded from (not persisted to JSON).
    std::string config_path{"lemonade-nexus.json"};
    // Linux Tier-1 package contract. Process-inherited SP_* variables are
    // ignored; the fixed JSON and explicitly parsed measured env file are the
    // only configuration sources. Any error refuses startup.
    bool        tier1_authority_contract{false};
    std::string tier1_contract_error;

    // Onboarding — candidate side (--onboard-server [host:port])
    bool        onboard_server{false};       // run the onboarding client and exit
    std::string onboard_target;              // optional "<fqdn>[:port]" of a mesh server (else DNS discovery)
    std::string onboard_addr;                // optional IP to pin the connect to, while still verifying onboard_target's cert (runtime-only)
    std::string onboard_server_id;           // requested DNS label (auto-derived if empty)
    uint32_t    onboard_timeout_sec{900};    // give up waiting for admission after this
    std::string onboard_token;               // single-use enrollment token (runtime-only, never persisted)

    // Onboarding — mesh side
    bool        mint_admission_token{false};       // CLI mode: mint an enrollment token and exit (runtime-only)
    std::string mint_token_candidate;              // optional base64 candidate key to bind (runtime-only)
    uint32_t    mint_token_ttl_sec{600};           // minted-token TTL (runtime-only)
    uint32_t    onboard_request_ttl_sec{3600};     // pending admission lifetime
    uint32_t    onboard_max_pending{8};            // cap on concurrent pending admissions

    // Private API (dual-server mode — auto-enabled once tunnel IP is allocated)
    uint16_t    private_http_port{9101};     // Private API port (VPN-only)

    // Quorum-based enrollment

    // TEE attestation is not configurable: Tier 1 is granted only by a verified
    // evidence chain produced at startup, and enforcement is always on. The retired
    // knobs (require_tee_attestation, tee_platform_override, require_binary_attestation,
    // tee_attestation_validity_sec) were variously unreachable, inert, or dead.
};

/// Load config, highest priority first: env vars > CLI args > config file >
/// defaults. Exceptions: an explicit --root-pubkey or --genesis-pubkey wins
/// over its SP_* variable, and SP_SEED_PEERS appends to the seed list. With
/// --tier1-authority-contract, inherited SP_* variables are ignored, only
/// SP_LOG_LEVEL from the fixed environment file applies, and a trust-key CLI
/// override sets tier1_contract_error.
/// A boolean SP_* variable takes a value that parse_bool_flag accepts. Any
/// other value is logged at error level and turns the setting off, except
/// that SP_DDNS_ENABLED then stays off. Settings of removed features are
/// accepted and ignored with a warning.
[[nodiscard]] ServerConfig load_config(int argc, char* argv[]);

/// Parse a boolean flag value, ignoring ASCII case: "1", "true", "yes", and
/// "on" are true; "0", "false", "no", and "off" are false. nullopt for any
/// other text, including the empty string.
[[nodiscard]] std::optional<bool> parse_bool_flag(std::string_view text);

[[nodiscard]] bool load_tier1_environment_file(ServerConfig& config,
                                                const std::string& path,
                                                std::string& error);

/// Validate and log errors. Returns false if config is fatally invalid.
[[nodiscard]] bool validate_config(const ServerConfig& config);

/// Print usage/help text.
void print_usage(const char* prog);

/// Read-only: nothing writes a whole ServerConfig back. The one config write-back
/// is the two-key merge in OnboardingClient.
void from_json(const nlohmann::json& j, ServerConfig& c);

} // namespace nexus::core
