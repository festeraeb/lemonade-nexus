#pragma once

// Client-side address map. A device that reaches the servers through a forward (for example a phone
// that reaches LAN-only servers over Tailscale) cannot use the hosts and IPv4 addresses the servers
// advertise. The host app sets a map from advertised host or IPv4 to an address the device can reach;
// the SDK applies it to the HTTPS clients (name -> address, the certificate is still verified against
// the name), the server's dataplane endpoint, relay endpoints and peer endpoints. Process-wide, empty
// by default (no change). A server never sets it.
//
// A key with a port ("w1.example.lan:9821") is an endpoint alias: HTTPS for that server endpoint is
// dialled at the value ("nexus.example.com:443") instead, with TLS checked against the value's name
// (for example a public certificate in front of a tunnel). The server endpoint keeps its own name and
// port everywhere else, so Tier 1 endpoint proofs, which sign the server's own host and port, still
// match; they authenticate the server end to end whatever carries the HTTPS.

#include <map>
#include <mutex>
#include <cstdint>
#include <string>
#include <utility>

namespace nexus::network {

class AddressMap {
public:
    static void set(std::map<std::string, std::string> m) {
        auto& s = state();
        std::lock_guard lock(s.mtx);
        s.map = std::move(m);
    }
    static std::map<std::string, std::string> all() {
        auto& s = state();
        std::lock_guard lock(s.mtx);
        return s.map;
    }
    static bool empty() {
        auto& s = state();
        std::lock_guard lock(s.mtx);
        return s.map.empty();
    }
    /// The address to use for `host` (itself when not in the map).
    static std::string host(const std::string& host) {
        auto& s = state();
        std::lock_guard lock(s.mtx);
        auto it = s.map.find(host);
        return it == s.map.end() ? host : it->second;
    }
    /// "host:port" with the host mapped; anything without a port is returned unchanged.
    static std::string endpoint(const std::string& ep) {
        const auto colon = ep.rfind(':');
        if (colon == std::string::npos || colon == 0) return ep;
        return host(ep.substr(0, colon)) + ep.substr(colon);
    }

    /// Where to dial HTTPS for the server endpoint host:port (itself when it has no alias).
    static std::pair<std::string, uint16_t> dial(const std::string& host, uint16_t port) {
        auto& s = state();
        std::lock_guard lock(s.mtx);
        auto it = s.map.find(host + ":" + std::to_string(port));
        if (it == s.map.end()) return {host, port};
        const auto& v = it->second;
        const auto colon = v.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= v.size()) return {host, port};
        try {
            const int p = std::stoi(v.substr(colon + 1));
            if (p <= 0 || p > 65535) return {host, port};
            return {v.substr(0, colon), static_cast<uint16_t>(p)};
        } catch (...) {
            return {host, port};
        }
    }

private:
    struct State {
        std::mutex mtx;
        std::map<std::string, std::string> map;
    };
    static State& state() {
        static State s;
        return s;
    }
};

}  // namespace nexus::network
