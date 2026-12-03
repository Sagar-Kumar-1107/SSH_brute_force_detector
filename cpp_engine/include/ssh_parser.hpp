#pragma once

#include <optional>
#include <string>

namespace ssh_detector {

struct SshEvent {
    std::optional<std::string> timestamp;
    std::optional<std::string> source_ip;
    std::optional<std::string> username;
    std::string event_type;
    std::string raw_message;

    std::string to_json() const;
};

/**
 * Parse a single SSH authentication log line into a normalized SshEvent.
 *
 * @param line Raw log line (trailing CR/LF is stripped).
 * @param default_year Year to assume for BSD syslog timestamps (if nullopt, uses current UTC year).
 */
SshEvent parse_line(const std::string& line, std::optional<int> default_year = std::nullopt);

/**
 * Validate and canonicalize an IPv4 or IPv6 address string.
 * Returns std::nullopt if the input is not a valid IP address.
 */
std::optional<std::string> validate_ip(const std::string& raw_ip);

/**
 * Escape a string for safe JSON output (without surrounding quotes).
 */
std::string escape_json_string(const std::string& input);

}  // namespace ssh_detector
