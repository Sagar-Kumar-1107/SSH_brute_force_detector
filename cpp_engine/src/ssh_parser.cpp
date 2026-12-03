#include "ssh_parser.hpp"

#include <arpa/inet.h>
#include <cctype>
#include <ctime>
#include <iomanip>
#include <regex>
#include <sstream>
#include <utility>
#include <vector>

namespace ssh_detector {

namespace {

int current_utc_year() {
    std::time_t now = std::time(nullptr);
    std::tm utc_tm{};
    gmtime_r(&now, &utc_tm);
    return utc_tm.tm_year + 1900;
}

bool is_leap_year(int year) {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

int days_in_month(int year, int month) {
    static constexpr int kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && is_leap_year(year)) {
        return 29;
    }
    return kDays[month - 1];
}

int month_from_abbr(const std::string& abbr) {
    static const std::pair<const char*, int> kMonths[] = {
        {"Jan", 1}, {"Feb", 2}, {"Mar", 3}, {"Apr", 4},
        {"May", 5}, {"Jun", 6}, {"Jul", 7}, {"Aug", 8},
        {"Sep", 9}, {"Oct", 10}, {"Nov", 11}, {"Dec", 12},
    };
    for (const auto& entry : kMonths) {
        if (abbr == entry.first) {
            return entry.second;
        }
    }
    return 0;
}

std::string format_iso_datetime(
    int year,
    int month,
    int day,
    int hour,
    int minute,
    int second,
    const std::string& frac,
    const std::string& tz_offset
) {
    std::ostringstream oss;
    oss << std::setfill('0')
        << std::setw(4) << year << '-'
        << std::setw(2) << month << '-'
        << std::setw(2) << day << 'T'
        << std::setw(2) << hour << ':'
        << std::setw(2) << minute << ':'
        << std::setw(2) << second;
    if (!frac.empty()) {
        oss << '.' << frac;
    }
    oss << tz_offset;
    return oss.str();
}

std::optional<std::string> parse_timestamp(const std::string& ts_str, int default_year) {
    if (ts_str.empty()) {
        return std::nullopt;
    }

    if (std::isdigit(static_cast<unsigned char>(ts_str[0]))) {
        static const std::regex kIsoRe(
            R"(^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$)"
        );
        std::smatch match;
        if (!std::regex_match(ts_str, match, kIsoRe)) {
            return std::nullopt;
        }

        int year = std::stoi(match[1].str());
        int month = std::stoi(match[2].str());
        int day = std::stoi(match[3].str());
        int hour = std::stoi(match[4].str());
        int minute = std::stoi(match[5].str());
        int second = std::stoi(match[6].str());

        if (month < 1 || month > 12 || day < 1 || day > days_in_month(year, month)) {
            return std::nullopt;
        }
        if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
            return std::nullopt;
        }

        std::string frac = match[7].matched ? match[7].str() : "";
        if (!frac.empty()) {
            // Match Python datetime.isoformat() microsecond precision.
            if (frac.size() < 6) {
                frac.append(6 - frac.size(), '0');
            } else if (frac.size() > 6) {
                frac = frac.substr(0, 6);
            }
        }

        std::string tz_offset = "+00:00";
        if (match[8].matched) {
            std::string raw_tz = match[8].str();
            if (raw_tz != "Z") {
                char sign = raw_tz[0];
                std::string digits = raw_tz.substr(1);
                if (digits.size() == 4) {
                    digits.insert(2, ":");
                }
                int tz_h = std::stoi(digits.substr(0, 2));
                int tz_m = std::stoi(digits.substr(3, 2));
                if (tz_h > 23 || tz_m > 59) {
                    return std::nullopt;
                }
                tz_offset = std::string(1, sign) + digits;
            }
        }

        return format_iso_datetime(year, month, day, hour, minute, second, frac, tz_offset);
    }

    static const std::regex kBsdRe(R"(^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$)");
    std::smatch match;
    if (!std::regex_match(ts_str, match, kBsdRe)) {
        return std::nullopt;
    }

    int month = month_from_abbr(match[1].str());
    int day = std::stoi(match[2].str());
    int hour = std::stoi(match[3].str());
    int minute = std::stoi(match[4].str());
    int second = std::stoi(match[5].str());

    if (month == 0 || day < 1 || day > days_in_month(default_year, month)) {
        return std::nullopt;
    }
    if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
        return std::nullopt;
    }

    return format_iso_datetime(default_year, month, day, hour, minute, second, "", "+00:00");
}

bool starts_with(const std::string& text, const std::string& prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

std::string strip_trailing_crlf(const std::string& line) {
    std::size_t end = line.size();
    while (end > 0 && (line[end - 1] == '\n' || line[end - 1] == '\r')) {
        --end;
    }
    return line.substr(0, end);
}

bool is_blank(const std::string& text) {
    for (unsigned char ch : text) {
        if (!std::isspace(ch)) {
            return false;
        }
    }
    return true;
}

std::string json_field(const std::optional<std::string>& val) {
    if (!val.has_value()) {
        return "null";
    }
    return "\"" + escape_json_string(*val) + "\"";
}

}  // namespace

std::string escape_json_string(const std::string& input) {
    std::ostringstream oss;
    for (unsigned char ch : input) {
        switch (ch) {
            case '"':
                oss << "\\\"";
                break;
            case '\\':
                oss << "\\\\";
                break;
            case '\b':
                oss << "\\b";
                break;
            case '\f':
                oss << "\\f";
                break;
            case '\n':
                oss << "\\n";
                break;
            case '\r':
                oss << "\\r";
                break;
            case '\t':
                oss << "\\t";
                break;
            default:
                if (ch < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<int>(ch) << std::dec;
                } else {
                    oss << static_cast<char>(ch);
                }
                break;
        }
    }
    return oss.str();
}

std::string SshEvent::to_json() const {
    std::ostringstream oss;
    oss << "{"
        << "\"timestamp\":" << json_field(timestamp) << ","
        << "\"source_ip\":" << json_field(source_ip) << ","
        << "\"username\":" << json_field(username) << ","
        << "\"event_type\":\"" << escape_json_string(event_type) << "\","
        << "\"raw_message\":\"" << escape_json_string(raw_message) << "\""
        << "}";
    return oss.str();
}

std::optional<std::string> validate_ip(const std::string& raw_ip) {
    struct in_addr ipv4_addr{};
    if (inet_pton(AF_INET, raw_ip.c_str(), &ipv4_addr) == 1) {
        char buf[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &ipv4_addr, buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    }

    struct in6_addr ipv6_addr{};
    if (inet_pton(AF_INET6, raw_ip.c_str(), &ipv6_addr) == 1) {
        char buf[INET6_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET6, &ipv6_addr, buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    }

    return std::nullopt;
}

SshEvent parse_line(const std::string& line, std::optional<int> default_year) {
    std::string raw = strip_trailing_crlf(line);
    if (is_blank(raw)) {
        return SshEvent{std::nullopt, std::nullopt, std::nullopt, "parse_error", raw};
    }

    static const std::regex kSyslogPrefixRe(
        R"(^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+\S+\s+([^\[:\s]+)(?:\[\d+\])?:\s*(.*)$)"
    );

    std::smatch prefix_match;
    if (!std::regex_match(raw, prefix_match, kSyslogPrefixRe)) {
        return SshEvent{std::nullopt, std::nullopt, std::nullopt, "parse_error", raw};
    }

    int year = default_year.value_or(current_utc_year());
    auto timestamp = parse_timestamp(prefix_match[1].str(), year);
    if (!timestamp.has_value()) {
        return SshEvent{std::nullopt, std::nullopt, std::nullopt, "parse_error", raw};
    }

    std::string proc = prefix_match[2].str();
    std::string msg = prefix_match[3].str();

    if (proc != "sshd") {
        return SshEvent{timestamp, std::nullopt, std::nullopt, "other", raw};
    }

    static const std::vector<std::pair<std::string, std::regex>> kSshdPatterns = {
        {
            "failed_password",
            std::regex(R"(^Failed password for (?:invalid user )?(\S+) from (\S+) port \d+(?:\s|$).*)"),
        },
        {
            "invalid_user",
            std::regex(R"(^(?:Invalid user|Connection closed by invalid user|Disconnected from invalid user) (\S+) (?:from )?(\S+) port \d+(?:\s|$).*)"),
        },
        {
            "accepted_password",
            std::regex(R"(^Accepted password for (\S+) from (\S+) port \d+(?:\s|$).*)"),
        },
        {
            "accepted_publickey",
            std::regex(R"(^Accepted publickey for (\S+) from (\S+) port \d+(?:\s|$).*)"),
        },
    };

    for (const auto& entry : kSshdPatterns) {
        std::smatch match;
        if (std::regex_match(msg, match, entry.second)) {
            auto ip = validate_ip(match[2].str());
            if (!ip.has_value()) {
                return SshEvent{timestamp, std::nullopt, std::nullopt, "parse_error", raw};
            }
            return SshEvent{timestamp, ip, match[1].str(), entry.first, raw};
        }
    }

    static const char* kTruncatedAuthPrefixes[] = {
        "Failed password ",
        "Invalid user ",
        "Accepted password ",
        "Accepted publickey ",
    };
    for (const char* prefix : kTruncatedAuthPrefixes) {
        if (starts_with(msg, prefix)) {
            return SshEvent{timestamp, std::nullopt, std::nullopt, "parse_error", raw};
        }
    }

    static const char* kOtherSshdPrefixes[] = {
        "Server listening on ",
        "Received disconnect from ",
        "Disconnected from ",
        "Connection closed by ",
        "pam_unix(",
    };
    for (const char* prefix : kOtherSshdPrefixes) {
        if (starts_with(msg, prefix)) {
            return SshEvent{timestamp, std::nullopt, std::nullopt, "other", raw};
        }
    }

    return SshEvent{timestamp, std::nullopt, std::nullopt, "parse_error", raw};
}

}  // namespace ssh_detector
