#include "ssh_parser.hpp"

#include <cassert>
#include <iostream>
#include <string>

using ssh_detector::parse_line;
using ssh_detector::SshEvent;
using ssh_detector::validate_ip;

namespace {

void test_failed_password_ipv4() {
    SshEvent ev = parse_line(
        "Dec  3 10:15:01 server01 sshd[1234]: Failed password for root from 203.0.113.50 port 51234 ssh2",
        2026
    );
    assert(ev.timestamp == "2026-12-03T10:15:01+00:00");
    assert(ev.source_ip == "203.0.113.50");
    assert(ev.username == "root");
    assert(ev.event_type == "failed_password");
}

void test_failed_password_invalid_user() {
    SshEvent ev = parse_line(
        "Dec  3 10:15:05 server01 sshd[1234]: Failed password for invalid user admin from 198.51.100.42 port 40001 ssh2",
        2026
    );
    assert(ev.source_ip == "198.51.100.42");
    assert(ev.username == "admin");
    assert(ev.event_type == "failed_password");
}

void test_invalid_user_variants() {
    SshEvent ev1 = parse_line(
        "Dec  3 10:16:00 server01 sshd[2222]: Invalid user deploy from 192.0.2.15 port 33333",
        2026
    );
    assert(ev1.event_type == "invalid_user");
    assert(ev1.username == "deploy");
    assert(ev1.source_ip == "192.0.2.15");

    SshEvent ev2 = parse_line(
        "Dec  3 10:16:02 server01 sshd[2222]: Connection closed by invalid user guest 192.0.2.15 port 33334 [preauth]",
        2026
    );
    assert(ev2.event_type == "invalid_user");
    assert(ev2.username == "guest");
    assert(ev2.source_ip == "192.0.2.15");
}

void test_accepted_logins() {
    SshEvent pw = parse_line(
        "2026-12-03T10:20:00Z server01 sshd[3000]: Accepted password for alice from 198.51.100.10 port 50000 ssh2",
        2026
    );
    assert(pw.timestamp == "2026-12-03T10:20:00+00:00");
    assert(pw.event_type == "accepted_password");
    assert(pw.username == "alice");
    assert(pw.source_ip == "198.51.100.10");

    SshEvent pk = parse_line(
        "2026-12-03T10:21:00+05:30 server01 sshd[3001]: Accepted publickey for bob from 2001:0db8:0000:0000:0000:0000:0000:0001 port 50001 ssh2",
        2026
    );
    assert(pk.timestamp == "2026-12-03T10:21:00+05:30");
    assert(pk.event_type == "accepted_publickey");
    assert(pk.username == "bob");
    assert(pk.source_ip == "2001:db8::1");
}

void test_malformed_and_other_lines() {
    SshEvent blank = parse_line("   \r\n", 2026);
    assert(blank.event_type == "parse_error");
    assert(!blank.timestamp.has_value());

    SshEvent bad_ip = parse_line(
        "Dec  3 10:15:01 server01 sshd[1234]: Failed password for root from 999.999.999.999 port 51234 ssh2",
        2026
    );
    assert(bad_ip.event_type == "parse_error");
    assert(!bad_ip.source_ip.has_value());

    SshEvent other_proc = parse_line(
        "Dec  3 10:15:01 server01 systemd[1]: Started OpenBSD Secure Shell server.",
        2026
    );
    assert(other_proc.event_type == "other");
    assert(!other_proc.source_ip.has_value());

    SshEvent other_sshd = parse_line(
        "Dec  3 10:15:01 server01 sshd[100]: Server listening on 0.0.0.0 port 22.",
        2026
    );
    assert(other_sshd.event_type == "other");
}

void test_json_escaping() {
    SshEvent ev = parse_line("bad \"line\" \\ with\tcontrol", 2026);
    std::string json = ev.to_json();
    assert(json.find("\\\"line\\\"") != std::string::npos);
    assert(json.find("\\\\") != std::string::npos);
    assert(json.find("\\t") != std::string::npos);
}

void test_ip_validation() {
    assert(validate_ip("192.0.2.1") == "192.0.2.1");
    assert(validate_ip("2001:0db8::0001") == "2001:db8::1");
    assert(!validate_ip("not-an-ip").has_value());
    assert(!validate_ip("256.1.1.1").has_value());
}

}  // namespace

int main() {
    test_failed_password_ipv4();
    test_failed_password_invalid_user();
    test_invalid_user_variants();
    test_accepted_logins();
    test_malformed_and_other_lines();
    test_json_escaping();
    test_ip_validation();
    std::cout << "All 7 C++ parser unit tests passed.\n";
    return 0;
}
