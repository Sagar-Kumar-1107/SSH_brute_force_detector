# Security Notes & Safe Response Guidance

## Threat Model & Defensive Controls

- **Untrusted Log Input:** Log lines may contain attacker-controlled usernames, hostnames, or control characters.
  - **Parser Validation:** IPs are validated and canonicalized (`ipaddress` in Python; `inet_pton`/`inet_ntop` in C++). Unrecognized or malformed lines yield `parse_error` / `other` without crashing.
  - **SQL Injection Prevention:** `python_engine/database.py` uses parameterized SQL (`?` placeholders) exclusively; no string interpolation of log fields or filter inputs into SQL.
  - **XSS Prevention:** `dashboard/templates/index.html` relies on Jinja2 automatic HTML escaping and never applies `| safe` to log data.
- **Least Privilege & Local Binding:**
  - The Flask dashboard binds to `127.0.0.1:5000` by default and exposes read-only `GET` endpoints only.
  - Log files should be read with least privilege (e.g., `adm` group read access on `/var/log/auth.log` rather than running the dashboard as `root`).
- **False Positives & Allowlisting:**
  - Legitimate users mistyping passwords or automated jump hosts can trigger bursts. Configure trusted jump hosts, monitoring nodes, and loopback (`127.0.0.1`, `::1`) in `allowlist` inside `config/detector.toml`.

## Phase 10: Safe Automated Response (Fail2Ban & Firewall Recovery)

> **Warning:** Never enable automatic firewall blocking on a remote SSH server without an allowlist and out-of-band console recovery access.

1. **Prefer Maintained Tools (`Fail2Ban`) Over Custom Raw `iptables` Scripts:**
   - Fail2Ban handles ban expiration (`bantime`), rolling windows (`findtime`), thresholds (`maxretry`), and `ignoreip` allowlists reliably.
   - Example `/etc/fail2ban/jail.local` snippet for SSH:
     ```ini
     [sshd]
     enabled = true
     maxretry = 5
     findtime = 60
     bantime = 600
     ignoreip = 127.0.0.1/8 ::1
     ```
2. **Recovery Steps if an Admin IP Is Accidentally Blocked:**
   - **Fail2Ban:** `sudo fail2ban-client set sshd unbanip <IP_ADDRESS>`
   - **UFW:** `sudo ufw status numbered` then `sudo ufw delete <RULE_NUMBER>`
   - **nftables:** `sudo nft list ruleset` then remove the offending rule handle.
3. **Repository Hygiene:**
   - Never commit real `/var/log/auth.log` files, `config/detector.toml`, `data/*.db`, or private keys. Sample logs use RFC 5737 / RFC 3849 documentation IP ranges only.
