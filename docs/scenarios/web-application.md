# Scenario: web exercise against DVWA

## Purpose

I use DVWA on `LAB-VULN01` to see what a vulnerable app writes to a log, which rule in this repo notices it, and which fixes belong on `LAB-WEB01` so the same class of bug is not the design of the server I mean to keep.

## Scope

Source: `LAB-KALI`. Target: `http://10.10.10.50` only. `LAB-WEB01` is not the target. Snapshot `pre-web-YYYYMMDD`. The DVWA security level and the lesson names are in the DVWA documentation. I follow that documentation. This page does not repeat exploit payloads, and I do not commit them.

## Exercise

1. Confirm the container or the process is bound to `10.10.10.50`, not to every interface. `ss -lptn` on `LAB-VULN01` is the check.
2. Use the DVWA lessons for SQL injection and for command injection at the security level the upstream guide uses for a first run.
3. Export the web access log for that time window. Do not copy the whole lesson's payload into the portfolio if a trimmed log line plus the rule id tells the story.

## What I expect in the logs

Again, a dictionary, not a claim that I have already produced the line.

- The access log records the method, the path, the query, the status, the source address `10.10.10.10`, and a user agent.
- A SQL-shaped query or a traversal token is what `web_sql_pattern.yml`, `web_path_traversal.yml`, and Wazuh `100180` / `100181` are written to catch.
- A user agent that names a scanner matches `web_scanner_useragent.yml` only if that string is actually in the log. DVWA in a browser will not contain `sqlmap`. I do not run a scanner just to light the rule up, and if I do, I label it as a detection test.
- Command injection may not look like SQL. It may look like a strange query string and a side effect on the host (a new process, a new file). auditd `lab_webroot` or the root `execve` rule is the host-side signal. If those rules were not loaded, the gap is the logging, and I fix that before I declare the app "monitored."

## Detection

I take one real log line from the exercise into `wazuh-logtest` and I record the rule id. If the line does not match, I decide whether the token is outside the rule's patterns or the decoder never marked the event as `web`. Both are pipeline bugs. I write the bug down. I do not weaken the production-shaped vhost on `LAB-WEB01` to make the vulnerable app easier.

## Hardening

These controls belong on `LAB-WEB01`, and they are the reason DVWA does not run there.

- The vhost in `configs/nginx/lab-web.conf` turns off server tokens and directory listing, sets a small body limit, and refuses script execution under `/uploads/`.
- The application, when I write one, uses parameterized queries. I do not "sanitize" by stripping words and calling that a fix.
- The web user cannot write the application code and cannot use sudo.
- TLS is on, even with a lab certificate, so I practice the redirect and the log format I want.
- Security headers in that vhost are a baseline, not a complete web application firewall.
- Patches come through the maintenance window. A vulnerable image does not get a gateway.
- After the exercise I revert `LAB-VULN01` to `vuln-ready` if the lesson changed the guest.

OWASP's pages on SQL injection and path traversal are the defender reading. DVWA's own write-ups are the lab reading. I keep those roles separate.

### Evidence slot: `scenario-web-01`

Capture: the access-log line and the SIEM or logtest result.

Save as: `evidence/scenario-web-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
