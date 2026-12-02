# Playbook: web server compromise

This playbook is for `LAB-WEB01` or for `LAB-VULN01` after a web exercise went further than I planned. The vulnerable host is allowed to be broken during an exercise. It is not allowed to stay broken, and it is not allowed to have a route out.

## Preparation

nginx or Apache logs are shipped. auditd is loaded on `LAB-WEB01`. I have a snapshot `web-hardened-baseline` or `vuln-ready`. The vhost config is in git, so I can diff the live file against the repo.

## Detection and analysis

1. UTC window.
2. Access log and error log for that window. Status codes, source addresses, and paths.
3. A new or modified file under the web root (`lab_webroot` in auditd, or `find` by mtime if auditd was not loaded).
4. A new process running as the web user. Unexpected shell children of the web server are the thing I stop to look at.
5. A new listening port.
6. Authentication logs, in case the web case is also an SSH case.
7. I compare the live nginx config to `configs/nginx/lab-web.conf`. A drift I did not make is part of the timeline.

The web detection rules are hints. A match is a place to look. A miss does not mean the host is fine. Command execution often does not contain the SQL tokens those rules use.

## Containment

- Remove the lab NIC from the VM, or stop the web service, depending on whether I still need the process table. I decide before I act, and I write it down.
- I do not restore the vulnerable host onto the same network as a route out "so I can download a cleaner."
- If `LAB-WEB01` is the one that is suspect, I leave `LAB-VULN01` alone unless the same source address touched it. I check. I do not assume.

## Eradication

- Lab default: export logs and the file I think was added, revert the snapshot, and redeploy the vhost from git.
- If I am practicing file-level cleanup: remove the file I identified, confirm the config diff is explained, restart the service, and watch for the file to return. If it returns, revert.
- Rotate any credential that was in a config file on that VM. A lab TLS key gets reissued. I do not copy the old key back because it was "only a lab."

## Recovery

- Service responds on `10.10.10.40` only.
- A page load from `LAB-KALI` produces one access-log line I can find in the SIEM.
- auditd still loaded.
- Isolation check.
- The next exercise does not start until the snapshot name matches what I think is running.

## Lessons learned

Whether the log would have been enough without shell access to the host. Whether the upload directory could execute code. Whether I had blurred `LAB-WEB01` and `LAB-VULN01`. The hardening change goes into the nginx config in git if it is a general control, with a sentence in the commit about the case. I do not commit a log extract that contains a long exploit string when a description will do.
