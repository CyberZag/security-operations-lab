# Linux triage commands

Read-only commands for `LAB-WEB01`, `LAB-SIEM01`, or `LAB-VULN01`. I run them over SSH from the lab subnet or from the console. I copy the output off the host before I revert a snapshot.

```bash
date -u
timedatectl
hostnamectl
who
w
last -a | head -n 50
ss -lptn
ss -tunap
ps auxf
systemctl list-units --type=service --state=running
sudo ls -la /etc/cron.d /etc/crontab /var/spool/cron
sudo find /home /root -name authorized_keys -print
sudo ausearch -k lab_webroot -ts recent 2>/dev/null | head -n 80
sudo journalctl --since "1 hour ago" -u nginx --no-pager
sudo journalctl --since "1 hour ago" -u ssh --no-pager
```

Web root and config, compared with what I think I deployed:

```bash
sudo find /var/www -type f -printf '%T@ %p\n' | sort -n | tail -n 40
sudo nginx -t
sudo sha256sum /etc/nginx/sites-enabled/* /var/www/lab/index.html
```

Log copy and hash:

```bash
sudo sha256sum /var/log/nginx/lab.access.log
sudo cp -a /var/log/nginx/lab.access.log /tmp/lab.access.log
sha256sum /tmp/lab.access.log
```

I use `sudo` for the reads that need it. I do not `chmod 777` a log directory so that a copy is easier. I do not truncate a log to "clean up" during a case. Rotation can wait.

A listening port I cannot name is the first thing I write on the timeline. A process whose parent is the web server and whose name is a shell is the second.
