# OpsBot: Server Log Security Analyzer

import os
import re
from datetime import date

sample_log = """2024-07-01 08:12:01 INFO  UserService - User admin logged in successfully
2024-07-01 08:15:44 ERROR DatabaseService - Connection timeout after 30s
2024-07-01 08:17:02 INFO  CacheService - Cache hit ratio 94%
2024-07-01 08:19:55 FAILED LOGIN - IP 192.168.1.45 attempted user root
2024-07-01 08:22:10 CRITICAL SystemMonitor - Disk usage at 97%, threshold exceeded
2024-07-01 08:25:33 INFO  SchedulerService - Daily backup job started
2024-07-01 08:28:14 ERROR AuthService - JWT token validation failed for user guest
2024-07-01 08:30:01 FAILED LOGIN - IP 10.0.0.21 attempted user administrator
2024-07-01 08:33:47 INFO  PaymentService - Transaction TXN-8821 processed
2024-07-01 08:36:22 CRITICAL SecurityMonitor - Port scan detected from IP 203.0.113.9
2024-07-01 08:40:05 ERROR NetworkService - DNS resolution failed for api.external.com
2024-07-01 08:43:18 FAILED LOGIN - IP 203.0.113.9 attempted user root
2024-07-01 08:46:55 INFO  ReportService - Weekly summary email dispatched
2024-07-01 08:50:30 CRITICAL KernelMonitor - Out of memory event triggered on node-3
2024-07-01 08:53:12 ERROR StorageService - RAID array degraded, disk slot 2 unresponsive
2024-07-01 08:55:44 FAILED LOGIN - IP 203.0.113.9 attempted user deploy
2024-07-01 08:58:01 INFO  UserService - User john.doe logged out
2024-07-01 09:01:17 ERROR MessagingService - Queue depth exceeded 10000 messages
2024-07-01 09:04:39 FAILED LOGIN - IP 172.16.0.88 attempted user admin
2024-07-01 09:07:55 CRITICAL FirewallService - Intrusion attempt blocked from IP 203.0.113.9"""

log_file = "server.log"
with open(log_file, "w") as f:
    f.write(sample_log)

keywords = ["CRITICAL", "ERROR", "FAILED LOGIN"]
alert_lines = []
error_counts = {}

with open(log_file, "r") as f:
    for line in f:
        line = line.strip()
        for keyword in keywords:
            if keyword in line:
                alert_lines.append(line)
                error_counts[keyword] = error_counts.get(keyword, 0) + 1
                break

today = date.today().strftime("%Y-%m-%d")
alert_file = f"security_alert_{today}.txt"

with open(alert_file, "w") as f:
    f.write(f"OpsBot Security Alert Report - {today}\n")
    f.write("=" * 60 + "\n\n")
    f.write("SUMMARY\n")
    f.write("-" * 30 + "\n")
    for key, count in error_counts.items():
        f.write(f"  {key:<15}: {count} occurrence(s)\n")
    f.write(f"\n  TOTAL ALERTS   : {len(alert_lines)}\n")
    f.write("\n" + "=" * 60 + "\n")
    f.write("FLAGGED LOG ENTRIES\n")
    f.write("-" * 30 + "\n")
    for entry in alert_lines:
        f.write(entry + "\n")

total_lines = sample_log.strip().count("\n") + 1
alert_size = os.path.getsize(alert_file)

print("=" * 60)
print("          OpsBot - Security Alert Generator")
print("=" * 60)
print(f"  Source Log       : {log_file}")
print(f"  Total Lines Read : {total_lines}")
print(f"  Alerts Found     : {len(alert_lines)}")
print("-" * 60)
for key, count in error_counts.items():
    print(f"  {key:<20}: {count}")
print("-" * 60)
print(f"  Alert File       : {alert_file}")
print(f"  Alert File Size  : {alert_size} bytes")
print("=" * 60)
print("  OpsBot completed. Review the alert file for details.")
print("=" * 60)
