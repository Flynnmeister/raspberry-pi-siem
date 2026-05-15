# Incident Report - SSH Brute Force Simulation
Date: 2026-05-14

## Timeline
- T+17:09:09 - Root login attempted from IP 10.0.0.28
- T+19:09:12 - Brute force threshold breached (5 failed logins in 120s)
- T+17:09:23 - Discord alert sent for SSH Brute Force (5 failed logins in 120s)

## Source IP
10.0.0.28 (Mac - authorized simulation)

## RUles Triggered
- T1110 - Brute Force
- T1078.003 - Root Login Attempt
- T1078 - Credential Compromise

## Outcome
All detections fired correctly. No unauthorized access occurred.
