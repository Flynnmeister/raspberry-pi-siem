# Day 6 - Hardening & Noise Reduction Notes

## Before Allowlist
- Own IP (10.0.0.28) triggered alerts during every test run
- New IP alert fired on ever legitimate login from Mac
- Compromise alert fired after intentional test sequences

## After Allowlist
- Own IP excluded from all detection rules
- Alert volume reduced significantly during testing
- only genuine unkown IPs will trigger new IP alerts

## False Positives Identified
- New IP rule: fired on first legitimate login from Mac (expected, now allowlisted)
- Compromise rule: fired after test sequences using own IP (expected, now allowlisted)

## Threshold Decisions
- 5 failures in 120 seconds chosen to match fail2ban config
- Kepps both layers in sync - Python detects and alerts, fail2ban blocks

## fail2ban Settinsg
- bantime: 600 seconds (10 minutes)
- findtime: 120 seconds
- maxretry: 5 attempts
