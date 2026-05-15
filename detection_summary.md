# Detection Summary

| Rule | Trigger | MITRE ID | Alert Method | Outcome |
|---|---|---|---|---|
| SSH Brute Force | 5+ failed logins in 120s | T1110 | Discord webhook | IP tracked, fail2ban bans after threshold |
| Valid Account Abuse | Success after failures from same IP | T1078 | Discord webhook | Flagged for analyst review |
| Root Login Attempt | Any root SSH attempt | T1078.003 | Discord webhook | Logged and alerted immediately |
| New IP Login | First-seen IP successful login | T1021 | Discord webhook | Flagged for analyst review |

## Thresholds
- Brute force window: 120 seconds
- Brute force thresholds: 5 failed attempts
- fail2ban bantime: 600 seconds
- Allowlisted IPs: home network (excluded from alerting)
