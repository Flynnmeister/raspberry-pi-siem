# MITRE ATT&CK Mapping - Raspberry Pi SIEM

| Detection | MITRE ID | ATT&CK Technique | Rationale |
|---|---|---|---|
| SSH Brute Force | T1110 | Brute Force | 5+ failed logins within 2 mins indiciates automated credential attack. Threshold chosen based on normal login noise observed during baseline. |
| Valid Account Abuse | T1078 | Valid Accounts | Successful login after repeated failures may indicate credential compromise. Attacker may have obtained valid credentials through prior brute force. |
| Remote Service Access | T1021 | Remote Services | SSH is a primary lateral movement vector. Any unauthorized remote access muct be flagged regardless of authentication method used. |
| Root Login Attempt | T1078.003 | Local Accounts | Direct root login attempts indicate privilege escalation intent. Root SSH should never be used in a hardened environment. |

## Justification

**T1110 - Brute Force**
Threshold of 5 failures in 120 seconds was chosen based on observed baseline noise. Legitimate users rarely fail more than 2 logins in a row. Automated tools typically attempt dozens per minute.

**T1078 - Valid Accounts**
A successful login immediately following failures from the same IP is a strong indicator of compromise. This pattern is consistent with credential stuffing and brute force success scenarios.

**T1021 - Remote Services**
SSH is a primary remote access method on Linux systems and a known lateral movement vector. Any access from an unseen IP warrants investigation regardless of whether authentication succeeded.

**T1078.003 - Local Accounts**
Direct root login attempts bypass normal privilege escalation paths and indicate an attacker seeking immediate full system control. Root SSH is disabled on this system, making any attempt inherently suspicious.
