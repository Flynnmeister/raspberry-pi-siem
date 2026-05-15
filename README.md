# Raspberry Pi SIEM - Home Lab Project

## Overview
A fully functional SIEM built on a Raspberry Pi that detects SSH-based attacks in real time, maps detection to MITRE ATT&CK, and delivers alerts via Discord webhook.

## Architecture
Raspberry Pi OS Lite -> Fluent Bit -> Python Detection Engine -> Discord Alerts

## Tech Stack
- OS: Raspberry Pi OS Lite
- Log Collector: Fluent Bit
- Detection: Python 3
- Alerting: Discord Webhook
- Framework: MITRE ATT&CK

## Detection Rules

| Rule | MITRE ID | Trigger |
|---|---|---|
| SSH Brute Force | T1110 | 5+ failed logins in 30 seconds |
| Valid Account Abuse | T1078 | Successful login after prior failures |
| Root Login Attempt | T1078.003 | Any login attempt as root |
| New IP Login | T1021 | Successful login from unseen IP |

## Project Structure
- detection.py - Python detection engine with all 4 rules
- fluent-bit.conf - Log collector configuration
- incident_report.md - Sample incident report from Day 4 simulation
- mitre_hardening.md - Full MITRE ATT&CK mapping with justifications
- hardening_notes.md - fail2ban and UFW hardening notes

## Key Outcomes
- Real-time SSH attacks detection with sub-second alerting
- MITRE ATT&CK mapped detections matching enterprise SOC standards
- Automated IP blocking via fail2ban
- Full incident timeline documentation

## Skills Demonstrated
- Linux system administration
- Log collection and pipeline configuration
- Python scripting for security automation
- MITRE ATT&CK framework application
- Incident response documentation
