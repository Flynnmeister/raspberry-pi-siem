import re
import time
import requests
from collections import defaultdict
from datetime import datetime

# ===========================================================
# CONFIG
# ATT&CK: All rules map to MITRE techniques defined per rule
# ===========================================================

ALLOWLIST = ["10.0.0.28"] #Mac's IP
WEBHOOK_URL = "https://discord.com/api/webhooks/1504579048477692034/1CNhfeWETikInOeaJ8NSoRFu6K69BS-myLFONme01btP2HBkyuRtuDbnkM_sV6ki8fw8"
LOG_FILE = "/var/log/fluent-bit-output/auth"
CHECK_INTERVAL = 10   # seconds between scans
BRUTE_THRESHOLD = 5   # failed logins before alert
BRUTE_WINDOW = 120    # seconds to track failures (2 min)

# Track failed attempts per IP: {ip: [timestamp, timestamp, ...]}
failed_attempts = defaultdict(list)

# Track IPs we've seen successfully log in before
seen_ips = set()

# ==========================================================
# HELPER: Parse a line from auth log
# ==========================================================

def get_timestamp():
	return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def alert(rule_name, mitre_id, detail=""):
	timestamp = get_timestamp()
	# Print to terminal
	print(f"\n[ALERT] {timestamp}")
	print(f"  Rule     : {rule_name}")
	print(f"  MITRE    : {mitre_id}")
	print(f"  Detail   : {detail}")
	print("-" * 60)
	# Send to Discord
	message = (
		f"** SIEM Alert** - {timestamp}\n"
		f"**Rule:** {rule_name}\n"
		f"**MITRE:** {mitre_id}\n"
		f"**Detail:** {detail}\n"
	)
	try:
		requests.post(WEBHOOK_URL, json={"content": message})
	except Exception as e:
		print(f" [!] Discord alert failed: {e}")

# =========================================================
# RULE 1: Brute Force Detection (T1110)
# WHY: >5 failed logins in 2 min = likely automated attack
# =========================================================

def check_brute_force(ip):
	now = time.time()
	# Keep only attempts within the time window
	failed_attempts[ip] = [
		t for t in failed_attempts[ip]
		if now - t < BRUTE_WINDOW
	]
	if len(failed_attempts[ip]) >= BRUTE_THRESHOLD:
		alert(
			"SSH Brute Force",
			"T1110",
			f"IP {ip} had {len(failed_attempts[ip])} failed logins in {BRUTE_WINDOW}s"
		)
		failed_attempts[ip] = [] # reset after alert

# ==========================================================
# RULE 2: Anomalous Access - New IP (T1078)
# WHY: Login from unseen IP may indicate stolen credentials
# ==========================================================

def check_new_ip(ip, user):
	if ip not in seen_ips:
		alert(
			"Login From New IP"
			"T1078",
			f"First-seen login from IP {ip} as user '{user}'"
		)
	seen_ips.add(ip)

# =========================================================
# RULE 3: Root Login Attempt (T1078.003)
# WHY: Direct root login = privilege escalation attempt
# =========================================================

def check_root_login(user, ip):
	if user == "root":
		alert(
			"Root Login Attempt",
			"T1078.003",
			f"Root login attempted from IP {ip}"
		)

# ================================================================
# RULE 4: Successful Login After Failures (Credential Compromise)
# WHY: Success after failures may mean brute for worked
# ================================================================

def check_compromise(ip, user):
	if ip in failed_attempts and len(failed_attempts[ip]) > 0:
		alert(
			"Possible Credential Compromise",
			"T1078",
			f"Successful login from {ip} as '{user}' after prior failures"
		)
		failed_attempts[ip] = []

# =========================================================
# MAIN: Tail the auth log and apply all rules
# =========================================================

def monitor():
	print(f"[*] Starting SIEM monitor - watching {LOG_FILE}")
	print(f"[*] Brute force threshold: {BRUTE_THRESHOLD} fails in {BRUTE_WINDOW}s")
	print("-" * 60)

	with open(LOG_FILE, "r") as f:
		f.seek(0,2) # Jump to end of file (tail mode)
		while True:
			line = f.readline()
			if not line:
				time.sleep(1)
				continue

			# Detect failed password attempt
			fail_match = re.search(
				r"(?:Failed (?:password|publickey) for (?:invalid user )?|Invalid user )(\S+) from (\S+)", line
			)
			if fail_match:
				user, ip = fail_match.group(1), fail_match.group(2)
				if ip not in ALLOWLIST:
					failed_attempts[ip].append(time.time())
					check_brute_force(ip)
					check_root_login(user, ip)

			# Detect root privilege use (T1078.003)
			root_match = re.search(
				r"USER=root.*COMMAND=(.+)", line
			)
			if root_match:
				check_root_login("root", "local")

			# Detect successful login
			success_match = re.search(
				r"Accepted (?:password|publickey) for (\S+) from (\S+)", line
			)
			if success_match:
				user, ip = success_match.group(1), success_match.group(2)
				if ip not in ALLOWLIST:
					check_compromise(ip, user)
					check_new_ip(ip, user)

if __name__ == "__main__":
	try:
		monitor()
	except KeyboardInterrupt:
		print("\n[*] Monitor stopped.")
