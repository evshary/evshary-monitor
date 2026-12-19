#!/usr/bin/env bash
set -euo pipefail
sudo apt-get install -y auditd
sudo tee /etc/audit/rules.d/evshary-monitor.rules >/dev/null <<'RULES'
-w /etc/passwd -p wa -k evshary_identity
-w /etc/group -p wa -k evshary_identity
-w /etc/shadow -p wa -k evshary_identity
-w /etc/ssh/ -p wa -k evshary_ssh
-w /etc/sudoers -p wa -k evshary_privilege
-w /etc/sudoers.d/ -p wa -k evshary_privilege
-w /etc/systemd/system/ -p wa -k evshary_persistence
-w /etc/cron.d/ -p wa -k evshary_persistence
-w /etc/crontab -p wa -k evshary_persistence
RULES
expected_rules=9
if [[ -d "$HOME/.ssh" ]]; then
  expected_rules=10
  printf '%s\n' "-w $HOME/.ssh/ -p wa -k evshary_ssh" |
    sudo tee -a /etc/audit/rules.d/evshary-monitor.rules >/dev/null
fi
# Ubuntu starts audit-rules.service as a dependency of auditd.
# Request both units in one systemd transaction to avoid parallel rule loaders.
sudo systemctl enable auditd
sudo systemctl start auditd audit-rules.service
sudo auditctl -l | awk -v expected="$expected_rules" '
  /evshary_(identity|ssh|privilege|persistence)/ { print; count++ }
  END { if (count < expected) { print "Expected " expected " monitor audit rules, found " count > "/dev/stderr"; exit 1 } }
'
