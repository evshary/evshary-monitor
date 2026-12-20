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
for path in /etc/hostname /etc/anacrontab /etc/systemd/user /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron/crontabs "$HOME/.config/systemd/user" "$HOME/.local/share/systemd/user"; do
  if [[ -e "$path" ]]; then
    printf '%s\n' "-w $path -p wa -k evshary_persistence" |
      sudo tee -a /etc/audit/rules.d/evshary-monitor.rules >/dev/null
    expected_rules=$((expected_rules + 1))
  fi
done
if [[ -d "$HOME/.ssh" ]]; then
  printf '%s\n' "-w $HOME/.ssh/ -p wa -k evshary_ssh" |
    sudo tee -a /etc/audit/rules.d/evshary-monitor.rules >/dev/null
  expected_rules=$((expected_rules + 1))
fi
# Ubuntu starts audit-rules.service as a dependency of auditd.
# Request both units in one systemd transaction to avoid parallel rule loaders.
sudo systemctl enable auditd
sudo systemctl start auditd audit-rules.service
sudo auditctl -l | awk -v expected="$expected_rules" '
  /evshary_(identity|ssh|privilege|persistence)/ { print; count++ }
  END { if (count < expected) { print "Expected " expected " monitor audit rules, found " count > "/dev/stderr"; exit 1 } }
'
