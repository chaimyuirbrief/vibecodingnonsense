# Ubuntu 26.04 LTS Standard Server Baseline

> **How to use this file:** paste it into an AI that has terminal and sudo access to a fresh
> Ubuntu 26.04 LTS machine. If you use [`01-AI_INSTRUCTIONS.md`](01-AI_INSTRUCTIONS.md), run that
> first so this setup is logged.

I have a brand-new installation of Ubuntu 26.04 LTS that I want to turn into my standard, properly
maintained general-purpose server.

You have terminal and sudo access to this machine.

I want you to perform a complete one-time Ubuntu server baseline setup. The goal is that after you
finish, I can treat this machine as having my standard server setup already completed and move on
to whatever application or service the server is actually intended to run.

This should be a universal Ubuntu server baseline, not a specialized Docker, Kubernetes, web
server, database server, or enterprise-management setup.

## Important

- Research current Ubuntu 26.04 LTS best practices before making configuration decisions.
- Prefer official Ubuntu documentation and current upstream documentation.
- Do not blindly copy old Ubuntu 20.04/22.04/24.04 guides.
- Do not blindly execute a giant script without first inspecting the machine.
- Make changes idempotent. Running this setup again should be safe.
- Do not unnecessarily break networking, SSH, virtualization, containers, GUI functionality, or
  future software installations.
- Do not install software simply because it is popular.
- Prefer native Ubuntu/systemd functionality over third-party tools.
- Do not add random third-party repositories or scripts.
- Before modifying an existing configuration, make a backup or use a drop-in configuration where
  appropriate.
- If something is already configured correctly, leave it alone.
- If something could lock me out or cause a disruptive change, verify it before applying the
  change.

## 1. Audit the machine first

Before making changes, inspect and report:

- Ubuntu version
- Kernel version
- CPU architecture
- Desktop vs Server installation
- CPU/RAM
- Storage devices and capacity
- Filesystem layout
- Mount points
- `/etc/fstab`
- Hostname
- Timezone
- Locale
- Network interfaces
- IP addresses
- Routes
- DNS
- NetworkManager/netplan/systemd-networkd configuration
- Current time synchronization
- SSH configuration
- Firewall status
- AppArmor status
- APT configuration
- Existing APT timers
- Existing systemd timers
- Existing cron jobs
- Swap
- Existing users
- Whether Docker, Podman, LXC, virtualization software, etc. are installed
- Whether this is physical hardware, a VM, cloud instance, container, etc.

Create a concise baseline report.

Do not make changes until you understand the machine.

## 2. Update the system

Bring the system completely up to date. Make sure:

- APT is functioning correctly
- package indexes are current
- there are no broken packages
- pending upgrades are handled
- unnecessary obsolete packages are identified

Use appropriate Ubuntu-native commands.

## 3. Standard administration packages

Install a sensible collection of lightweight, generally useful server administration tools.
Consider tools for:

- downloading files
- networking
- DNS troubleshooting
- process inspection
- disk/filesystem inspection
- hardware information
- archives/compression
- Git
- SSH
- rsync
- jq
- curl
- wget
- unzip
- tmux
- htop or an appropriate current equivalent
- lsof
- traceroute
- DNS utilities
- netcat where useful
- smartmontools where appropriate
- build/compilation tools only if there is a good general-purpose reason

Do not install dozens of unnecessary packages. Keep the baseline lightweight.

## 4. Time synchronization

Verify the system timezone. Do not change it arbitrarily if it is already intentionally
configured.

Make sure proper time synchronization is enabled and working. Ubuntu 26.04 uses Chrony as the
default time synchronization mechanism on new installations, so use the current
Ubuntu-recommended approach.

Verify synchronization after configuration.

## 5. Hostname

Verify that the hostname is sensible. Do not invent or arbitrarily change the hostname.

Check `/etc/hosts` for obvious inconsistencies. Do not break local hostname resolution.

## 6. Firewall

Configure a sensible firewall baseline. Use UFW if appropriate.

Before enabling or changing the firewall:

- Determine whether SSH is running.
- Determine the SSH port.
- Make sure the appropriate SSH access rule exists.
- Inspect existing firewall rules.
- Preserve legitimate existing access.

Use a sensible default:

- deny incoming
- allow outgoing

Do not open arbitrary ports. Do not lock me out.

## 7. AppArmor

Verify that AppArmor is installed, enabled, and functioning.

Do not disable AppArmor globally. Do not modify policies unnecessarily.

## 8. SSH security

Audit SSH configuration. Preserve my ability to log in. Use modern secure configuration where
appropriate.

Do **NOT** disable password authentication or root login merely because security guides recommend
it. Only disable authentication methods if you can establish that an alternative working
authentication method exists and doing so will not lock me out.

Prefer `/etc/ssh/sshd_config.d/` drop-ins where appropriate.

Validate the SSH configuration before restarting or reloading SSH.

## 9. Automatic security updates

Configure Ubuntu's native unattended security updates appropriately. Verify:

- unattended-upgrades is installed
- security updates are automatically applied
- configuration is sane
- logs are available
- there are no conflicting update mechanisms

Do not create redundant update systems unnecessarily.

## 10. My standard APT maintenance requirement

**This is VERY IMPORTANT.**

In addition to Ubuntu's normal unattended security-update mechanisms, I want my own standard
maintenance routine. I want the server to perform an APT maintenance cycle:

1. Every time the server boots

**AND**

2. Every day at midnight

The maintenance cycle should run:

```
apt update
apt upgrade -y
```

and perform other safe basic package maintenance when appropriate.

### Boot maintenance

After the system has booted and networking is available, run the APT maintenance routine.

The boot routine must:

1. Wait until networking is available.
2. Check whether another APT/dpkg process is currently running.
3. Safely handle an APT lock rather than corrupting or interrupting package management.
4. Run `apt update`.
5. Run `apt upgrade -y`.
6. Perform safe cleanup if appropriate.
7. Log what happened.
8. Never prevent the machine from successfully booting if APT fails.
9. Never run multiple copies of the maintenance routine simultaneously.

Use systemd appropriately. The maintenance should happen automatically on every reboot.

### Midnight maintenance

Create a recurring systemd timer that runs the same maintenance routine every day at
approximately **00:00 local server time**.

It should:

1. Run `apt update`.
2. Run `apt upgrade -y`.
3. Perform safe package cleanup where appropriate.
4. Log the results.
5. Safely handle APT/dpkg locks.
6. Prevent simultaneous copies of the maintenance job.

The midnight job should continue operating correctly after reboots.

### APT conflicts

Before implementing this, inspect Ubuntu 26.04's existing:

- APT timers
- unattended-upgrades
- package-management services
- systemd timers

I specifically want the final behavior to be:

```
REBOOT
→ networking becomes available
→ my maintenance job runs
→ apt update
→ apt upgrade -y
→ safe cleanup
→ log result
```

**AND:**

```
EVERY MIDNIGHT
→ maintenance job runs
→ apt update
→ apt upgrade -y
→ safe cleanup
→ log result
```

Do not create competing APT processes.

If Ubuntu already has mechanisms performing similar work, integrate with them intelligently while
still satisfying my requirement for maintenance on every reboot and every midnight.

Do not disable important Ubuntu package-maintenance functionality just to make my custom routine
work.

## 11. Automatic reboot after updates

Configure automatic reboot behavior intelligently.

If an important update requires a reboot, I want the machine capable of automatically rebooting
during an appropriate maintenance window. However:

- Do not randomly reboot the machine immediately after an update.
- Do not create reboot loops.
- Do not reboot while a critical package operation is incomplete.
- Do not reboot if doing so would obviously interfere with an active maintenance process.
- Use Ubuntu's native mechanisms where possible.

Research Ubuntu 26.04's current unattended-upgrade and automatic-reboot behavior.

Document exactly how this interacts with my midnight/reboot maintenance cycle.

## 12. systemd timers and recurring maintenance

Use systemd timers rather than cron for custom recurring maintenance whenever practical.

Audit existing timers before creating anything.

Create only useful custom maintenance tasks that Ubuntu does not already handle. Potential
maintenance tasks include:

- APT maintenance
- package cleanup
- safe obsolete-package cleanup
- journal cleanup
- disk-space checks
- filesystem/inode checks
- failed systemd-service detection
- failed timer detection
- reboot-required detection
- general system health checks
- SMART checks where applicable

Do not duplicate things Ubuntu already handles.

Every custom timer/service must:

- have a descriptive name
- be idempotent
- log its results
- fail safely
- prevent concurrent execution
- be easy to inspect
- be easy to disable
- use appropriate systemd dependencies
- use `Persistent=true` where appropriate

## 13. Server health check

Create a simple command:

```
server-health
```

This should provide a readable overview of:

- hostname
- Ubuntu version
- kernel
- uptime
- CPU/load
- RAM usage
- disk usage
- inode usage
- IP addresses
- DNS status
- time synchronization
- firewall status
- AppArmor status
- failed systemd services
- failed timers
- pending updates
- reboot-required status
- important warnings

Keep it lightweight. Do not turn this into a full monitoring platform.

## 14. Disk space and system health

Create a lightweight recurring health check. It should detect things such as:

- filesystem approaching full
- inode exhaustion
- failed systemd services
- failed mounts
- reboot required
- obvious update/package problems

Log results to journald.

Do not install an external monitoring system. Do not configure external email notifications
unless I specifically ask for them.

## 15. Journal and log management

Audit journald. Make sure logs cannot grow without bound.

Use native journald/logrotate mechanisms. Configure sensible retention and storage limits.

Do not aggressively delete useful logs. Make sure logs behave sensibly across reboots.

## 16. Cleanup

Review Ubuntu's existing cleanup mechanisms. Do not duplicate:

- systemd-tmpfiles
- logrotate
- APT cleanup
- unattended upgrades

Where appropriate, safely clean:

- obsolete packages
- package cache
- temporary files
- stale logs

Do not delete application data.

## 17. Swap

Inspect swap. If reasonable swap already exists, leave it alone.

If no swap exists, determine whether adding swap makes sense for this specific machine. Do not
automatically create swap on every server.

## 18. Kernel management

Inspect installed kernels. Do not remove the currently running kernel.

Make sure normal Ubuntu kernel updates will continue to work. Safely clean obsolete kernels if
appropriate.

Do not unnecessarily modify GRUB.

## 19. Networking

Do not make unnecessary networking changes. Verify:

- IPv4
- IPv6
- DNS
- default route
- hostname resolution
- network manager state

Do not disable IPv6 without a reason. Do not arbitrarily change DNS servers. Do not replace the
existing network management system.

## 20. SMART / hardware health

If this is physical hardware, determine whether SMART monitoring makes sense. If appropriate,
configure smartmontools.

If this is a VM or virtual disk where SMART is meaningless, do not create useless SMART
monitoring.

## 21. sysctl / performance

Research Ubuntu 26.04 defaults before changing anything. Do **NOT** apply generic internet "Linux
performance optimization" guides.

Do not blindly modify:

- swappiness
- TCP parameters
- VM parameters
- file descriptor limits
- inotify limits
- CPU governors
- I/O schedulers

Only change these when there is a clear reason for this specific machine.

## 22. Additional security software

Determine whether anything additional is genuinely appropriate. Do not automatically install:

- fail2ban
- ClamAV
- rootkit scanners
- intrusion detection systems
- audit frameworks
- third-party security agents

unless there is a strong general-purpose reason.

If you believe one belongs in the universal baseline, explain why before installing it.

## 23. Administrator quality of life

Configure useful but non-destructive conveniences where appropriate. Examples:

- tmux
- useful aliases
- useful command-line tools
- readable system information
- useful MOTD information
- easy commands for checking updates
- easy commands for checking timers
- easy commands for checking failed services

Do not heavily customize my shell. Do not replace my shell.

## 24. Document everything

Create:

```
/root/UBUNTU-BASELINE.md
```

Document:

- Ubuntu version this setup was designed for
- packages installed
- configuration changes
- firewall configuration
- SSH configuration changes
- AppArmor status
- unattended-upgrades configuration
- APT maintenance configuration
- boot maintenance behavior
- midnight maintenance behavior
- automatic reboot behavior
- systemd services created
- systemd timers created
- maintenance schedules
- log locations
- health-check command
- how to manually run maintenance
- how to check maintenance status
- how to disable/revert custom components
- anything intentionally not configured and why

## 25. Final verification

After completing the setup, perform a complete verification. Verify:

- APT works
- no broken packages
- networking works
- DNS works
- SSH configuration validates
- firewall works
- AppArmor is active
- time synchronization works
- unattended upgrades are configured
- boot maintenance is configured
- midnight maintenance is configured
- systemd timers are enabled
- custom services execute successfully
- journal logging works
- disk space is reasonable
- no critical systemd services are failed
- reboot-required status is understood
- the `server-health` command works

If possible, perform a dry run or manually trigger the maintenance service to verify it works
without waiting until midnight.

Do not reboot the machine during your final verification unless absolutely necessary. If a reboot
is genuinely required, tell me first.

## 26. Do not overengineer this

The philosophy is:

```
Fresh Ubuntu 26.04
        ↓
System audit
        ↓
Update system
        ↓
Useful administration tools
        ↓
Time synchronization
        ↓
Firewall
        ↓
AppArmor
        ↓
SSH sanity/security
        ↓
Automatic security updates
        ↓
APT maintenance EVERY REBOOT
        ↓
APT maintenance EVERY MIDNIGHT
        ↓
Safe automatic reboot handling
        ↓
Logging / cleanup
        ↓
System health checks
        ↓
server-health command
        ↓
Documentation
        ↓
DONE
```

This should be a standard baseline that I can use on essentially every Ubuntu server I deploy.

Do not turn it into:

- Kubernetes
- Docker platform
- web server
- database server
- monitoring platform
- SIEM
- backup platform
- enterprise management system

Those are application-specific and will be configured separately.

For every component ask:

> "Would I want this on almost every Ubuntu server I deploy?"

If not, leave it out.

## 27. Research requirement

Before finalizing the configuration, research the current Ubuntu 26.04 LTS documentation for:

- APT
- unattended-upgrades
- systemd timers
- systemd services
- automatic reboot handling
- UFW
- AppArmor
- OpenSSH
- Chrony
- journald
- logrotate
- systemd-tmpfiles
- kernel/package maintenance

Prefer official Ubuntu documentation. Do not rely on outdated guides written for older Ubuntu
releases when Ubuntu 26.04 has changed the recommended behavior.

## Final report

When finished, give me a concise but complete report containing:

1. What you changed.
2. Packages installed.
3. Firewall configuration.
4. SSH configuration.
5. AppArmor status.
6. Automatic security-update configuration.
7. Exactly how APT maintenance runs at every reboot.
8. Exactly how APT maintenance runs every midnight.
9. Automatic reboot behavior.
10. All systemd timers/services created.
11. The exact `server-health` command.
12. The location of the documentation.
13. How to manually trigger the maintenance job.
14. How to view its logs.
15. Anything you deliberately did not configure and why.
16. Any remaining action required from me.

The final result should be a clean, reliable, repeatable Ubuntu 26.04 standard server baseline with
maintenance automatically occurring at every reboot and every midnight.
