# NetScaler Cleanup and Upgrade

Frees space in `/var` on NetScaler appliances before an upgrade, then schedules and
verifies the upgrade job in NetScaler Console. Runs from GitLab on the Windows runner
(tag `netscaler-win`, Windows PowerShell), or by hand on Windows.

For audit, old logs are copied to the log archive share before they are deleted from an
appliance, and kept there for 1 year (see **Log retention** below).

## Files

| File | What it does |
|---|---|
| `NetScalerCleanup.ps1` | Checks `/var` and `/flash`, cleans `/var/nsinstall`, `/var/log`, `/var/ns_sys_backup`, old `/var/nslog` archives and leftover `/var/tmp/nsbuild*` upgrade folders (logs are archived to the share first), applies retention on the share, reports PASS/FAIL |
| `NetScalerCleanup-Dev.ps1` | Dev cleanup: runs `NetScalerCleanup.ps1` with the Dev appliances and Dev log share built in, and refuses Prod addresses |
| `NetScalerUpgrade.ps1` | Checks HA pairs in Console, creates a scheduled upgrade job, verifies it afterwards |
| `.gitlab-ci.yml` | The pipeline |

## One-time setup

1. **Settings > CI/CD > Runners:** enable the Windows runner (tag `netscaler-win`). It needs HTTPS access to the appliances and Console, and SMB (445) access to the log archive share.
2. **Settings > CI/CD > Variables** (Masked + Protected):
   - `NS_PASSWORD`: appliance password
   - `NSC_PASSWORD`: NetScaler Console password
3. **Settings > CI/CD > Auto DevOps:** turn off.
4. Optional: protect the `production` environment so the manual steps need approval.
5. **Large logs (over 32 MB):** if WinSCP is installed on the runner, just connect once with the WinSCP window (as the runner account) to each NetScaler and accept its host key. Nothing else. Only without WinSCP, set up an **SSH key** (once per machine that runs the cleanup, in the account the script runs as):
   - `ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\netscaler_archive -N '""' -C "netscaler-log-archive"`
   - On each NetScaler: `shell`, then append the contents of `netscaler_archive.pub` to `/nsconfig/ssh/authorized_keys` (`chmod 644`). That file survives reboots.
   - Test: `scp -i $env:USERPROFILE\.ssh\netscaler_archive nsroot@<NSIP>:/var/nslog/nslog.nextfile $env:TEMP\` must work without a password prompt.
   - Port 22 must be open to the NSIPs. `runner-check` shows port 22, `scp.exe` and the key.
6. **Log archive share permissions:** the GitLab Runner service account needs **Modify** (share and NTFS) on
   - Prod `\\10.150.150.241\AdminRepository\NETSCALER\Logs`
   - Dev `\\10.9.210.241\SoftwareRepository\NetScaler\Logs`

   If the runner service runs as Local System, it reaches the share as the computer account (`DOMAIN\RUNNERHOST$`); a dedicated domain service account is cleaner. Give everyone else read-only access, so archived logs cannot be changed. The `runner-check` job shows whether each share is writable.

## Running it

**Build > Pipelines > Run pipeline**, then choose **PIPELINE**: `cleanup` (Prod), `cleanup-dev` (Dev) or `upgrade`.
Fill in only the fields for that pipeline (their descriptions start with CLEANUP or UPGRADE).

### Cleanup pipeline

| Variable | Example |
|---|---|
| `APPLIANCES` | `10.150.10.101,10.150.10.102` |
| `NSLOG_KEEP` | `6` |
| `TARGET_BUILD` (optional) | `14.1-73.58`: skips and stops if an appliance is already on it |
| `MIN_VAR_MB` | `7168` (default): /var free needed to pass, ready for an upgrade |
| `KEEP_ROLLBACK_IMAGE` | `no` (default) deletes the running build's .tgz in `/var/nsinstall` (about 1 GB) to make room for the upgrade; `yes` keeps it |
| `LOG_SHARE` | `auto` (Prod share for 10.150.x.x, Dev share for 10.9.x.x), or pick a share |
| `LOG_RETENTION_DAYS` | `365` (minimum 365) |

| Job | Runs |
|---|---|
| `runner-check` | automatically |
| `cleanup-test` | automatically; nothing is deleted. Review `reports/cleanup-test-<date>-files.csv` (one row per file: action, size, archive destination), also copied to `<share>\_cleanup-reports\<year>\`. Orange (warning, exit 4) = still short of space; you can still run the real cleanup |
| `cleanup-real` | **manual button**, after reading the test report |

### Cleanup-dev pipeline (Dev)

Same steps and safety as the Prod cleanup, through `NetScalerCleanup-Dev.ps1`:

| Setting | Value |
|---|---|
| `DEV_APPLIANCES` | `10.9.210.114,10.9.210.119` (only 10.9.x.x accepted) |
| Log archive | `\\10.9.210.241\SoftwareRepository\NetScaler\Logs` (fixed) |
| Password | `NS_PASSWORD_DEV`, or `NS_PASSWORD` if Dev uses the same one |

Jobs: `runner-check` and `cleanup-dev-test` run automatically; `cleanup-dev-real` is a **manual button**.
By hand: `.\NetScalerCleanup-Dev.ps1` (test) or `.\NetScalerCleanup-Dev.ps1 -Real`.

### Upgrade pipeline

| Variable | Example |
|---|---|
| `CONSOLE` | `10.9.210.121` |
| `PAIRS` | `10.150.10.101-10.150.10.102` |
| `IMAGE` | `build-14.1-73.58_lx_64.tgz` (must already be on Console) |
| `JOB_NAME`, `SCHEDULE` | `NS_Upgrade_PROD`, `2026-11-20 20:30` (Eastern) |

| Job | Runs |
|---|---|
| `runner-check` | automatically |
| `upgrade-check` | automatically; nothing is created |
| `create-job` | **manual button**: schedules the job in Console |
| `verify-upgrade` | **manual button**, after the upgrade window |

Run the cleanup pipeline first, then the upgrade pipeline. Reports are kept as job artifacts.

## Log retention (audit)

By default only the old **nslog archives** (`/var/nslog/newnslog.*.tar.gz`, beyond the newest `NSLOG_KEEP`) are archived and cleaned; the rotated `.gz` logs in `/var/log` stay on the appliance (`CLEAN_VAR_LOG = yes` / `-CleanLogs` to include them). Of the `.tgz` files, only old installers in `/var/nsinstall` are removed; backups in `/var/ns_sys_backup` are left alone (`REPLACE_BACKUP = yes` / `-ReplaceBackup` to make a fresh backup and remove the older ones). Before a file is deleted, the cleanup copies it to the share and checks it (size and SHA-256). Files on the share are laid out as:

```
Logs\
  ReadMe.txt                       (yours, never touched)
  retention-purge.log              every day folder removed by retention, with date and account
  10.150.10.101\
    2026\
      2026-12-04\
        manifest.csv               file, size, SHA-256, original path and time, who archived it
        var_log\ns.log.0.gz ...
        var_nslog\newnslog.12.tar.gz ...
```

- Files over 32 MB (the NITRO download limit on 13.1-56 and later, e.g. `/var/nslog` archives) are copied over SSH (port 22) with **WinSCP** (`WinSCP.com`), using the same nsroot password as the rest of the script (`NS_PASSWORD`); no SSH key needed. The password goes to WinSCP through standard input, never on a command line or disk. WinSCP must already know each NetScaler's SSH host key for the runner account: connect once with the WinSCP window to each NSIP and accept the key. If WinSCP isn't available, the built-in `scp.exe` with an SSH key is used instead (below). Each copy is size-checked and SHA-256 hashed; `manifest.csv` shows `via WinSCP` or `via SCP`.
- A log that cannot be copied (share down, no permission, port 22 blocked, or no working SSH key for a large file) is **not deleted**. It stays on the appliance and is named in the report.
- If the share cannot be written at all, `/var/log` and `/var/nslog` are skipped on that appliance; the rest of the cleanup still runs.
- A real run removes day folders older than `LOG_RETENTION_DAYS`, counted from the day the logs were archived. A test run only lists what it would remove (it does write and remove one small test file to prove the share is writable).
- Current logs are never deleted or archived; only rotated logs leave the appliance.
- By hand: `-ArchiveRoot auto|<folder>`, `-RetentionDays n`, and `-NoArchive` (command line only) to turn archiving off.

## Rollback plan

The running build's installer (`/var/nsinstall/build-<version>_lx_64.tgz`) is removed by default, because the space is needed for the upgrade. Rollback does not depend on it:

1. **HA failover:** the pair is upgraded one node at a time; if the new build has problems, fail back to the node still on the old build.
2. **Reinstall the previous build** if ever needed: upload its image from **NetScaler Console** (Infrastructure > Upgrade Jobs > images) or Citrix downloads, then install it.
3. **Configuration:** a fresh full backup is created in `/var/ns_sys_backup` by every cleanup run.

To keep the installer anyway, run with `KEEP_ROLLBACK_IMAGE = yes`.

## Safety

- Nothing is deleted or scheduled without a manual click.
- `-TargetBuild` stops the pipeline (exit 3) if an appliance already runs the target build.
- Leftover `/var/tmp/nsbuild<number>` folders (unpacked installers from an earlier upgrade, often about 2 GB) are removed only when the build inside is the running build or older and the folder has not changed for 2 days. A folder holding a newer build, or one that cannot be identified, is kept.
- The running build's installer, the current nslog, and current logs are never deleted.
- No log is deleted until its copy on the archive share has been checked.
- Passwords are never written to disk.

Exit codes: `0` ok, `1` error or FAIL, `2` bad settings, `3` already upgraded / not ready / still running, `4` (cleanup) cleaned without errors but still below the /var minimum.
