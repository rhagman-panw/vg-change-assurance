# PAN-OS Upgrade Change Assurance

Tools for checking Palo Alto Networks firewalls before and after a PAN-OS upgrade, comparing the two states, and producing an HTML report per change record.

| File | Purpose |
|---|---|
| [`pre_post_checks_html.py`](pre_post_checks_html.py) | Connects to each firewall, runs readiness checks and state snapshots, exports the configuration, saves everything to a folder per change record, and on the second run compares pre vs. post. |
| [`config_diff.py`](config_diff.py) | Masks secrets in exported configs and compares two configs setting by setting. Used by the check script. |
| [`generate_html_report.py`](generate_html_report.py) | Reads the JSON files and builds one combined HTML report per change record. Called automatically by the check script after a post-check run; can also be run on its own. |

---

## Contents

1. [Requirements](#requirements)
2. [How it works](#how-it-works)
3. [Running the checks](#running-the-checks)
4. [Output files](#output-files)
5. [Configuration](#configuration)
6. [HTML report](#html-report)
7. [Troubleshooting](#troubleshooting)
8. [Exit codes](#exit-codes)

---

## Requirements

- Python 3.8+ (developed and tested on 3.13)
- [`pan-os-python`](https://pypi.org/project/pan-os-python/)
- [`panos-upgrade-assurance`](https://pypi.org/project/panos-upgrade-assurance/)
- API access to each firewall with an account that can run operational commands

```bat
python -m venv .venv
.venv\Scripts\activate
pip install pan-os-python panos-upgrade-assurance
```

`generate_html_report.py` and `config_diff.py` use only the Python standard library. Both must sit in the **same folder** as the check script.

---

## How it works

The same command is run twice for a change: once before the upgrade and once after. The script decides which phase to run for each device by looking for that device's pre-check file.

```mermaid
flowchart TD
    A[Start: change record] --> A2[Create output-dir/CHG folder]
    A2 --> A3[Credentials]
    A3 --> B[For each device in inventory]
    B --> C[Connect to firewall, with retries]
    C --> D{CHG_host_pre_check.json in the CHG folder?}
    D -- No --> E[PRE phase: readiness checks + snapshots + custom op checks + config export]
    E --> F[Save CHG_host_pre_check.json and pre config files]
    D -- Yes --> G[POST phase: same checks + config export]
    G --> H[Save CHG_host_post_check.json and post config files]
    H --> I[Compare pre vs post state and merged config]
    I --> J[Save CHG_host_comparison.json and CHG_host_config_diff.json/.txt]
    F --> K[Next device]
    J --> K
    K --> L{Any comparison files created this run?}
    L -- Yes --> M[Build CHG_report.html in the CHG folder]
    L -- No --> N[Done]
    M --> N
```

What is collected in each phase:

| Part | Source | Behaviour on failure |
|---|---|---|
| **Readiness checks** | `CheckFirewall.run_readiness_checks()`, one check at a time | A check that raises an exception is recorded as `ERROR` for that check only; the others still run. |
| **State snapshots** | `CheckFirewall.run_snapshots()` | An area that cannot be captured is saved with `"snapshot": null` and a `reason`. |
| **Custom op checks** | `fw.op(<command>)` for each entry in `CUSTOM_OP_CHECKS` | A failing command is saved as `{"error": "..."}` for that entry only. |
| **Configuration export** | Running config (export API) and merged config (`show config merged`) | A failed export is recorded in `metadata.config_export` with the reason; the device's other checks still run. See [Configuration export and comparison](#configuration-export-and-comparison). |

During the post phase the comparison is made up of:

- **Snapshot comparison:** `SnapshotCompare` on every snapshot area that has data on **both** sides. Areas with no data on either side are skipped and listed in a log warning (and shown as `SKIPPED` in the HTML report).
- **Readiness check comparison:** a shallow diff of the pre and post readiness results (`changed` / `added` / `removed`).
- **Custom check comparison:** a shallow diff of the custom op-command output.
- **Configuration comparison:** the pre and post **merged** configs compared setting by setting. Config changes are informational and never fail a device.

A short summary of each device's comparison is printed to the console.

---

## Running the checks

```bat
:: Uses devices.csv in the current folder, or STATIC_INVENTORY if there is no CSV
python pre_post_checks_html.py --change-record CHG0012345

:: Single device
python pre_post_checks_html.py --change-record CHG0012345 --host 10.0.0.1

:: Specific inventory file
python pre_post_checks_html.py --change-record CHG0012345 --inventory-file my_devices.csv

:: Post-check run with a dark-theme report
python pre_post_checks_html.py --change-record CHG0012345 --report-theme dark

:: Post-check run without building the HTML report
python pre_post_checks_html.py --change-record CHG0012345 --no-html-report

:: Keep all change folders under a shared location
python pre_post_checks_html.py --change-record CHG0012345 --output-dir D:\ChangeEvidence

:: Keep an unmasked running-config backup that can be imported for a restore
python pre_post_checks_html.py --change-record CHG0012345 --keep-secrets
```

### Command-line options

| Option | Description |
|---|---|
| `--change-record CR_NUMBER` | Change record number. Used as the output folder name and the first part of every output filename. If omitted you are prompted for it. Must not be empty or contain `/ \ : * ? " < > \|`. |
| `--host HOST` | Process a single device. Overrides any inventory file. |
| `--inventory-file PATH` | CSV file listing devices. |
| `--output-dir PATH` | Base folder for output. Files go in `PATH\<CHG>\`, which is created if needed (default: current folder). |
| `--keep-secrets` | Save the running-config backup **unmasked** so it can be imported for a restore. The file then contains password hashes and keys. The merged config is always masked. |
| `--connect-retries N` | Times to retry a firewall that doesn't respond before moving to the next one (default `2`, so 3 attempts). Authentication errors are not retried. |
| `--retry-delay SECONDS` | Wait between connection attempts (default `10`). |
| `--no-html-report` | Don't build the combined HTML report after post-checks. |
| `--report-theme {auto,light,dark}` | Starting theme of the generated report (default `auto`, which follows the viewer's OS setting). |

### Credentials

You are prompted for a username and password at the start of each run (the password is hidden). The same credentials are used for every device in the run. They are not saved anywhere.

### Inventory

Devices are taken from the first of these that applies:

1. `--host`
2. `--inventory-file`
3. `devices.csv` in the current folder
4. `STATIC_INVENTORY` in the script

The CSV can be a single column with no header, or have a header. With a header, the first column named `host`, `hostname`, `ip`, `device` or `address` is used:

```csv
host
fw1.example.com
10.0.0.1
```

The first row is treated as a header **only** if one of its cells is one of those names (any capitalisation). Otherwise every row is a device and the first column is used, so this works too:

```csv
192.168.4.16
10.0.0.1
fw-edge-01
```

Blank lines are ignored. Rows that don't have the selected column are skipped. To check the loader, run `python -m unittest test_inventory_csv -v`.

### Typical change workflow

1. **Before the upgrade:** run the script with the change record. The `CHG0012345` folder is created and each device gets a `*_pre_check.json` plus its pre-change config files.
2. Review the pre-check results (optionally build a pre-check-only report with `python generate_html_report.py CHG0012345 --dir CHG0012345`) and fix anything that would block the upgrade.
3. Perform the upgrade.
4. **After the upgrade:** run the script again with the **same change record and the same `--output-dir`** (or from the same folder if you didn't use it). Each device with a pre-check file gets a `*_post_check.json`, `*_comparison.json` and config diff, and `CHG0012345\CHG0012345_report.html` is built.
5. Review the report.

> To repeat a pre-check for a device, delete (or move) its `*_pre_check.json` from the change folder first. Otherwise the next run is treated as a post-check.

---

## Output files

All files for a change are written to **`<output-dir>\<CHG>\`**. `<output-dir>` defaults to the current folder and is set with `--output-dir`. Filenames keep the `<CHG>_` prefix, so a file copied out of the folder still shows which change it belongs to.

```
CHG0012345\
  CHG0012345_fw1_pre_check.json
  CHG0012345_fw1_pre_running_config.xml
  CHG0012345_fw1_pre_merged_config.xml
  CHG0012345_fw1_post_check.json
  CHG0012345_fw1_post_running_config.xml
  CHG0012345_fw1_post_merged_config.xml
  CHG0012345_fw1_comparison.json
  CHG0012345_fw1_config_diff.json
  CHG0012345_fw1_config_diff.txt
  CHG0012345_report.html
```

| File | Created by | Contents |
|---|---|---|
| `<CHG>_<host>_pre_check.json` | Pre phase | `metadata` (including `schema_version`, `routing_mode` and `config_export`), `readiness_checks`, `state_snapshot`, `custom_checks` |
| `<CHG>_<host>_post_check.json` | Post phase | Same structure as the pre-check |
| `<CHG>_<host>_<phase>_running_config.xml` | Both phases | Running config backup (secrets masked unless `--keep-secrets`) |
| `<CHG>_<host>_<phase>_merged_config.xml` | Both phases | Merged config: local plus Panorama-pushed (secrets always masked) |
| `<CHG>_<host>_comparison.json` | Post phase | `metadata`, `timestamp`, `ignored_keys`, `native_snapshot_comparison`, `readiness_check_comparison`, `custom_check_comparison`, `config_comparison` (summary counts) |
| `<CHG>_<host>_config_diff.json` | Post phase | Every added, removed and changed config setting, by config path |
| `<CHG>_<host>_config_diff.txt` | Post phase | The same differences as a `git diff`-style text file |
| `<CHG>_report.html` | End of a post-check run, or `generate_html_report.py` | Combined report for every device on the change record |

`<host>` is the hostname reported by the firewall, or the address from the inventory if the firewall doesn't report one.

> **Files from before this version:** they were written to the working folder and have an older `schema_version`, so they can't be used as pre-checks. If an old pre-check is found in the working folder, the script logs a warning and runs a new pre-check in the change folder.

Example readiness check result:

```json
"free_disk_space": {
    "state": false,
    "status": "FAIL",
    "reason": "There is not enough free space, only 2.5GB is available."
}
```

Example snapshot area that couldn't be captured:

```json
"routes": {
    "state": false,
    "status": "ERROR",
    "reason": "Failed to retrieve routes information: Command deprecated in Advanced Routing Mode.",
    "snapshot": null
}
```

---

## Configuration

All configuration is in the constants near the top of the check script.

### `READINESS_CHECKS_CONFIG`

Readiness checks from `panos-upgrade-assurance`. Currently enabled:

| Check | What it verifies |
|---|---|
| `ha` | HA state and configuration (returns `ERROR` on a standalone firewall) |
| `free_disk_space` | Enough free disk space for the upgrade image |
| `mp_cpu_utilization` | Management-plane CPU usage |
| `dp_cpu_utilization` | Dataplane CPU usage |
| `candidate_config` | No uncommitted changes on the device |
| `panorama` | Panorama connectivity |

Also available but commented out: `session_exist`, `ip_sec_tunnel_status`, `arp_entry_exist`. Options for a check go in its dict, e.g. `{"free_disk_space": {"image_version": "11.1.4"}}`. See the [panos-upgrade-assurance readiness check docs](https://pan.dev/panos/docs/panos-upgrade-assurance/configuration-details/#readiness-checks) for each check's options.

### `SNAPSHOT_STATE_AREAS`

State captured on each run and compared in the post phase:

| Area | Contents |
|---|---|
| `nics` | Interface up/down state |
| `routes` | Routing table (legacy routing engine) |
| `are_routes` | Routing table (Advanced Routing Engine) |
| `fib_routes` | Forwarding table (legacy routing engine) |
| `are_fib_routes` | Forwarding table (Advanced Routing Engine) |
| `arp_table` | ARP entries |
| `session_stats` | Session counts and rates |
| `ip_sec_tunnels` | IPSec tunnel state |
| `bgp_peers` | BGP peers (legacy routing engine) |
| `license` | Installed licences |
| `content_version` | Installed content version |
| `mtu` | Interface MTUs (including subinterfaces) |

The legacy areas (`routes`, `fib_routes`, `bgp_peers`) fail on firewalls running Advanced Routing, and the `are_*` areas are for those firewalls. Failed areas are skipped in the comparison, so it's safe to leave both sets enabled for a mixed estate.

A dict entry passes options to the **capture** step only, e.g. `{"mtu": {"include_subinterfaces": True}}`. Comparison options go in the two settings below.

### `SNAPSHOT_REPORT_CONFIG`

Comparison options for each area:

| Key | Applies to | Meaning |
|---|---|---|
| `count_change_threshold` | Most areas | Fail only if the **total number of entries** changed by more than this percentage: `abs(post - pre) / pre × 100`. When set, this alone decides pass/fail for the area. Entries that were added, missing or changed are still listed in the report, but do not affect the percentage. |
| `properties` | Most areas | Keys to include or exclude (`"!key"` excludes). If you list any key **without** `!`, only the listed keys are compared. |
| `thresholds` | `session_stats` only | Allowed percentage change per metric, e.g. `[{"num-active": 10}]`. **Without this, `session_stats` comparison returns no result.** |

Current settings:

```python
SNAPSHOT_REPORT_CONFIG = {
    "routes":        {"count_change_threshold": 5},
    "session_stats": {"thresholds": [{"num-active": 10}, {"num-tcp": 10}, {"cps": 10}]},
    "arp_table":     {"count_change_threshold": 10},
    "are_routes":    {"count_change_threshold": 5},
}
```

> **Note:** `panos-upgrade-assurance` on its own (a) fails an area when *any* entry is missing, added or changed, even if the change is within `count_change_threshold`, and (b) calculates the percentage as `(added + missing + changed) / pre entries`, so one entry replaced by another counts as a change. `apply_count_change_policy()` in `pre_post_checks_html.py` replaces both: the percentage is recalculated from the total entry counts before and after (ARE routes are counted across all logical routers), and the area's `passed` is set to that threshold result.
>
> In the comparison JSON, `count_change_percentage` then holds the net result plus `pre_count`, `post_count` and `method: "net_entry_count"`. The library's figures are kept as `library_change_percentage` / `library_passed`, and its overall verdict as `strict_passed`. The HTML report recalculates older comparison files from the pre/post snapshots in the same way.

**Increase / drop in the report.** Change percentages have no sign, so the report shows the direction in a **Pre → Post** column for every threshold metric:

- **Count-threshold areas** (`arp_table`, `routes`, `are_routes`, ...) show the number of entries before and after, e.g. `11 → 10 ▼ Drop (-1)`, plus how many entries were missing, added or changed. The area header also shows the net movement (e.g. `▼ 11 → 10 entries`). Entries replaced one-for-one leave the count unchanged and show **No net change** with 0%, while the replaced entries are still listed.
- **`session_stats` thresholds** show each metric's value before and after, e.g. `num-active 100 → 50 ▼ Drop (-50)`.

Increases are shown in blue and drops in orange. Pass/fail is not affected: it is still decided by the change percentage against the threshold.

### `SNAPSHOT_IGNORE_KEYS`

Keys to ignore in the comparison for each area, so values that always change between runs don't cause failures. Each key is added to that area's `properties` as `"!key"` and matches at any depth. For `session_stats`, listed metrics are removed from `thresholds` instead.

| Area | Ignored keys | Why |
|---|---|---|
| `routes`, `fib_routes`, `are_fib_routes` | `age` | Counts up continuously |
| `are_routes` | `uptime` | Counts up continuously |
| `arp_table` | `ttl`, `port` | TTL counts down; port can be relearned |
| `bgp_peers` | `status-duration`, `last-error` | Change on every session reset |
| `license` | `expires`, `expired` | Not relevant to the upgrade |

The ignored keys are recorded in each `*_comparison.json` and shown in the HTML report.

### `READINESS_IGNORE_KEYS` / `CUSTOM_CHECK_IGNORE_KEYS`

Top-level names to leave out of the readiness and custom-check diffs, e.g. `"candidate_config"`. Both are empty by default.

### `CUSTOM_OP_CHECKS`

Extra operational commands whose raw XML output is saved and diffed between runs, as `name: command`. All entries are currently commented out. The examples in the script use legacy routing commands; on Advanced Routing firewalls use the `show advanced-routing ...` equivalents, for example:

```python
CUSTOM_OP_CHECKS = {
    "ha_state":         "show high-availability state",
    "are_bgp_peers":    "show advanced-routing bgp peer status",
    "system_resources": "show system resources",
}
```

The diff compares the full output text. Output containing counters or timers will always show as changed, so these checks are most useful for output that should stay stable.

### Configuration export and comparison

Each phase exports two configs into the change folder:

| Config | How it's exported | Used for |
|---|---|---|
| **Running config** | Export API, the same file as *Device > Setup > Operations > Export named configuration snapshot* | Backup. **Local config only:** Panorama template and device-group settings are not in it. |
| **Merged config** | `show config merged` | **The comparison.** Local config plus everything pushed from Panorama, i.e. what the firewall actually runs. |

**How the comparison works.** Each config is flattened into one line per setting, keyed by its config path, for example:

```
/config/devices/entry[@name='localhost.localdomain']/network/interface/ethernet/entry[@name='ethernet1/1']/layer3/mtu = 1500
```

- Named entries are matched by name and list members by value, so **reordering** objects, interfaces or members is not reported as a change.
- **Security rule order** does matter, so the order of rules under each `rules` element is compared as a separate `.../rules/@order` setting.
- Paths matching `CONFIG_DIFF_IGNORE` are left out.

**Upgrade noise.** A PAN-OS upgrade changes some config on its own. `CONFIG_DIFF_IGNORE` (regexes matched against config paths) ignores these by default:

| Pattern | Ignores |
|---|---|
| `^/config/@(version\|detail-version\|urldb)$` | Config schema and content version stamps on `<config>` |
| `/@(admin\|dirtyId\|time\|uuid-time)$` | Change-tracking attributes |

New default settings added by the new PAN-OS version **are** still reported, because they may matter. They show as *Added in post-check*. Add patterns for anything else you want ignored:

```python
CONFIG_DIFF_IGNORE = list(config_diff.DEFAULT_IGNORE_PATTERNS) + [
    r"/deviceconfig/system/update-schedule/",
]
```

**Secrets.** The text of elements listed in `CONFIG_SECRET_TAGS` (`phash`, `password`, `private-key`, `pre-shared-key`, `key`, `secret`, SNMP `community` and others) is replaced with `***MASKED*** sha256:<12 hex chars>`. The fingerprint means a changed password or key is still reported as changed without the value being written to disk. If a config can't be parsed for masking, it is **not saved**, and the reason is recorded.

`--keep-secrets` saves the running-config backup exactly as exported, so it can be imported for a restore. Store that folder securely. The merged config is always masked.

**Status.** Config changes are **informational**: the report shows `INFO` when the merged config changed and `PASS` when it didn't. They never fail a device. A comparison that couldn't run (for example, the export failed on one side) shows as `SKIPPED` with the reason.

Set `CONFIG_EXPORT_ENABLED = False` in the script to turn off config export and comparison.

---

## HTML report

The check script builds `<CHG>_report.html` in the change folder automatically at the end of any run that created at least one comparison file. It is built once per run and includes **every device on the change record** found in the change folder, including devices checked in earlier runs.

### Running it manually

```bat
:: All devices for one change record (point --dir at the change folder)
python generate_html_report.py CHG0012345 --dir CHG0012345

:: One report per change record found in a folder
python generate_html_report.py --dir CHG0012345

:: Several change records (one report each)
python generate_html_report.py CHG0012345 CHG0067890

:: A single device
python generate_html_report.py CHG0012345_fw1.example.com

:: Different output name and theme
python generate_html_report.py CHG0012345 --dir D:\ChangeEvidence\CHG0012345 -o CHG0012345.html --theme dark

:: Explicit files for one device
python generate_html_report.py --pre a.json --post b.json --comparison c.json -o out.html
```

| Option | Description |
|---|---|
| `CHANGE_RECORD ...` | A change record (all its devices) or a full `<CHG>_<host>` prefix (one device). If omitted, every change record in the folder gets a report. |
| `--dir PATH` | Folder containing the JSON files, normally the change folder (default: current folder). Reports are written here. |
| `-o, --output PATH` | Output file. Only used when a single report is produced. |
| `--theme {auto,light,dark}` | Starting theme (default `auto`). |
| `--raw-max-entries N` | Leave out the raw data of route tables with more than `N` entries (default `100`). |
| `--config-max-entries N` | Max config paths listed per category (added, removed, changed) in the Configuration changes section (default `200`). The full list is always in `*_config_diff.json`. |
| `--pre / --post / --comparison` | Explicit file paths for a single device. |

Files are found by `<CHG>_*_pre_check.json`; the post-check and comparison files are optional, so a report can be built after the pre-check alone. The change record is taken as the text before the first `_` in the filename, so **change record numbers must not contain underscores**.

### What the report shows

- **Header:** change record, number of devices, devices with issues, post-checks completed (e.g. `2/3`), overall status and the time the report was generated.
- **Summary cards:** devices by overall status, and pass/fail counts for each section across all devices.
- **Device overview table:** one row per device with its overall status, each section's status, and pre/post-check times. Click a device to jump to its details.
- **One expandable section per device:**
  - **Readiness checks:** pre and post status side by side, flagged when the status changed; expand for the reason from each run.
  - **Snapshot capture:** whether each area was captured on each run and how many entries it has; expand for the failure reason and raw data.
  - **Snapshot comparison:** a failed area expands straight down to a table of changed values (pre vs. post), along with added/missing entries and percentage thresholds. Areas that couldn't be compared show as `SKIPPED` with the reason from each side.
  - **Custom op checks:** errors, whether output changed, and the raw output.
  - **Configuration changes:** counts of added, removed and changed settings in the merged config, tables of the changed config paths with pre and post values, which config files were saved (and whether they're masked), and the names of the full diff files. The full XML is never embedded in the report.
  - **Ignored keys** and any **file load errors** (a JSON file that won't load is reported here; other devices still appear).
- **Toolbar:** expand devices / expand everything / collapse all, *Show only issues*, a hostname filter, and a theme selector (System, Light, Dark). The selected theme is remembered by the browser.

Status meanings:

| Badge | Meaning |
|---|---|
| `PASS` | Check passed, or no differences found |
| `FAIL` | Check failed, or differences found |
| `ERROR` | Check couldn't run, or a file couldn't be loaded |
| `SKIPPED` | Not compared because data was missing on one or both sides |
| `N/A` | Not evaluated (e.g. `session_stats` without thresholds) |
| `INFO` | Configuration changed between pre and post. Review it, but it doesn't fail the device. |

All times are shown as `YYYY-MM-DD HH:MM:SS (UTC±HH:MM)` in the time zone of the machine that generated the report.

The report is a single HTML file with no external dependencies, so it can be attached to the change record as-is.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `routes`, `fib_routes` or `bgp_peers` show `ERROR` with *"Command deprecated in Advanced Routing Mode"* | The firewall runs Advanced Routing; these areas use legacy commands. | Expected. They're skipped in the comparison. Use `are_routes` / `are_fib_routes`, and `show advanced-routing ...` commands for BGP in `CUSTOM_OP_CHECKS`. |
| `panorama` shows `ERROR` with *"Cloud management is enabled for this firewall"* | The firewall is cloud-managed rather than Panorama-managed. | Expected for these firewalls; other checks are unaffected. Remove `{"panorama": {}}` from `READINESS_CHECKS_CONFIG` if not needed. |
| `ha` shows `ERROR` with *"Device is not a member of an HA pair"* | Standalone firewall. | Expected; remove `{"ha": {}}` if no firewalls are in HA. |
| `are_routes` fails with only `uptime` changes | Route uptime changes between runs. | `uptime` is already in `SNAPSHOT_IGNORE_KEYS["are_routes"]`; add similar keys for other areas if needed. |
| `session_stats` shows `N/A` | No `thresholds` configured. | Add `thresholds` for `session_stats` in `SNAPSHOT_REPORT_CONFIG`. |
| Second run did a pre-check instead of a post-check | The pre-check file wasn't found in the change folder: different `--output-dir`, different change record, the firewall reported a different hostname, or the pre-check is an old file in the working folder (look for *"Found a pre-check in the old location"*). | Use the same change record and `--output-dir` for both runs. Check the filename prefix and the *Output folder* line in the log. |
| *"Cannot create output folder"* at startup | No permission, or the path is on a drive that isn't available. | Choose another `--output-dir`. Nothing is sent to the firewalls until the folder exists. |
| Configuration changes `SKIPPED` | The config export failed on the pre or post run (reason shown), or the account can't run `show config merged`. | Check the reason in the report. The API account needs permission for config export and operational commands. |
| Many config changes after an upgrade with no admin changes | New default settings added by the new PAN-OS version. | Expected. Review them once, then add regexes to `CONFIG_DIFF_IGNORE` for any you don't want to see again. |
| HTML report wasn't created | Pre-check-only run, `--no-html-report` was used, or `generate_html_report.py` isn't next to the check script. | Check the log for *"HTML report skipped"*, or run `python generate_html_report.py <CHG> --dir <CHG>` manually. |
| Device missing from the report | Its pre-check file is in another change folder or under another change record. | Move the files into the same change folder, or use `--dir`. |

The check script writes its log to the console (stderr). To keep a copy, redirect only stderr so the username and password prompts stay visible:

```bat
python pre_post_checks_html.py --change-record CHG0012345 2> CHG0012345_run.log
```

The log then goes only to the file, not the screen.

---

## Exit codes

**Check script**

| Code | Meaning |
|---|---|
| `0` | All devices processed successfully |
| `1` | Setup problem: invalid change record, output folder couldn't be created, no inventory, missing inventory file, or missing credentials |
| `2` | One or more devices failed (connection, authentication or unexpected error). Other devices are still processed and the report is still built. |

Readiness check failures, comparison differences and config changes do **not** change the exit code; review the report for those.

**Report generator**

| Code | Meaning |
|---|---|
| `0` | All reports built and all files loaded |
| `1` | No matching files found, a file failed to load (the report is still written), or a report couldn't be written |
