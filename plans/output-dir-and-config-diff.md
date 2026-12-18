# Plan: per-change output directory + pre/post configuration export and diff

## Decisions (approved)
- Output goes to `<base-dir>/<CHG>/`, where `<base-dir>` comes from `--output-dir` and defaults to the current folder.
- Two configs are captured in each phase:
  - **running-config** (method A, `xapi.export`) saved as `*_<phase>_running_config.xml`, as the backup
  - **merged config** (method C, `show config merged`) saved as `*_<phase>_merged_config.xml`, which is **the one compared**
- Secrets are **masked** in both saved files by default. `--keep-secrets` writes the running-config backup unmasked so it can be used for a restore. The merged config is always masked.
- Comparison is a structural XPath diff (`*_config_diff.json`) plus a unified text diff (`*_config_diff.txt`).
- Config changes show as **INFO** in the HTML report and never turn a device FAIL.
- A failed config export is recorded and doesn't stop the device's other checks.
- `SCHEMA_VERSION` goes to `"3"`.

## Part 1 - Output directory per change record

### Current behaviour
- [`process_device()`](../pre_post_checks_html.py:1020) builds `pre_path`, `post_path` and `comparison_path` as bare filenames, so every file goes to the current working directory.
- [`generate_change_report()`](../pre_post_checks_html.py:1151) passes `directory="."` to the report generator.
- [`discover_prefixes()`](../generate_html_report.py:1054) already supports `--dir`, so the report generator needs no change beyond being pointed at the new folder.

### Proposed layout
```
<base-dir>/
  CHG0012345/
    CHG0012345_fw1_pre_check.json
    CHG0012345_fw1_post_check.json
    CHG0012345_fw1_comparison.json
    CHG0012345_fw1_pre_config.xml        (Part 2)
    CHG0012345_fw1_post_config.xml       (Part 2)
    CHG0012345_fw1_config_diff.json      (Part 2)
    CHG0012345_report.html
```
- `<base-dir>` defaults to the current folder. A new `--output-dir PATH` option changes it.
- Created with `os.makedirs(..., exist_ok=True)` once at startup. If it can't be created, the run stops before connecting to anything.
- The change record is already checked for characters that aren't allowed in paths ([`collect_change_record()`](../pre_post_checks_html.py:393)), so it is safe to use as a folder name.
- Filenames keep the `<CHG>_` prefix, so a file copied out of the folder still identifies its change.
- **Old files in the working folder:** no migration is needed. The `schema_version` gate already rejects pre-check files written before versioning. The script will log a hint if it finds `<CHG>_<host>_pre_check.json` in the old location.

## Part 2 - Exporting configuration and comparing it

### Ways to get the configuration over the API

| # | Method | What you get | Pros | Cons |
|---|---|---|---|---|
| A | `fw.xapi.export(category="configuration")` | `running-config.xml`, the same file as Device > Setup > Operations > Export | The standard backup file, so it can be imported to restore the firewall | **Local config only.** On a Panorama-managed firewall it leaves out template and device-group settings |
| B | `fw.xapi.show(xpath="/config")` | Running config XML from the config API | Same as A, using the existing connection | Same local-only limitation |
| C | op `<show><config><merged/></config></show>` | **Merged config:** local plus Panorama-pushed templates and policy, which is what the firewall actually runs | The only option that shows the effective config on Panorama-managed firewalls | Larger file. Can't be imported as a restore file |
| D | CLI `set cli config-output-format set` over SSH | `set ...` commands | Easiest format for people to read and diff | Needs SSH (a new dependency such as netmiko), a second way to log in, and CLI parsing. **Not recommended** |

**Recommendation:** capture **A and C**. A is a restorable backup. C is what gets compared, because it reflects what the firewall actually runs whether it's managed locally or by Panorama. If you only want one, use C.

### Ways to compare

| # | Approach | Output | Notes |
|---|---|---|---|
| 1 | Text unified diff (`difflib`) of normalised, pretty-printed XML | `+`/`-` lines, like `git diff` | Simplest. Noisy when a block moves, and a change shows the line but not its full config path |
| 2 | **Structural diff by XPath** | List of `added` / `removed` / `changed` entries with the full path, e.g. `/config/devices/entry[@name='localhost.localdomain']/network/interface/ethernet/entry[@name='ethernet1/1']/layer3/mtu: 1500 -> 9000` | Ignores order. Every change shows exactly where it is. Fits the existing `changed/added/removed` style and the HTML report |
| 3 | PAN-OS `show config diff` | n/a | Only compares candidate with running, not two points in time. **Not usable** |

**Recommendation:** use **2** for the comparison and the report, and also save the text diff (1) as `*_config_diff.txt` for anyone who wants the raw view.

### Upgrade noise and ignore list
A PAN-OS upgrade migrates the config schema, so some differences are expected even when nobody changed anything. A configurable `CONFIG_DIFF_IGNORE` list (XPath patterns) will drop them, with these defaults:
- the `version`, `detail-version` and `urldb` attributes on the root `<config>` element
- `admin` / `dirtyId` / `time` attributes, if present on merged-config nodes
- the remaining differences are reported, and anything known to come from the schema migration is labelled as such, so new default nodes added by the upgrade are visible but marked as expected

### Sensitive data
The exported config contains password hashes (`phash`), encrypted PSKs and private keys. Options:
- **Mask on save (recommended):** replace the text of `phash`, `private-key`, `pre-shared-key`, `secret`, `password` and `key` elements with `***MASKED***` before writing the file or diffing. Changes are still detected by comparing a SHA-256 of the original value, so a changed secret shows as `changed (masked)`.
- Add a `--keep-secrets` flag that writes the unmasked config for a true restore backup (method A only).

### HTML report
- A new **Configuration changes** section for each device shows counts (added / removed / changed), a table of changed XPaths with old and new values, and the ignored count.
- To keep the report small (as with route tables), the full XML is never embedded. Only the diff is shown, capped at N entries, with a pointer to the `.xml` / `.txt` files.
- A config change counts as `INFO` or `FAIL` in the overall status, depending on what you choose below.

## Task list (execution order)
1. Add `--output-dir` and create `<base>/<CHG>/` at startup; route all JSON and HTML paths through one helper; add the legacy-location hint.
2. Point `generate_change_report()` at the change folder and update the README "Output files" section and its flowchart.
3. Add `export_config(fw, kind)` for methods A and/or C, with retry-safe error handling (a failure is recorded in metadata and doesn't abort the device).
4. Add `mask_secrets(xml)` (mask plus a SHA-256 marker) and save `*_pre_config.xml` / `*_post_config.xml`.
5. Add `flatten_config(xml) -> {xpath: value}` with `@name`-keyed entries, and `diff_config(pre, post, ignore)` that returns `added/removed/changed`.
6. In the post phase, write `*_config_diff.json` (structural) and `*_config_diff.txt` (unified), and add the summary to `comparison.json`.
7. Increase `SCHEMA_VERSION` to `"3"`, since the pre-check now has to include the config export.
8. Add the HTML "Configuration changes" section with a size cap and the status roll-up rule.
9. Test flatten, diff and mask against sample PAN-OS XML (including an `entry[@name]` reorder, which should produce no diff), plus directory creation.
10. Update the README with the new options, files and ignore list.
