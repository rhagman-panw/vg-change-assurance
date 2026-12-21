#!/usr/bin/env python3
"""
panos_upgrade_assurance.py
===========================

Pre-upgrade / Post-upgrade validation and state-comparison tool for
Palo Alto Networks firewalls, built on top of:

    - pan-os-python                (PanDevice / Firewall connection objects)
    - panos-upgrade-assurance      (FirewallProxy, CheckFirewall, SnapshotCompare)

Workflow
--------
At startup the script prompts for a change record number (e.g. CHG0012345).
That value is used as the leading component of every output filename so that
all artifacts are clearly tied to a specific change ticket.

All output files are written to "<output-dir>/<change_record>/" (output-dir
defaults to the current folder).

For every device in the inventory:

    1. Connect to the firewall (PAN-OS API, getpass-collected credentials).
    2. Derive the file prefix:  <change_record>_<hostname>
    3. Look for "<change_record>_<hostname>_pre_check.json" in the change folder.
          - If it does NOT exist:
                * This is a PRE-UPGRADE run.
                * Run readiness checks + state snapshot.
                * Export the running config (backup) and merged config.
                * Save raw output to "<change_record>_<hostname>_pre_check.json".
          - If it DOES exist:
                * This is a POST-UPGRADE run.
                * Run the same readiness checks + state snapshot + config export.
                * Save raw output to "<change_record>_<hostname>_post_check.json".
                * Compare pre vs. post using panos-upgrade-assurance's
                  SnapshotCompare (plus a manual diff for the custom,
                  non-native data points collected via op commands).
                * Compare the pre and post merged configs (config_diff.py).
                * Save the diffs to "<change_record>_<hostname>_comparison.json"
                  and "<change_record>_<hostname>_config_diff.json/.txt".
                * Print a human-readable summary to the console.

Inventory
---------
Devices can be supplied in any of the following ways (first match wins):

    1. `--host` CLI argument            -> single device
    2. `--inventory-file` CLI argument  -> path to a CSV file
    3. `devices.csv` in the local dir   -> auto-discovered CSV
    4. STATIC_INVENTORY (in this file)  -> hard-coded fallback list

CSV format (header optional, one column or named column "host"):

    host
    fw1.example.com
    10.0.0.1
    fw2.example.com

Install dependencies
---------------------
    pip install pan-os-python panos-upgrade-assurance

Usage
-----
    python panos_upgrade_assurance.py                              # use CSV/static inventory
    python panos_upgrade_assurance.py --host 10.0.0.1              # single device
    python panos_upgrade_assurance.py --inventory-file my_devices.csv
    python panos_upgrade_assurance.py --change-record CHG0012345   # skip interactive prompt
"""

from __future__ import annotations

import argparse
import csv
import getpass
import json
import logging
import os
import sys
import time
import traceback
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
import datetime as dt
from typing import Any, Dict, List, Optional, Tuple, Union

# --------------------------------------------------------------------------- #
# Third-party imports (pan-os-python / panos-upgrade-assurance)
# --------------------------------------------------------------------------- #
try:
    from panos.firewall import Firewall
    from panos.device import SystemSettings
    from panos.errors import (
        PanXapiError,
        PanConnectionTimeout,
        PanURLError,
    )
except ImportError as exc:  # pragma: no cover
    print(
        "ERROR: 'pan-os-python' is required. Install it with: "
        "pip install pan-os-python",
        file=sys.stderr,
    )
    raise

try:
    from panos_upgrade_assurance.firewall_proxy import FirewallProxy
    from panos_upgrade_assurance.check_firewall import CheckFirewall
    from panos_upgrade_assurance.snapshot_compare import SnapshotCompare
except ImportError:  # pragma: no cover
    print(
        "ERROR: 'panos-upgrade-assurance' is required. Install it with: "
        "pip install panos-upgrade-assurance",
        file=sys.stderr,
    )
    raise

try:
    import config_diff  # lives next to this script
except ImportError:  # pragma: no cover
    print(
        "ERROR: 'config_diff.py' must be in the same folder as this script.",
        file=sys.stderr,
    )
    raise


# --------------------------------------------------------------------------- #
# Logging configuration
# --------------------------------------------------------------------------- #
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("panos_upgrade_assurance")


# --------------------------------------------------------------------------- #
# Static fallback inventory - edit directly if you don't want to use a CSV
# --------------------------------------------------------------------------- #
STATIC_INVENTORY: List[str] = [
     "192.168.4.16",
    # "fw2.example.com",
    # "10.0.0.1",
]

DEFAULT_CSV_NAME = "devices.csv"

# --------------------------------------------------------------------------- #
# JSON output schema version
#
# Written to metadata.schema_version in every pre/post/comparison file. A
# post-check only runs against a pre-check written with the SAME schema
# version, so data captured by an older script layout is never compared with
# data captured by the current one. Bump this whenever the structure or the
# meaning of the captured data changes.
# --------------------------------------------------------------------------- #
SCHEMA_VERSION = "3"  # 3: adds metadata.config_export (running + merged config)

# --------------------------------------------------------------------------- #
# Configuration export / comparison
#
# Each phase exports two configs into the change folder:
#   running config  (<CHG>_<host>_<phase>_running_config.xml) - backup, the
#                   same file as Device > Setup > Operations > Export. Local
#                   config only: Panorama template/device-group settings are
#                   NOT included.
#   merged config   (<CHG>_<host>_<phase>_merged_config.xml) - local config
#                   plus everything pushed from Panorama, i.e. what the
#                   firewall actually runs. THIS is the config compared.
#
# Secrets (CONFIG_SECRET_TAGS) are masked in both files; --keep-secrets keeps
# the running-config backup unmasked so it can be imported for a restore.
# Paths matching a regex in CONFIG_DIFF_IGNORE are left out of the comparison.
# Config changes are informational - they never fail a device.
# --------------------------------------------------------------------------- #
CONFIG_EXPORT_ENABLED = True
MERGED_CONFIG_CMD = "<show><config><merged></merged></config></show>"
CONFIG_SECRET_TAGS: List[str] = list(config_diff.DEFAULT_SECRET_TAGS)
CONFIG_DIFF_IGNORE: List[str] = list(config_diff.DEFAULT_IGNORE_PATTERNS) + [
    # Add regexes for config paths to ignore, e.g.:
    # r"/deviceconfig/system/update-schedule/",
]

# --------------------------------------------------------------------------- #
# Routing engine detection
#
# A firewall runs either the legacy routing engine or the Advanced Routing
# Engine (ARE), never both. The snapshot areas of the engine that is NOT in
# use cannot be captured (e.g. "show advanced-routing route" returns plain
# text instead of JSON on a legacy device, which makes panos-upgrade-assurance
# fail with "'str' object has no attribute 'get'"), so only the areas of the
# active engine are captured.
# --------------------------------------------------------------------------- #
ROUTING_MODE_ADVANCED = "advanced"
ROUTING_MODE_LEGACY = "legacy"
ROUTING_MODE_UNKNOWN = "unknown"

LEGACY_ROUTING_AREAS = ("routes", "fib_routes", "bgp_peers")
ARE_ROUTING_AREAS = ("are_routes", "are_fib_routes")

ADVANCED_ROUTING_XPATH = (
    "/config/devices/entry[@name='localhost.localdomain']"
    "/deviceconfig/setting/general/advance-routing"
)
ADVANCED_ROUTING_PROBE_CMD = "<show><advanced-routing><route></route></advanced-routing></show>"


# --------------------------------------------------------------------------- #
# Readiness-check configuration
#
# These keys map to the native `panos-upgrade-assurance` readiness checks
# (CheckFirewall.run_readiness_checks). Native readiness checks cover HA
# state/sync, disk space, and a handful of plane-health items. State items
# that are not exposed as "readiness checks" (routing table, ARP table,
# session count, BGP/OSPF peers, BGP RIB, IPSec tunnels, interface status,
# MP/DP CPU) are pulled either via the native snapshot state mechanism
# (`CheckFirewall.run_snapshots`) or via direct PAN-OS "op" commands wrapped
# in CUSTOM_OP_CHECKS below.
# --------------------------------------------------------------------------- #

# 1) Native readiness checks (boolean pass/fail style validations)
READINESS_CHECKS_CONFIG: List[Any] = [
    {"ha": {}},                 # HA state / configuration sanity
    {"free_disk_space": {}},    # Disk space check
    #{"session_exist": {}},      # Sanity check that the session table is alive
    #{"ip_sec_tunnel_status": {}},  # IPSec tunnel status (readiness flavor)
    #{"arp_entry_exist": {}},    # Sanity check on ARP table presence
    {"mp_cpu_utilization": {}},    # Check Management plane CPU Usage
    {"dp_cpu_utilization": {}},    # Check Dataplane CPU Usage
    {"candidate_config": {}},    # Verifies if there are any changes on the device pending to be committed
    {"panorama": {}},    # Verifies panorama connectivity
]

# 2) Native state-snapshot areas (raw data captured for diffing)
#
#    NOTE: This list is passed to CheckFirewall.run_snapshots(). A dict entry's
#    value is expanded as **kwargs into the snapshot *capture* method, so do
#    NOT put comparison options (properties / count_change_threshold /
#    thresholds) here - those belong in SNAPSHOT_REPORT_CONFIG /
#    SNAPSHOT_IGNORE_KEYS below.
SNAPSHOT_STATE_AREAS: List[Union[str, Dict[str, Any]]] = [
    "nics",            # Interface status
    "routes",          # Routing table
    "arp_table",       # ARP table
    "session_stats",   # Active session count / stats
    "ip_sec_tunnels",  # IPSec tunnel status (state flavor)
    "license",         # Useful context for upgrade-related licensing drift
    "content_version", # Grabs the currently installed Content DB version.
    "bgp_peers",       # Takes a snapshot of configuration of BGP peers along with their status.
    "fib_routes",      # Takes a snapshot of the Forwarding table
    {"mtu": {"include_subinterfaces": True}},             # Takes a snapshot of MTU sizes for all interfaces on the device.
    "are_routes",      # Advanced Routing Engine route table
    "are_fib_routes",  # Advanced Routing Engine forwarding table
]

# 2a) Per-area comparison (report) options passed to
#     SnapshotCompare.compare_snapshots(). Supported keys per area:
#
#       generic areas (nics, routes, arp_table, bgp_peers, fib_routes, mtu,
#       license, content_version, ip_sec_tunnels):
#           "properties": ["!key", ...]  -> keys to skip at ANY nesting level
#                                          (ConfigParser dialect; "!" = exclude)
#           "count_change_threshold": N  -> max % of entries allowed to change
#
#       session_stats (metric comparison - properties NOT supported):
#           "thresholds": [{"num-active": 10}, ...]  -> % change allowed per key
#           (without thresholds session_stats comparison returns None)
#
#     Avoid mixing positive and "!" entries in "properties": if any positive
#     entry exists, ONLY the positively-listed keys are compared.
SNAPSHOT_REPORT_CONFIG: Dict[str, Dict[str, Any]] = {
     "routes": {"count_change_threshold": 5},
     "session_stats": {"thresholds": [{"num-active": 10}, {"num-tcp": 10}, {"cps": 10}]},
     "arp_table": {"count_change_threshold": 10},
     "are_routes": {"count_change_threshold": 5},
}

# 2b) Convenience ignore list: area -> keys to ignore in the comparison.
#     Each key is converted to a "!key" exclusion and merged into
#     SNAPSHOT_REPORT_CONFIG[area]["properties"]. Keys match at ANY level of the
#     snapshot (an entry name such as a route key, or a field inside entries).
#     For session_stats, listed keys are removed from "thresholds" instead.
SNAPSHOT_IGNORE_KEYS: Dict[str, List[str]] = {
    "routes": ["age"],          
    "fib_routes": ["age"],
    "are_routes": ["uptime"],   
    "are_fib_routes": ["age"],
    "arp_table": ["ttl", "port"],        
    "nics": [],
    "ip_sec_tunnels": [],
    "bgp_peers": ["status-duration", "last-error", "msg-total-in", "msg-total-out", "msg-total-queued", "msg-total-dropped", "last-update-age"],
    "license": ["expires", "expired"],
    "content_version": [],               
}

# 2c) Keys to ignore in the manual (shallow) diffs of readiness checks and
#     custom op-command output.
READINESS_IGNORE_KEYS: List[str] = [
    # "candidate_config",
]
CUSTOM_CHECK_IGNORE_KEYS: List[str] = [
    # "mp_cpu_usage",
]

# 3) Custom op-command based checks for items not natively modeled by the
#    panos-upgrade-assurance snapshot/readiness mechanisms (BGP peers, BGP
#    RIB per peer, OSPF peers, MP/DP CPU usage, HA sync detail).
CUSTOM_OP_CHECKS: Dict[str, str] = {
    #"ha_sync_status": "show high-availability state",
    #"bgp_peers_status": "show routing protocol bgp peer",
    #"bgp_rib": "show routing protocol bgp loc-rib",
    #"ospf_peers_status": "show routing protocol ospf neighbor",
    #"mp_cpu_usage": "show system resources",
    #"dp_cpu_usage": "show running resource-monitor",
}


# --------------------------------------------------------------------------- #
# Data classes
# --------------------------------------------------------------------------- #
@dataclass
class DeviceCredentials:
    username: str
    password: str
    api_key: Optional[str] = None


@dataclass
class DeviceResult:
    host: str
    change_record: str = ""
    phase: str = "unknown"          # "pre" | "post" | "failed"
    success: bool = False
    error: Optional[str] = None
    pre_file: Optional[str] = None
    post_file: Optional[str] = None
    comparison_file: Optional[str] = None
    summary: Dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Inventory handling
# --------------------------------------------------------------------------- #
# Column names that mark the first row of an inventory CSV as a header.
# Matched case-insensitively; the first name found picks the host column.
INVENTORY_HEADER_NAMES = ("host", "hostname", "ip", "device", "address")


def load_inventory_from_csv(path: str) -> List[str]:
    """Read a list of hosts/IPs from a CSV file.

    The first row is treated as a header only if one of its cells is a known
    column name (INVENTORY_HEADER_NAMES); that column is then used. Otherwise
    every row is data and the first column is used.

    csv.Sniffer is deliberately not used: its header/delimiter guesses are
    based on character patterns and are unreliable for a single column of
    hosts (it drops the first host, or raises "Could not determine delimiter").
    """
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = [row for row in csv.reader(fh) if any(c.strip() for c in row)]

    if not rows:
        return []

    start_idx = 0
    col_idx = 0
    header = [c.strip().lower() for c in rows[0]]
    for candidate in INVENTORY_HEADER_NAMES:
        if candidate in header:
            col_idx = header.index(candidate)
            start_idx = 1
            break

    hosts: List[str] = []
    for row in rows[start_idx:]:
        if col_idx >= len(row):
            continue
        value = row[col_idx].strip()
        if value:
            hosts.append(value)

    return hosts


def resolve_inventory(args: argparse.Namespace) -> List[str]:
    """Determine the device inventory based on CLI args / CSV / static list."""
    if args.host:
        logger.info("Using single device supplied via --host: %s", args.host)
        return [args.host]

    csv_path = args.inventory_file or (
        DEFAULT_CSV_NAME if os.path.isfile(DEFAULT_CSV_NAME) else None
    )

    if csv_path:
        if not os.path.isfile(csv_path):
            logger.error("Inventory CSV file not found: %s", csv_path)
            sys.exit(1)
        hosts = load_inventory_from_csv(csv_path)
        if hosts:
            logger.info("Loaded %d device(s) from CSV: %s", len(hosts), csv_path)
            return hosts
        logger.warning("CSV file %s contained no usable host entries.", csv_path)

    if STATIC_INVENTORY:
        logger.info(
            "Using static in-script inventory (%d device(s)).", len(STATIC_INVENTORY)
        )
        return list(STATIC_INVENTORY)

    logger.error(
        "No inventory found. Provide --host, --inventory-file, a local "
        "'%s', or populate STATIC_INVENTORY in the script.",
        DEFAULT_CSV_NAME,
    )
    sys.exit(1)


# --------------------------------------------------------------------------- #
# Credential handling
# --------------------------------------------------------------------------- #
def collect_credentials() -> DeviceCredentials:
    """Securely prompt for API credentials using getpass."""
    logger.info("Collecting firewall credentials (input is hidden where applicable).")
    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")
    if not username or not password:
        logger.error("Username and password are required.")
        sys.exit(1)
    return DeviceCredentials(username=username, password=password)


# --------------------------------------------------------------------------- #
# Change record handling
# --------------------------------------------------------------------------- #
def collect_change_record(cli_value: Optional[str] = None) -> str:
    """Return the change record number, prompting interactively if not supplied.

    The value is stripped of surrounding whitespace and must be non-empty.
    Characters that are invalid in filenames ( / \\ : * ? " < > | ) are
    rejected to prevent accidental path injection in output filenames.
    """
    _INVALID_CHARS = set('/\\:*?"<>|')

    def _validate(value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Change record number cannot be empty.")
        bad = [c for c in value if c in _INVALID_CHARS]
        if bad:
            raise ValueError(
                f"Change record contains invalid filename character(s): "
                f"{' '.join(repr(c) for c in bad)}"
            )
        return value

    if cli_value is not None:
        try:
            validated = _validate(cli_value)
            logger.info("Change record number (from CLI): %s", validated)
            return validated
        except ValueError as exc:
            logger.error("Invalid --change-record value: %s", exc)
            sys.exit(1)

    while True:
        try:
            raw = input("Change record number (e.g. CHG0012345): ").strip()
            validated = _validate(raw)
            logger.info("Change record number accepted: %s", validated)
            return validated
        except ValueError as exc:
            logger.warning("%s  Please try again.", exc)


# --------------------------------------------------------------------------- #
# Connection handling
# --------------------------------------------------------------------------- #
# Retries after the first failed attempt (2 retries = 3 attempts in total) and
# the wait between attempts. Both can be overridden on the command line.
DEFAULT_CONNECT_RETRIES = 2
DEFAULT_RETRY_DELAY_SECONDS = 10


class FirewallUnreachableError(ConnectionError):
    """The firewall did not respond to any connection attempt.

    Raised only by connect_firewall(), so a network error later in the run
    (while collecting data) is not reported as an unreachable firewall.
    """


def connect_firewall(
    host: str,
    creds: DeviceCredentials,
    retries: int = DEFAULT_CONNECT_RETRIES,
    retry_delay: float = DEFAULT_RETRY_DELAY_SECONDS,
) -> Firewall:
    """Establish an authenticated connection to a single firewall.

    Only "no response" errors are retried: timeouts, unreachable host,
    connection refused or reset (e.g. a firewall that is still rebooting
    after an upgrade). Authentication/API errors are NOT retried - repeating
    bad credentials can lock the admin account.

    Raises FirewallUnreachableError once every attempt has failed.
    """
    attempts = max(0, retries) + 1
    last_error = ""

    for attempt in range(1, attempts + 1):
        logger.info("Connecting to %s (attempt %d/%d) ...", host, attempt, attempts)
        try:
            fw = Firewall(host, creds.username, creds.password)
            # Force a lightweight API call to validate connectivity/auth early.
            fw.refresh_system_info()
            logger.info("Connected to %s (hostname reported: %s)", host, fw.hostname)
            return fw
        except PanConnectionTimeout as exc:
            last_error = f"connection timed out: {exc}"
        except PanURLError as exc:  # subclass of PanXapiError - must come first
            last_error = f"unable to reach host: {exc}"
        except PanXapiError as exc:
            raise PermissionError(f"Authentication/API error for {host}: {exc}") from exc
        except OSError as exc:  # socket timeout / connection reset outside pan-os-python
            last_error = f"network error: {exc}"
        except Exception as exc:  # noqa: BLE001 - surface any unexpected error
            raise RuntimeError(f"Unexpected error connecting to {host}: {exc}") from exc

        if attempt < attempts:
            logger.warning(
                "[%s] Connection attempt %d/%d failed (%s). Retrying in %gs...",
                host, attempt, attempts, last_error, retry_delay,
            )
            time.sleep(retry_delay)

    raise FirewallUnreachableError(
        f"No response from {host} after {attempts} attempt(s) - last error: {last_error}"
    )


# --------------------------------------------------------------------------- #
# Routing engine detection
# --------------------------------------------------------------------------- #
def detect_routing_mode(fw: Firewall) -> Tuple[str, str]:
    """Return ``(routing_mode, reason)`` for *fw*.

    1. Running config: ``deviceconfig/setting/general/advance-routing`` set to
       ``yes`` means Advanced Routing is active (it only takes effect after a
       commit + reboot, which is why the *running* config is read).
    2. Otherwise (not set locally, e.g. pushed from a Panorama template, or
       the config query failed) probe ``show advanced-routing route``: on an
       ARE device the result is JSON, on a legacy device it is plain text or
       the command is rejected.

    Returns ``ROUTING_MODE_UNKNOWN`` if neither method gives an answer, in
    which case both routing families are captured (previous behaviour).
    """
    try:
        fw.xapi.show(xpath=ADVANCED_ROUTING_XPATH)
        root = fw.xapi.element_root
        node = root.find(".//advance-routing") if root is not None else None
        if node is not None and (node.text or "").strip().lower() == "yes":
            return ROUTING_MODE_ADVANCED, "running config: advance-routing = yes"
    except Exception as exc:  # noqa: BLE001
        logger.debug("[%s] advance-routing config lookup failed: %s", fw.hostname, exc)

    try:
        resp = fw.op(ADVANCED_ROUTING_PROBE_CMD, cmd_xml=False, xml=True)
    except PanXapiError as exc:
        return ROUTING_MODE_LEGACY, f"'show advanced-routing route' rejected: {exc}"
    except Exception as exc:  # noqa: BLE001
        return ROUTING_MODE_UNKNOWN, f"advanced-routing probe failed: {exc}"

    text = resp.decode("utf-8", "replace") if isinstance(resp, bytes) else str(resp)
    try:
        result = ET.fromstring(text).find("./result")
        body = "".join(result.itertext()).strip() if result is not None else ""
    except ET.ParseError as exc:
        return ROUTING_MODE_UNKNOWN, f"advanced-routing probe returned unparsable XML: {exc}"

    try:
        if isinstance(json.loads(body), dict):
            return ROUTING_MODE_ADVANCED, "'show advanced-routing route' returned JSON"
    except ValueError:
        pass
    return (
        ROUTING_MODE_LEGACY,
        f"'show advanced-routing route' returned non-JSON output ({body[:80]!r})",
    )


def snapshot_area_name(entry: Union[str, Dict[str, Any]]) -> Optional[str]:
    """Area name of a SNAPSHOT_STATE_AREAS entry ("routes" or {"routes": {...}})."""
    if isinstance(entry, dict):
        return next(iter(entry)) if len(entry) == 1 else None
    return entry if isinstance(entry, str) else None


def select_snapshot_areas(
    routing_mode: str,
) -> Tuple[List[Union[str, Dict[str, Any]]], Dict[str, Dict[str, Any]]]:
    """Split SNAPSHOT_STATE_AREAS into (areas to capture, skipped areas).

    Skipped areas are returned as SnapResult-shaped dicts with status
    ``SKIPPED`` so they show up in the JSON / HTML report as not applicable
    instead of as capture failures.
    """
    if routing_mode == ROUTING_MODE_ADVANCED:
        excluded, engine = LEGACY_ROUTING_AREAS, "Advanced Routing"
    elif routing_mode == ROUTING_MODE_LEGACY:
        excluded, engine = ARE_ROUTING_AREAS, "the legacy routing engine"
    else:
        return list(SNAPSHOT_STATE_AREAS), {}

    selected: List[Union[str, Dict[str, Any]]] = []
    skipped: Dict[str, Dict[str, Any]] = {}
    for entry in SNAPSHOT_STATE_AREAS:
        name = snapshot_area_name(entry)
        if name is not None and name in excluded:
            skipped[name] = {
                "state": True,
                "status": "SKIPPED",
                "snapshot": None,
                "reason": f"Not applicable - the device is running {engine}.",
            }
        else:
            selected.append(entry)
    return selected, skipped


# --------------------------------------------------------------------------- #
# Data collection
# --------------------------------------------------------------------------- #
def run_custom_op_checks(fw: Firewall) -> Dict[str, Any]:
    """Execute the supplementary op-command checks not natively covered by
    panos-upgrade-assurance (BGP/OSPF peers, BGP RIB, MP/DP CPU, HA sync).
    Each failure is captured individually so one bad command does not abort
    the whole snapshot.
    """
    results: Dict[str, Any] = {}
    for key, cmd in CUSTOM_OP_CHECKS.items():
        try:
            xml_resp = fw.op(cmd, xml=True)
            results[key] = xml_resp.decode("utf-8") if isinstance(xml_resp, bytes) else str(xml_resp)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Custom op-check '%s' (%s) failed: %s", key, cmd, exc)
            results[key] = {"error": str(exc)}
    return results


def run_readiness_checks_isolated(
    check_executor: CheckFirewall,
    hostname: str,
) -> Dict[str, Any]:
    """Run each readiness check individually so one failing check does not
    abort the rest.

    ``CheckFirewall.run_readiness_checks`` loops over all checks with no
    per-check exception handling, so a single exception (e.g. the panorama
    check on a cloud-managed firewall raising MalformedResponseException)
    discards every other result. Here each check is invoked on its own and
    any exception is recorded in the same shape as a native CheckResult
    (``state`` / ``status`` / ``reason``) so downstream diffing is unchanged.
    """
    results: Dict[str, Any] = {}

    for entry in READINESS_CHECKS_CONFIG:
        if isinstance(entry, dict):
            if len(entry) != 1:
                logger.warning("[%s] Ignoring malformed readiness check entry: %r", hostname, entry)
                continue
            check_name = next(iter(entry))
        elif isinstance(entry, str):
            check_name = entry
        else:
            logger.warning("[%s] Ignoring malformed readiness check entry: %r", hostname, entry)
            continue

        try:
            results.update(
                check_executor.run_readiness_checks(
                    checks_configuration=[entry],
                    report_style=False,
                )
            )
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "[%s] Readiness check '%s' raised an exception: %s",
                hostname,
                check_name,
                exc,
            )
            results[check_name] = {
                "state": False,
                "status": "ERROR",
                "reason": f"{type(exc).__name__}: {exc}",
            }

    return results


def get_management_ip(fw: Firewall) -> Optional[str]:
    """Return the firewall's management IP address from its device config,
    read via ``panos.device.SystemSettings`` (deviceconfig/system/ip-address).

    Returns None if the setting is not present (e.g. the management interface
    uses DHCP) or the lookup fails - the IP is informational only, so a
    failure here must not abort the run.
    """
    system_settings = SystemSettings()
    fw.add(system_settings)
    try:
        system_settings.refresh()
        ip_address = system_settings.ip_address
        if not ip_address:
            logger.warning(
                "[%s] No static management IP in SystemSettings (DHCP management?).",
                fw.hostname,
            )
        return ip_address or None
    except Exception as exc:  # noqa: BLE001
        logger.warning("[%s] Could not read management IP via SystemSettings: %s", fw.hostname, exc)
        return None
    finally:
        # Don't leave the helper object attached to the Firewall tree.
        fw.remove(system_settings)


def collect_state(fw: Firewall, proxy: FirewallProxy, check_executor: CheckFirewall) -> Dict[str, Any]:
    """Run readiness checks + native snapshots + custom op checks and
    assemble a single combined state dictionary."""

    routing_mode, routing_reason = detect_routing_mode(fw)
    logger.info("[%s] Routing mode: %s (%s)", fw.hostname, routing_mode, routing_reason)

    state: Dict[str, Any] = {
        "metadata": {
            "schema_version": SCHEMA_VERSION,
            "hostname": fw.hostname,
            "ip_address": get_management_ip(fw),
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat() + "Z",
            "routing_mode": routing_mode,
            "routing_mode_reason": routing_reason,
        }
    }

    # --- Native readiness checks (HA state/sync sanity, disk space, etc.) ---
    # Each check runs in isolation; a failure in one (e.g. panorama on a
    # cloud-managed device) is recorded as an ERROR for that check only.
    logger.info("[%s] Running readiness checks...", fw.hostname)
    state["readiness_checks"] = run_readiness_checks_isolated(check_executor, fw.hostname)

    # --- Native state snapshots (routing table, ARP table, sessions, etc.) -
    # Only the routing areas of the engine in use are captured.
    areas, skipped_areas = select_snapshot_areas(routing_mode)
    if skipped_areas:
        logger.info(
            "[%s] Skipping snapshot areas not used by %s routing: %s",
            fw.hostname, routing_mode, ", ".join(skipped_areas),
        )
    try:
        logger.info("[%s] Capturing state snapshot...", fw.hostname)
        # An empty config means "capture everything" to run_snapshots().
        snapshot_results = (
            check_executor.run_snapshots(snapshots_config=areas) if areas else {}
        )
        # Re-assemble in SNAPSHOT_STATE_AREAS order, including skipped areas.
        ordered: Dict[str, Any] = {}
        for entry in SNAPSHOT_STATE_AREAS:
            name = snapshot_area_name(entry)
            if name is None:
                continue
            if name in skipped_areas:
                ordered[name] = skipped_areas[name]
            elif name in snapshot_results:
                ordered[name] = snapshot_results[name]
        for name, value in snapshot_results.items():
            ordered.setdefault(name, value)
        state["state_snapshot"] = ordered
    except Exception as exc:  # noqa: BLE001
        logger.error("[%s] State snapshot failed: %s", fw.hostname, exc)
        state["state_snapshot"] = {"error": str(exc)}

    # --- Custom op-command checks (BGP/OSPF peers, BGP RIB, CPU, HA sync) --
    logger.info("[%s] Running custom op-command checks (BGP/OSPF/CPU/HA sync)...", fw.hostname)
    state["custom_checks"] = run_custom_op_checks(fw)

    return state


# --------------------------------------------------------------------------- #
# Persistence helpers
# --------------------------------------------------------------------------- #
def save_json(data: Dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=4, default=str)
    logger.info("Saved: %s", path)


def load_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def device_file(out_dir: str, file_prefix: str, suffix: str) -> str:
    """Path of one output file: <out_dir>/<change_record>_<hostname><suffix>."""
    return os.path.join(out_dir, f"{file_prefix}{suffix}")


def prepare_change_dir(base_dir: str, change_record: str) -> str:
    """Create (if needed) and return <base_dir>/<change_record>."""
    change_dir = os.path.join(base_dir, change_record)
    os.makedirs(change_dir, exist_ok=True)
    return change_dir


# --------------------------------------------------------------------------- #
# Configuration export / comparison
# --------------------------------------------------------------------------- #
def export_running_config(fw: Firewall) -> Tuple[Optional[str], Optional[str]]:
    """Export running-config.xml via the export API. Returns (xml, error)."""
    try:
        fw.xapi.export(category="configuration")
    except Exception as exc:  # noqa: BLE001
        return None, f"running config export failed: {exc}"
    # pan-python stores attachments in export_result["content"]; if the
    # firewall answered with an inline XML document, use that instead.
    content = (getattr(fw.xapi, "export_result", None) or {}).get("content")
    if not content:
        content = getattr(fw.xapi, "xml_document", None)
    if not content:
        return None, "running config export returned no content"
    if isinstance(content, bytes):
        content = content.decode("utf-8", "replace")
    return str(content), None


def export_merged_config(fw: Firewall) -> Tuple[Optional[str], Optional[str]]:
    """Return the merged (local + Panorama) config via 'show config merged'.
    Returns (xml, error)."""
    try:
        resp = fw.op(MERGED_CONFIG_CMD, cmd_xml=False, xml=True)
    except Exception as exc:  # noqa: BLE001
        return None, f"merged config export failed: {exc}"
    text = resp.decode("utf-8", "replace") if isinstance(resp, bytes) else str(resp)
    if not text.strip():
        return None, "merged config export returned no content"
    return text, None


def save_config_exports(
    fw: Firewall,
    out_dir: str,
    file_prefix: str,
    phase: str,
    keep_secrets: bool = False,
) -> Dict[str, Any]:
    """Export the running and merged configs and save them in *out_dir*.

    Never raises: a failed export or save is recorded under "error" for that
    config so the device's other checks are unaffected. A config that cannot
    be parsed for masking is NOT written, so secrets never reach disk by
    accident. Only the running-config backup can be kept unmasked.
    """
    exports = (
        ("running", export_running_config, keep_secrets),
        ("merged", export_merged_config, False),
    )
    info: Dict[str, Any] = {}
    for kind, exporter, keep in exports:
        entry: Dict[str, Any] = {"file": None, "masked": not keep, "masked_count": 0, "error": None}
        info[kind] = entry

        xml_text, error = exporter(fw)
        if error or xml_text is None:
            entry["error"] = error or "no content"
            logger.warning("[%s] %s", fw.hostname, entry["error"])
            continue
        try:
            data, count = config_diff.prepare_config_for_save(
                xml_text, mask=not keep, secret_tags=CONFIG_SECRET_TAGS
            )
            name = f"{file_prefix}_{phase}_{kind}_config.xml"
            with open(os.path.join(out_dir, name), "w", encoding="utf-8") as fh:
                fh.write(data)
        except Exception as exc:  # noqa: BLE001
            entry["error"] = f"could not save {kind} config: {exc}"
            logger.warning("[%s] %s", fw.hostname, entry["error"])
            continue

        entry["file"] = name
        entry["masked_count"] = count
        if keep:
            logger.warning(
                "[%s] Saved %s config UNMASKED (--keep-secrets) - the file contains "
                "password hashes and keys: %s", fw.hostname, kind, name,
            )
        else:
            logger.info("[%s] Saved %s config (%d secret(s) masked): %s", fw.hostname, kind, count, name)
    return info


def compare_configs(
    out_dir: str,
    file_prefix: str,
    pre_state: Dict[str, Any],
    post_state: Dict[str, Any],
) -> Dict[str, Any]:
    """Compare the pre and post merged configs and write
    <prefix>_config_diff.json (structural) and _config_diff.txt (unified).

    Returns a short summary for comparison.json. Never raises.
    """
    def merged(state: Dict[str, Any]) -> Dict[str, Any]:
        export = (state.get("metadata") or {}).get("config_export") or {}
        return export.get("merged") or {}

    pre_e, post_e = merged(pre_state), merged(post_state)
    reasons = [
        f"{label}: {e.get('error') or 'merged config not exported'}"
        for label, e in (("pre", pre_e), ("post", post_e))
        if not e.get("file")
    ]
    if reasons:
        return {"status": "skipped", "reason": "; ".join(reasons)}

    try:
        with open(os.path.join(out_dir, pre_e["file"]), encoding="utf-8") as fh:
            pre_xml = fh.read()
        with open(os.path.join(out_dir, post_e["file"]), encoding="utf-8") as fh:
            post_xml = fh.read()
        diff, text = config_diff.compare_config_texts(
            pre_xml, post_xml, CONFIG_DIFF_IGNORE,
            pre_label=pre_e["file"], post_label=post_e["file"],
        )
        diff["metadata"] = {
            "schema_version": SCHEMA_VERSION,
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat() + "Z",
            "pre_file": pre_e["file"],
            "post_file": post_e["file"],
        }
        diff_name = f"{file_prefix}_config_diff.json"
        text_name = f"{file_prefix}_config_diff.txt"
        save_json(diff, os.path.join(out_dir, diff_name))
        with open(os.path.join(out_dir, text_name), "w", encoding="utf-8") as fh:
            fh.write(text or "No configuration differences.\n")
    except Exception as exc:  # noqa: BLE001
        logger.error("Config comparison failed for %s: %s", file_prefix, exc)
        return {"status": "error", "reason": f"config comparison failed: {exc}"}

    return {
        "status": "compared",
        "counts": diff["counts"],
        "ignored_count": diff["ignored_count"],
        "diff_file": diff_name,
        "text_diff_file": text_name,
    }


def schema_version_of(state: Any) -> Optional[str]:
    """Return metadata.schema_version of a saved state, or None if absent
    (files written before schema versioning was introduced)."""
    if not isinstance(state, dict):
        return None
    meta = state.get("metadata")
    version = meta.get("schema_version") if isinstance(meta, dict) else None
    return str(version) if version is not None else None


# --------------------------------------------------------------------------- #
# Comparison logic
# --------------------------------------------------------------------------- #
def build_report_config(area: str) -> Dict[str, Any]:
    """Merge SNAPSHOT_REPORT_CONFIG and SNAPSHOT_IGNORE_KEYS for one area into
    the report configuration accepted by ``SnapshotCompare``.

    Returns a fresh dict each call (SnapshotCompare mutates report configs).
    """
    config: Dict[str, Any] = {
        k: (list(v) if isinstance(v, list) else v)
        for k, v in SNAPSHOT_REPORT_CONFIG.get(area, {}).items()
    }
    ignore_keys = [k for k in SNAPSHOT_IGNORE_KEYS.get(area, []) if k]
    if not ignore_keys:
        return config

    if area == "session_stats":
        # Metric comparison does not support "properties"; drop ignored keys
        # from the thresholds list instead.
        if "thresholds" in config:
            config["thresholds"] = [
                t for t in config["thresholds"] if next(iter(t)) not in ignore_keys
            ]
        return config

    properties: List[str] = config.get("properties", [])
    if any(not p.startswith("!") for p in properties):
        logger.warning(
            "[%s] 'properties' contains positive entries; only those keys are "
            "compared, so ignore keys %s have limited effect.",
            area,
            ignore_keys,
        )
    for key in ignore_keys:
        excl = key if key.startswith("!") else f"!{key}"
        if excl not in properties:
            properties.append(excl)
    config["properties"] = properties
    return config


def build_snapshot_reports(
    pre_snapshot: Dict[str, Any],
    post_snapshot: Dict[str, Any],
) -> List[Union[Dict[str, Any], str]]:
    """Build the ``reports`` argument for ``SnapshotCompare.compare_snapshots``.

    Only areas present in BOTH snapshots are included, preserving the order
    defined in ``SNAPSHOT_STATE_AREAS``. Areas missing from either side are
    logged so a partially-failed capture doesn't silently shrink the diff.
    Per-area comparison options and ignore keys come from
    ``SNAPSHOT_REPORT_CONFIG`` / ``SNAPSHOT_IGNORE_KEYS`` (never from the
    capture config in ``SNAPSHOT_STATE_AREAS``).
    """
    reports: List[Union[Dict[str, Any], str]] = []
    skipped: List[str] = []

    for entry in SNAPSHOT_STATE_AREAS:
        # Entries may be a bare area name ("routes") or a single-key capture
        # config dict ({"routes": {...}}). Only the name is relevant here.
        if isinstance(entry, dict):
            if len(entry) != 1:
                logger.warning("Ignoring malformed snapshot area entry: %r", entry)
                continue
            area = next(iter(entry))
        else:
            area = entry

        if area not in pre_snapshot or area not in post_snapshot:
            skipped.append(f"{area} (missing)")
            continue

        # run_snapshots() always emits every requested area, but a failed
        # capture (e.g. legacy routing commands under Advanced Routing Mode)
        # yields {"state": False, "snapshot": None, ...}. SnapshotCompare
        # raises SnapshotNoneComparisonException for such areas and aborts the
        # whole comparison, so exclude them up front.
        pre_area = pre_snapshot.get(area)
        post_area = post_snapshot.get(area)
        pre_data = pre_area.get("snapshot") if isinstance(pre_area, dict) else None
        post_data = post_area.get("snapshot") if isinstance(post_area, dict) else None
        if pre_data is None or post_data is None:
            reasons = []
            if pre_data is None:
                reasons.append(f"pre: {(pre_area or {}).get('reason') or 'no data'}")
            if post_data is None:
                reasons.append(f"post: {(post_area or {}).get('reason') or 'no data'}")
            skipped.append(f"{area} ({'; '.join(reasons)})")
            continue

        reports.append({area: build_report_config(area)})

    if skipped:
        logger.warning(
            "Skipping snapshot areas without usable data on both sides: %s",
            ", ".join(skipped),
        )

    return reports


def compare_states(pre_state: Dict[str, Any], post_state: Dict[str, Any]) -> Dict[str, Any]:
    """Compare pre- and post-upgrade state using panos-upgrade-assurance's
    SnapshotCompare for the natively-supported snapshot areas, and a manual
    diff for readiness checks and custom op-command output."""

    comparison: Dict[str, Any] = {
        "metadata": {
            "schema_version": SCHEMA_VERSION,
            "pre_routing_mode": pre_state.get("metadata", {}).get("routing_mode"),
            "post_routing_mode": post_state.get("metadata", {}).get("routing_mode"),
        },
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat() + "Z",
        # Record what was excluded so the report is auditable.
        "ignored_keys": {
            "snapshot": {a: k for a, k in SNAPSHOT_IGNORE_KEYS.items() if k},
            "readiness_checks": list(READINESS_IGNORE_KEYS),
            "custom_checks": list(CUSTOM_CHECK_IGNORE_KEYS),
        },
        "native_snapshot_comparison": {},
        "readiness_check_comparison": {},
        "custom_check_comparison": {},
    }

    # --- Native snapshot comparison (routes, arp_table, sessions, nics...) -
    pre_snapshot = pre_state.get("state_snapshot", {})
    post_snapshot = post_state.get("state_snapshot", {})

    snapshots_usable = (
        isinstance(pre_snapshot, dict)
        and isinstance(post_snapshot, dict)
        and bool(pre_snapshot)
        and bool(post_snapshot)
        # collect_state() stores {"error": "..."} when run_snapshots() fails.
        and "error" not in pre_snapshot
        and "error" not in post_snapshot
    )

    if not snapshots_usable:
        comparison["native_snapshot_comparison"] = {
            "note": "Insufficient data on one or both sides to run SnapshotCompare."
        }
    else:
        reports = build_snapshot_reports(pre_snapshot, post_snapshot)
        if not reports:
            # An empty list would be treated by panos-upgrade-assurance as
            # "compare everything", which then fails on the missing areas.
            comparison["native_snapshot_comparison"] = {
                "note": "No snapshot areas common to pre and post; SnapshotCompare skipped."
            }
        else:
            try:
                snap_compare = SnapshotCompare(
                    left_snapshot=pre_snapshot,
                    right_snapshot=post_snapshot,
                )
                comparison["native_snapshot_comparison"] = apply_count_change_policy(
                    snap_compare.compare_snapshots(reports=reports),
                    pre_snapshot,
                    post_snapshot,
                )
            except Exception as exc:  # noqa: BLE001
                logger.exception("SnapshotCompare failed: %s", exc)
                comparison["native_snapshot_comparison"] = {"error": str(exc)}

    # --- Readiness-check diff (pass/fail flips) ----------------------------
    comparison["readiness_check_comparison"] = diff_dict(
        pre_state.get("readiness_checks", {}),
        post_state.get("readiness_checks", {}),
        ignore_keys=READINESS_IGNORE_KEYS,
    )

    # --- Custom op-check diff (BGP/OSPF peers, CPU, HA sync) ----------------
    comparison["custom_check_comparison"] = diff_dict(
        pre_state.get("custom_checks", {}),
        post_state.get("custom_checks", {}),
        ignore_keys=CUSTOM_CHECK_IGNORE_KEYS,
    )

    return comparison


def snapshot_entry_count(area: str, snap: Any) -> Optional[int]:
    """Number of entries in a captured snapshot. ARE route areas are nested
    per logical router ({lr: {route: ...}}), so their routes are summed."""
    if not isinstance(snap, (dict, list)):
        return None
    if area in ARE_ROUTING_AREAS and isinstance(snap, dict) and snap and all(
        isinstance(v, (dict, list)) for v in snap.values()
    ):
        return sum(len(v) for v in snap.values())
    return len(snap)


def net_count_change_percentage(pre_count: int, post_count: int) -> float:
    """Change in the total number of entries, as a percentage of the pre count.

    |post - pre| / pre * 100, rounded to 2 places. 0 when both are empty and
    100 when entries appear where there were none.
    """
    if pre_count == 0:
        return 0.0 if post_count == 0 else 100.0
    return round(abs(post_count - pre_count) / pre_count * 100, 2)


def apply_count_change_policy(
    native: Dict[str, Any],
    pre_snapshot: Optional[Dict[str, Any]] = None,
    post_snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Apply the count-change threshold rule to areas that have one.

    panos-upgrade-assurance has two behaviours we do not want for
    ``count_change_threshold`` areas:

    * it fails the area when *any* entry is missing, added or changed, even
      if the change is within the threshold; and
    * its percentage is (added + missing + changed) / pre entries - i.e.
      churn, not the change in size of the table.

    For every area with a ``count_change_percentage`` result:

    * when the captured pre/post snapshots are available, the percentage is
      recalculated from the TOTAL entry counts (net_count_change_percentage)
      and compared with the same threshold. ``pre_count``, ``post_count`` and
      ``method`` ("net_entry_count") are recorded; the library's values are
      kept as ``library_change_percentage`` / ``library_passed``;
    * the area's top-level ``passed`` is set to that threshold result. The
      library's original verdict is kept as ``strict_passed`` and the rule
      used is recorded as ``pass_fail_basis``.

    The missing / added / changed details are left untouched so the report
    can still list exactly what changed. The dict is modified in place and
    also returned. Calling it again on an already-processed result is safe.
    """
    if not isinstance(native, dict):
        return native

    def captured(snapshot: Optional[Dict[str, Any]], area: str) -> Any:
        entry = (snapshot or {}).get(area) if isinstance(snapshot, dict) else None
        return entry.get("snapshot") if isinstance(entry, dict) else None

    for area, result in native.items():
        if not isinstance(result, dict):
            continue
        count = result.get("count_change_percentage")
        if not isinstance(count, dict) or not isinstance(count.get("passed"), bool):
            continue

        pre_count = snapshot_entry_count(area, captured(pre_snapshot, area))
        post_count = snapshot_entry_count(area, captured(post_snapshot, area))
        threshold = count.get("change_threshold")
        if pre_count is not None and post_count is not None and isinstance(threshold, (int, float)):
            if count.get("method") != "net_entry_count":
                count["library_change_percentage"] = count.get("change_percentage")
                count["library_passed"] = count.get("passed")
            pct = net_count_change_percentage(pre_count, post_count)
            count.update(
                change_percentage=pct,
                passed=pct <= float(threshold),
                pre_count=pre_count,
                post_count=post_count,
                method="net_entry_count",
            )

        result.setdefault("strict_passed", result.get("passed"))
        result["passed"] = count["passed"]
        result["pass_fail_basis"] = "count_change_percentage"
    return native


def diff_dict(
    pre: Dict[str, Any],
    post: Dict[str, Any],
    ignore_keys: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Generic shallow diff between two dictionaries of comparable structure.
    Reports keys that changed, were added, or were removed. Top-level keys in
    ``ignore_keys`` are skipped and listed under ``ignored``."""
    diff: Dict[str, Any] = {"changed": {}, "added": {}, "removed": {}, "ignored": []}

    ignore = set(ignore_keys or [])
    pre = {k: v for k, v in (pre or {}).items() if k not in ignore}
    post = {k: v for k, v in (post or {}).items() if k not in ignore}
    diff["ignored"] = sorted(ignore)

    for key in post:
        if key not in pre:
            diff["added"][key] = post[key]
        elif pre[key] != post[key]:
            diff["changed"][key] = {"pre": pre[key], "post": post[key]}

    for key in pre:
        if key not in post:
            diff["removed"][key] = pre[key]

    return diff


def summarize_comparison(comparison: Dict[str, Any]) -> Dict[str, Any]:
    """Produce a short human-readable summary dict for console logging."""
    summary = {}

    native = comparison.get("native_snapshot_comparison", {})
    if isinstance(native, dict) and "error" not in native and "note" not in native:
        passed = []
        failed = []
        for area, result in native.items():
            try:
                if isinstance(result, dict) and result.get("passed") is False:
                    failed.append(area)
                else:
                    passed.append(area)
            except Exception:
                passed.append(area)
        summary["snapshot_areas_passed"] = passed
        summary["snapshot_areas_with_changes"] = failed
    else:
        summary["snapshot_comparison_status"] = native

    ignored = comparison.get("ignored_keys", {})
    if ignored.get("snapshot"):
        summary["snapshot_ignored_keys"] = ignored["snapshot"]

    readiness_diff = comparison.get("readiness_check_comparison", {})
    summary["readiness_changed_keys"] = list(readiness_diff.get("changed", {}).keys())

    custom_diff = comparison.get("custom_check_comparison", {})
    summary["custom_changed_keys"] = list(custom_diff.get("changed", {}).keys())

    config_cmp = comparison.get("config_comparison")
    if isinstance(config_cmp, dict):
        if config_cmp.get("status") == "compared":
            summary["config_changes"] = config_cmp.get("counts")
        else:
            summary["config_comparison"] = f"{config_cmp.get('status')}: {config_cmp.get('reason')}"

    return summary


# --------------------------------------------------------------------------- #
# Per-device orchestration
# --------------------------------------------------------------------------- #
def process_device(
    host: str,
    creds: DeviceCredentials,
    change_record: str,
    connect_retries: int = DEFAULT_CONNECT_RETRIES,
    retry_delay: float = DEFAULT_RETRY_DELAY_SECONDS,
    out_dir: str = ".",
    legacy_dir: Optional[str] = None,
    keep_secrets: bool = False,
) -> DeviceResult:
    """Connect to *host*, run pre- or post-upgrade checks, and persist results.

    All files are written to *out_dir* (the change folder):
        <change_record>_<hostname>_pre_check.json
        <change_record>_<hostname>_post_check.json
        <change_record>_<hostname>_comparison.json
        <change_record>_<hostname>_<phase>_running_config.xml
        <change_record>_<hostname>_<phase>_merged_config.xml
        <change_record>_<hostname>_config_diff.json / .txt

    The presence of the pre-check file determines which phase is executed.
    *legacy_dir* is the folder files used to be written to; a pre-check found
    there (but not in *out_dir*) is reported so it is not silently ignored.
    """
    result = DeviceResult(host=host, change_record=change_record)
    try:
        fw = connect_firewall(host, creds, retries=connect_retries, retry_delay=retry_delay)
        hostname = fw.hostname or host

        # Build the shared file prefix from the change record + device hostname.
        # e.g. "CHG0012345_fw1-dallas"
        file_prefix = f"{change_record}_{hostname}"
        pre_path = device_file(out_dir, file_prefix, "_pre_check.json")

        if legacy_dir is not None and not os.path.isfile(pre_path):
            legacy_pre = device_file(legacy_dir, file_prefix, "_pre_check.json")
            if os.path.isfile(legacy_pre):
                logger.warning(
                    "[%s] Found a pre-check in the old location '%s'. Output files are "
                    "now kept in '%s' - this run will be treated as a PRE-check. To use "
                    "the old file as the pre-check, move it into that folder first "
                    "(it must have schema_version %s).",
                    hostname, legacy_pre, out_dir, SCHEMA_VERSION,
                )

        # Log which change record / prefix is in use for full traceability.
        logger.info(
            "[%s] Change record: %s | File prefix: '%s'",
            hostname,
            change_record,
            file_prefix,
        )

        proxy = FirewallProxy(firewall=fw)
        check_executor = CheckFirewall(node=proxy)

        if not os.path.isfile(pre_path):
            # --------------------------- PRE-UPGRADE PHASE -----------------
            logger.info(
                "[%s] No pre-check file found ('%s'). Initiating PRE-UPGRADE checks...",
                hostname,
                pre_path,
            )
            result.phase = "pre"
            pre_state = collect_state(fw, proxy, check_executor)
            if CONFIG_EXPORT_ENABLED:
                logger.info("[%s] Exporting running and merged configuration...", hostname)
                pre_state["metadata"]["config_export"] = save_config_exports(
                    fw, out_dir, file_prefix, "pre", keep_secrets
                )
            save_json(pre_state, pre_path)
            result.pre_file = pre_path
            result.success = True
            logger.info(
                "[%s] Pre-check snapshot successfully captured and saved to '%s'.",
                hostname,
                pre_path,
            )
        else:
            # --------------------------- POST-UPGRADE PHASE ----------------
            logger.info(
                "[%s] Pre-check file found ('%s'). Initiating POST-UPGRADE checks and comparison...",
                hostname,
                pre_path,
            )
            result.phase = "post"

            # Refuse to compare against a pre-check written by a different
            # (e.g. older) version of this script - checked BEFORE collecting
            # so no post-check file is written for an incompatible pair.
            pre_state = load_json(pre_path)
            pre_version = schema_version_of(pre_state)
            if pre_version != SCHEMA_VERSION:
                raise RuntimeError(
                    f"Pre-check file '{pre_path}' has schema_version "
                    f"{pre_version or '<missing>'}, but this script writes "
                    f"schema_version {SCHEMA_VERSION}. Pre and post checks must "
                    f"use the same schema version - move/delete the old "
                    f"pre-check file and run the pre-check again."
                )

            post_state = collect_state(fw, proxy, check_executor)
            if CONFIG_EXPORT_ENABLED:
                logger.info("[%s] Exporting running and merged configuration...", hostname)
                post_state["metadata"]["config_export"] = save_config_exports(
                    fw, out_dir, file_prefix, "post", keep_secrets
                )
            post_path = device_file(out_dir, file_prefix, "_post_check.json")
            save_json(post_state, post_path)
            result.post_file = post_path

            pre_mode = pre_state.get("metadata", {}).get("routing_mode")
            post_mode = post_state["metadata"].get("routing_mode")
            if pre_mode != post_mode:
                logger.warning(
                    "[%s] Routing mode changed between pre (%s) and post (%s); "
                    "routing areas will not be comparable.",
                    hostname, pre_mode, post_mode,
                )

            comparison = compare_states(pre_state, post_state)
            if CONFIG_EXPORT_ENABLED:
                comparison["config_comparison"] = compare_configs(
                    out_dir, file_prefix, pre_state, post_state
                )
            comparison_path = device_file(out_dir, file_prefix, "_comparison.json")
            save_json(comparison, comparison_path)
            result.comparison_file = comparison_path

            summary = summarize_comparison(comparison)
            result.summary = summary
            result.success = True

            logger.info("[%s] ==== Comparison Summary (%s) ====", hostname, change_record)
            for k, v in summary.items():
                logger.info("[%s]   %s: %s", hostname, k, v)
            logger.info(
                "[%s] Full comparison detail saved to '%s'.", hostname, comparison_path
            )

    except FirewallUnreachableError as exc:
        result.phase = "unreachable"
        result.success = False
        result.error = str(exc)
        logger.error(
            "[%s] CONNECTION FAILED - %s. Skipping to the next firewall.", host, exc
        )
    except (ConnectionError, PermissionError, RuntimeError) as exc:
        result.phase = "failed"
        result.success = False
        result.error = str(exc)
        logger.error("[%s] Processing failed: %s", host, exc)
    except Exception as exc:  # noqa: BLE001 - last-resort safety net
        result.phase = "failed"
        result.success = False
        result.error = f"Unexpected error: {exc}"
        logger.error("[%s] Unexpected error: %s\n%s", host, exc, traceback.format_exc())

    return result


# --------------------------------------------------------------------------- #
# HTML report
# --------------------------------------------------------------------------- #
def generate_change_report(change_record: str, theme: str = "auto", directory: str = ".") -> Optional[str]:
    """Build <change_record>_report.html from every device's JSON files for
    this change record. Never raises - a reporting problem must not mask the
    upgrade check results or change the script's exit code."""
    try:
        import generate_html_report  # lives next to this script
    except ImportError as exc:
        logger.warning("HTML report skipped - generate_html_report.py not importable: %s", exc)
        return None

    report_path = os.path.join(directory, f"{change_record}_report.html")
    try:
        rc = generate_html_report.main(
            [change_record, "--dir", directory, "--theme", theme, "-o", report_path]
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("HTML report generation failed: %s", exc)
        return None

    if rc != 0:
        logger.warning("HTML report generated with warnings (rc=%s) - see messages above.", rc)
    logger.info("Combined HTML report for %s: %s", change_record, os.path.abspath(report_path))
    return report_path


# --------------------------------------------------------------------------- #
# CLI / main
# --------------------------------------------------------------------------- #
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="PAN-OS pre/post upgrade validation and comparison tool."
    )
    parser.add_argument(
        "--host",
        help="Single device hostname or IP address to process (overrides inventory file).",
    )
    parser.add_argument(
        "--inventory-file",
        help=f"Path to a CSV inventory file (default: ./{DEFAULT_CSV_NAME} if present).",
    )
    parser.add_argument(
        "--change-record",
        metavar="CR_NUMBER",
        help=(
            "Change record number used as the prefix for all output filenames "
            "(e.g. CHG0012345). If omitted the script will prompt interactively."
        ),
    )
    parser.add_argument(
        "--no-html-report",
        action="store_true",
        help="Do not build the combined HTML report after post-checks complete.",
    )
    parser.add_argument(
        "--report-theme",
        choices=("auto", "light", "dark"),
        default="auto",
        help="Default theme for the generated HTML report (default: auto).",
    )
    parser.add_argument(
        "--connect-retries",
        type=int,
        default=DEFAULT_CONNECT_RETRIES,
        metavar="N",
        help=(
            "Times to retry a firewall that does not respond before moving to the "
            f"next one (default: {DEFAULT_CONNECT_RETRIES}, i.e. "
            f"{DEFAULT_CONNECT_RETRIES + 1} attempts). Authentication errors are not retried."
        ),
    )
    parser.add_argument(
        "--retry-delay",
        type=float,
        default=DEFAULT_RETRY_DELAY_SECONDS,
        metavar="SECONDS",
        help=f"Seconds to wait between connection attempts (default: {DEFAULT_RETRY_DELAY_SECONDS}).",
    )
    parser.add_argument(
        "--output-dir",
        default=".",
        metavar="PATH",
        help=(
            "Base folder for output. Files are written to <PATH>/<change_record>/, "
            "which is created if needed (default: current folder)."
        ),
    )
    parser.add_argument(
        "--keep-secrets",
        action="store_true",
        help=(
            "Save the running-config backup UNMASKED so it can be imported for a "
            "restore. The file then contains password hashes and keys - store it "
            "securely. The merged config is always masked."
        ),
    )
    args = parser.parse_args()
    if args.connect_retries < 0:
        parser.error("--connect-retries must be 0 or greater.")
    if args.retry_delay < 0:
        parser.error("--retry-delay must be 0 or greater.")
    return args


def main() -> None:
    args = parse_args()

    # Collect the change record number first — it drives the output filenames
    # and determines which phase (pre vs. post) is executed for each device.
    change_record = collect_change_record(cli_value=args.change_record)

    # Create the change folder before anything else - if it can't be
    # created there is no point connecting to the firewalls.
    try:
        change_dir = prepare_change_dir(args.output_dir, change_record)
    except OSError as exc:
        logger.error(
            "Cannot create output folder '%s': %s",
            os.path.join(args.output_dir, change_record), exc,
        )
        sys.exit(1)
    logger.info("Output folder: %s", os.path.abspath(change_dir))

    inventory = resolve_inventory(args)
    creds = collect_credentials()

    logger.info(
        "Starting run | Change record: %s | Devices (%d): %s",
        change_record,
        len(inventory),
        inventory,
    )

    results: List[DeviceResult] = []
    for host in inventory:
        results.append(
            process_device(
                host,
                creds,
                change_record,
                connect_retries=args.connect_retries,
                retry_delay=args.retry_delay,
                out_dir=change_dir,
                legacy_dir=".",  # files were written to the working folder before
                keep_secrets=args.keep_secrets,
            )
        )

    logger.info("==================== RUN COMPLETE ====================")
    succeeded = [r for r in results if r.success]
    failed = [r for r in results if not r.success]
    logger.info(
        "Change record: %s | Succeeded: %d | Failed: %d",
        change_record,
        len(succeeded),
        len(failed),
    )

    for r in results:
        status = "OK" if r.success else "FAILED"
        logger.info(
            " - %s [%s] phase=%s%s",
            r.host,
            status,
            r.phase,
            f" error={r.error}" if r.error else "",
        )

    # Call out firewalls that never responded so they are not missed in the
    # rest of the output - they have no pre/post data for this run.
    unreachable = [r for r in results if r.phase == "unreachable"]
    if unreachable:
        logger.error(
            "CONNECTION ERRORS: %d firewall(s) did not respond after %d attempt(s) "
            "and were skipped:",
            len(unreachable),
            args.connect_retries + 1,
        )
        for r in unreachable:
            logger.error("   ! %s - %s", r.host, r.error)

    # Build the combined HTML report once every device is done, but only if
    # this run actually produced at least one *_comparison.json.
    new_comparisons = [r for r in results if r.success and r.phase == "post" and r.comparison_file]
    if new_comparisons and not args.no_html_report:
        generate_change_report(change_record, theme=args.report_theme, directory=change_dir)
    elif not new_comparisons:
        logger.info("No comparison files produced this run - HTML report not generated.")

    if failed:
        sys.exit(2)


if __name__ == "__main__":
    main()
