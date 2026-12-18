#!/usr/bin/env python3
"""
config_diff.py

PAN-OS configuration masking, flattening and comparison used by
``pre_post_checks_html.py``. Standard library only, so it can be tested and
reused without pan-os-python.

Comparison model
----------------
A config is flattened into ``{path: value}`` where ``path`` is an XPath-like
string built from the XML tree:

    /config/devices/entry[@name='localhost.localdomain']/network/interface
        /ethernet/entry[@name='ethernet1/1']/layer3/mtu            -> "1500"

* ``<entry name="...">`` elements are keyed by name, and ``<member>``-style
  repeated leaves are keyed by their text, so REORDERING entries or members is
  not reported as a change. (Rule order is reported separately, see below.)
* Attributes other than ``name`` become ``.../@attr`` paths.
* Paths matching any regex in the ignore list are dropped before comparing.

Security rule order matters on a firewall even though it is not a value
change, so the order of ``<entry>`` names under every ``rules`` element is
recorded as an extra ``.../rules/@order`` path.
"""

from __future__ import annotations

import difflib
import hashlib
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Optional, Pattern, Sequence, Tuple

# --------------------------------------------------------------------------- #
# Defaults
# --------------------------------------------------------------------------- #
# Element names whose text is a secret (password hashes, encrypted keys/PSKs,
# shared secrets). Their text is replaced by MASK_PREFIX + a short SHA-256 of
# the original value, so a changed secret is still detected without the value
# being written to disk.
DEFAULT_SECRET_TAGS: Tuple[str, ...] = (
    "phash",
    "password",
    "passphrase",
    "private-key",
    "pre-shared-key",
    "key",
    "secret",
    "shared-secret",
    "authpwd",
    "privpwd",
    "community",
    "bind-password",
    "auth-password",
)

MASK_PREFIX = "***MASKED***"

# Regexes (re.search) matched against flattened paths. Matching paths are not
# compared. The defaults cover differences a PAN-OS upgrade makes on its own.
DEFAULT_IGNORE_PATTERNS: Tuple[str, ...] = (
    r"^/config/@(version|detail-version|urldb)$",  # schema / content version stamps
    r"/@(admin|dirtyId|time|uuid-time)$",           # change-tracking attributes
)

# Elements whose <entry> children are an ordered list (first match wins).
ORDERED_CONTAINERS: Tuple[str, ...] = ("rules",)


# --------------------------------------------------------------------------- #
# Parsing / serialising
# --------------------------------------------------------------------------- #
def parse_config(xml_text: str) -> ET.Element:
    """Parse config XML and return the ``<config>`` element.

    Accepts a bare ``<config>`` document (running-config export) or an API
    response that wraps it (``<response><result><config>``).
    """
    root = ET.fromstring(xml_text)
    if root.tag == "config":
        return root
    found = root.find("./result/config")
    if found is None:
        found = root.find(".//config")
    if found is None:
        raise ValueError(f"No <config> element found (root element is <{root.tag}>).")
    return found


def to_pretty_xml(element: ET.Element) -> str:
    """Serialise *element* with indentation (ET.indent needs Python 3.9+)."""
    clone = ET.fromstring(ET.tostring(element, encoding="unicode"))
    if hasattr(ET, "indent"):
        ET.indent(clone, space="  ")
    return ET.tostring(clone, encoding="unicode") + "\n"


# --------------------------------------------------------------------------- #
# Secret masking
# --------------------------------------------------------------------------- #
def mask_value(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"{MASK_PREFIX} sha256:{digest}"


def mask_secrets(element: ET.Element, secret_tags: Iterable[str] = DEFAULT_SECRET_TAGS) -> int:
    """Mask secret values IN PLACE. Returns the number of values masked.

    Only leaf text is masked; an element that has children (e.g. a
    ``<pre-shared-key>`` wrapper around ``<key>``) is left as structure.
    Already-masked values are not masked twice.
    """
    tags = {t.lower() for t in secret_tags}
    count = 0
    for node in element.iter():
        if not isinstance(node.tag, str) or node.tag.lower() not in tags:
            continue
        if len(node):
            continue
        text = (node.text or "").strip()
        if text and not text.startswith(MASK_PREFIX):
            node.text = mask_value(text)
            count += 1
    return count


# --------------------------------------------------------------------------- #
# Flattening
# --------------------------------------------------------------------------- #
def _quote(value: str) -> str:
    """Quote a predicate value for an XPath-like segment."""
    if "'" not in value:
        return f"'{value}'"
    if '"' not in value:
        return f'"{value}"'
    return "concat('" + value.replace("'", "', \"'\", '") + "')"


def flatten_config(element: ET.Element) -> Dict[str, str]:
    """Flatten a ``<config>`` element into ``{path: value}``."""
    flat: Dict[str, str] = {}
    _flatten(element, f"/{element.tag}", flat)
    return flat


def _flatten(node: ET.Element, path: str, flat: Dict[str, str]) -> None:
    for attr, val in sorted(node.attrib.items()):
        if attr != "name" or node.tag != "entry":
            flat[f"{path}/@{attr}"] = val

    children = [c for c in node if isinstance(c.tag, str)]  # skip comments / PIs
    if not children:
        flat[path] = (node.text or "").strip()
        return

    # How many siblings share each tag - only repeated tags need a key.
    tag_counts: Dict[str, int] = {}
    for child in children:
        tag_counts[child.tag] = tag_counts.get(child.tag, 0) + 1

    if node.tag in ORDERED_CONTAINERS:
        names: List[str] = []
        for c in children:
            name = c.get("name") if c.tag == "entry" else None
            if name is not None:
                names.append(name)
        if names:
            flat[f"{path}/@order"] = ", ".join(names)

    index: Dict[str, int] = {}
    for child in children:
        tag = child.tag
        if tag == "entry" and child.get("name") is not None:
            segment = f"entry[@name={_quote(child.get('name', ''))}]"
        elif tag_counts[tag] > 1 and not len(child):
            # Repeated leaves (<member>a</member><member>b</member>) form a set.
            segment = f"{tag}[.={_quote((child.text or '').strip())}]"
        elif tag_counts[tag] > 1:
            index[tag] = index.get(tag, 0) + 1
            segment = f"{tag}[{index[tag]}]"
        else:
            segment = tag
        _flatten(child, f"{path}/{segment}", flat)


# --------------------------------------------------------------------------- #
# Comparison
# --------------------------------------------------------------------------- #
def compile_ignore(patterns: Iterable[str]) -> List[Pattern[str]]:
    return [re.compile(p) for p in patterns if p]


def _ignored(path: str, ignore: Sequence[Pattern[str]]) -> bool:
    return any(p.search(path) for p in ignore)


def diff_config(
    pre: Dict[str, str],
    post: Dict[str, str],
    ignore_patterns: Iterable[str] = DEFAULT_IGNORE_PATTERNS,
) -> Dict[str, Any]:
    """Compare two flattened configs.

    Returns ``added`` / ``removed`` ({path: value}), ``changed``
    ({path: {"pre": v, "post": v}}), ``counts`` and ``ignored_count``.
    """
    ignore = compile_ignore(ignore_patterns)
    ignored = {p for p in set(pre) | set(post) if _ignored(p, ignore)}
    pre_k = {k: v for k, v in pre.items() if k not in ignored}
    post_k = {k: v for k, v in post.items() if k not in ignored}

    added = {k: post_k[k] for k in sorted(post_k.keys() - pre_k.keys())}
    removed = {k: pre_k[k] for k in sorted(pre_k.keys() - post_k.keys())}
    changed = {
        k: {"pre": pre_k[k], "post": post_k[k]}
        for k in sorted(pre_k.keys() & post_k.keys())
        if pre_k[k] != post_k[k]
    }
    return {
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
        "ignored_count": len(ignored),
        "ignore_patterns": list(ignore_patterns),
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def unified_text_diff(
    pre: Dict[str, str],
    post: Dict[str, str],
    ignore_patterns: Iterable[str] = DEFAULT_IGNORE_PATTERNS,
    pre_label: str = "pre",
    post_label: str = "post",
) -> str:
    """``git diff``-style text of the flattened configs, one ``path = value``
    line per setting, sorted by path so ordering never causes noise."""
    ignore = compile_ignore(ignore_patterns)

    def lines(flat: Dict[str, str]) -> List[str]:
        return [f"{k} = {v}\n" for k, v in sorted(flat.items()) if not _ignored(k, ignore)]

    return "".join(
        difflib.unified_diff(lines(pre), lines(post), fromfile=pre_label, tofile=post_label, n=0)
    )


def compare_config_texts(
    pre_xml: str,
    post_xml: str,
    ignore_patterns: Iterable[str] = DEFAULT_IGNORE_PATTERNS,
    pre_label: str = "pre",
    post_label: str = "post",
) -> Tuple[Dict[str, Any], str]:
    """Parse, flatten and compare two config documents.

    Returns ``(structural_diff, unified_text_diff)``.
    """
    pre_flat = flatten_config(parse_config(pre_xml))
    post_flat = flatten_config(parse_config(post_xml))
    patterns = list(ignore_patterns)
    return (
        diff_config(pre_flat, post_flat, patterns),
        unified_text_diff(pre_flat, post_flat, patterns, pre_label, post_label),
    )


def prepare_config_for_save(
    xml_text: str,
    mask: bool = True,
    secret_tags: Iterable[str] = DEFAULT_SECRET_TAGS,
) -> Tuple[str, int]:
    """Return ``(xml_to_write, masked_count)`` for an exported config.

    With ``mask=False`` the original text is returned unchanged (an exact
    backup that can be imported). Otherwise the ``<config>`` element is
    extracted, secrets are masked, and the result is pretty-printed.
    """
    if not mask:
        return xml_text, 0
    element = parse_config(xml_text)
    count = mask_secrets(element, secret_tags)
    return to_pretty_xml(element), count


__all__ = [
    "DEFAULT_IGNORE_PATTERNS",
    "DEFAULT_SECRET_TAGS",
    "MASK_PREFIX",
    "compare_config_texts",
    "diff_config",
    "flatten_config",
    "mask_secrets",
    "parse_config",
    "prepare_config_for_save",
    "to_pretty_xml",
    "unified_text_diff",
]
