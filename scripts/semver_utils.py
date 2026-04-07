"""
semver_utils.py

Utilities for sorting and comparing npm-style semantic version strings.

npm semver rules relevant here:
- Versions follow major.minor.patch format
- Pre-release versions use a hyphen: 1.13.0-1, 1.13.0-alpha.1
- Pre-release versions are LESS than their release: 1.13.0-1 < 1.13.0
- Non-parseable versions are sorted to the bottom
"""

import re


def parse_version(v):
    """
    Parse an npm version string into a sortable tuple.

    Returns (major, minor, patch, is_prerelease, prerelease_str)
    where is_prerelease is 0 for stable releases and -1 for pre-releases
    (so that pre-releases sort below their corresponding release).
    """
    v = v.strip().lstrip("v")
    match = re.match(r'^(\d+)\.(\d+)\.(\d+)(?:-(.+))?$', v)
    if match:
        major, minor, patch, pre = match.groups()
        is_pre = -1 if pre is not None else 0
        return (int(major), int(minor), int(patch), is_pre, pre or "")
    # Non-standard version — sort to bottom
    return (-1, -1, -1, -1, v)


def sort_versions(versions):
    """Return a list of version strings sorted in ascending semver order."""
    return sorted(versions, key=parse_version)


def last_version_before(versions, fixed_version):
    """
    Given a list of version strings and a fixed version, return the
    last version that is strictly less than fixed_version in semver order.

    This is the last vulnerable version before the fix was released.
    """
    fixed_parsed = parse_version(fixed_version)
    candidates = [v for v in versions if parse_version(v) < fixed_parsed]
    if not candidates:
        return None
    return max(candidates, key=parse_version)


def highest_fixed_version(fixed_versions):
    """
    Given a list of fixed version strings (from multiple affected ranges),
    return the highest one. Used to identify the most recent branch where
    a fix was released — typically where most active dependents will be.
    """
    if not fixed_versions:
        return None
    return max(fixed_versions, key=parse_version)


# ---------------------------------------------------------------------------
# npm semver constraint satisfaction
# ---------------------------------------------------------------------------

def satisfies_constraint(version_str, constraint_str):
    """
    Check if an npm version string satisfies an npm semver constraint string.

    Handles the most common npm constraint patterns:
      ^x.y.z   — caret range (npm-specific 0.x rules)
      ~x.y.z   — tilde range
      >=, >, <=, <  — comparison operators
      x.y.z    — exact version
      *        — any version
      A B      — compound (space-separated, all must hold)
      A || B   — OR (any part may hold)
      x.y.x / 1.x — X-ranges
      x - y    — hyphen range

    Returns False for unrecognized patterns (conservative: unrecognized
    constraints are treated as non-matching rather than universally matching,
    so affected packages would appear unexposed).
    """
    v = parse_version(version_str)
    if v[0] == -1:
        return False

    c = constraint_str.strip()

    # Empty / wildcard
    if not c or c in ("*", "x", "X", "latest"):
        return True

    # OR: try each alternative
    if "||" in c:
        return any(satisfies_constraint(version_str, part.strip())
                   for part in c.split("||"))

    # Hyphen range: "1.2.3 - 2.0.0"
    hyphen = re.match(r"^(.+?)\s+-\s+(.+)$", c)
    if hyphen:
        lo = parse_version(_pad(hyphen.group(1).strip()))
        hi = parse_version(_pad(hyphen.group(2).strip()))
        if lo[0] == -1 or hi[0] == -1:
            return False
        return lo[:3] <= v[:3] <= hi[:3]

    # Compound: ">=1.2.3 <2.0.0" (space-separated, no ||)
    parts = c.split()
    if len(parts) > 1:
        return all(satisfies_constraint(version_str, p) for p in parts)

    # Caret (^)
    if c.startswith("^"):
        return _satisfies_caret(v, c[1:])

    # Tilde (~)
    if c.startswith("~"):
        return _satisfies_tilde(v, c[1:])

    # Comparison operators
    if c.startswith(">="):
        base = parse_version(_pad(c[2:].strip()))
        return base[0] != -1 and v[:3] >= base[:3]
    if c.startswith(">"):
        base = parse_version(_pad(c[1:].strip()))
        return base[0] != -1 and v[:3] > base[:3]
    if c.startswith("<="):
        base = parse_version(_pad(c[2:].strip()))
        return base[0] != -1 and v[:3] <= base[:3]
    if c.startswith("<"):
        base = parse_version(_pad(c[1:].strip()))
        return base[0] != -1 and v[:3] < base[:3]

    # X-range: "1.x", "1.2.x", "1.*", "1.2.*"
    xr = re.match(r"^(\d+)(?:\.([\dx*X]+))?(?:\.([\dx*X]+))?$", c)
    if xr:
        maj = int(xr.group(1))
        min_str = xr.group(2)
        pat_str = xr.group(3)
        if min_str is None or min_str.lower() in ("x", "*"):
            return v[:3] >= (maj, 0, 0) and v[:3] < (maj + 1, 0, 0)
        if min_str.isdigit():
            minor = int(min_str)
            if pat_str is None or pat_str.lower() in ("x", "*"):
                return v[:3] >= (maj, minor, 0) and v[:3] < (maj, minor + 1, 0)
            if pat_str.isdigit():
                return v[:3] == (maj, minor, int(pat_str))

    # Exact version (e.g. "1.2.3" or "=1.2.3")
    raw = c.lstrip("=").strip()
    base = parse_version(_pad(raw))
    if base[0] != -1:
        return v[:3] == base[:3]

    return False  # unrecognized


def _pad(v):
    """Pad a partial version string to major.minor.patch (e.g. '1.2' → '1.2.0')."""
    parts = v.strip().lstrip("v").split(".")
    while len(parts) < 3:
        parts.append("0")
    return ".".join(parts[:3])


def _satisfies_caret(v, base_str):
    """
    npm ^ semantics:
      ^0.0.z  → exact patch match
      ^0.y.z  → >=0.y.z <0.(y+1).0
      ^x.y.z  → >=x.y.z <(x+1).0.0  (x > 0)
    """
    base = parse_version(_pad(base_str))
    if base[0] == -1:
        return False
    maj, minor, patch = base[:3]
    if maj == 0 and minor == 0:
        return v[:3] == (0, 0, patch)
    if maj == 0:
        return (0, minor, patch) <= v[:3] < (0, minor + 1, 0)
    return (maj, minor, patch) <= v[:3] < (maj + 1, 0, 0)


def _satisfies_tilde(v, base_str):
    """
    npm ~ semantics: >=x.y.z <x.(y+1).0
    """
    base = parse_version(_pad(base_str))
    if base[0] == -1:
        return False
    maj, minor, patch = base[:3]
    return (maj, minor, patch) <= v[:3] < (maj, minor + 1, 0)
