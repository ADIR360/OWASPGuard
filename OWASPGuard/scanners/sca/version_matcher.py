"""
Semantic versioning parser and matcher for accurate CVE version matching.

Three-tier matching strategy:
  1. packaging.specifiers.SpecifierSet  — PEP-440, most accurate for PyPI/npm
  2. Custom VersionRange parser         — handles ^, ~, *, Maven intervals
  3. Substring fallback                 — last resort for non-semver ecosystems
"""
import re
from typing import Tuple, Optional, List, Union
from functools import total_ordering

# ── Industry-standard library (preferred) ────────────────────────────────────
try:
    from packaging.version import Version as _PkgVersion, InvalidVersion as _InvalidVersion
    from packaging.specifiers import SpecifierSet as _SpecifierSet, InvalidSpecifier
    _PACKAGING_AVAILABLE = True
except ImportError:
    _PACKAGING_AVAILABLE = False


# ─────────────────────────────────────────────────────────────────────────────
# Custom Version   (used when `packaging` is not installed)
# ─────────────────────────────────────────────────────────────────────────────
@total_ordering
class Version:
    """Semantic version: major.minor.patch[-prerelease][+build]"""

    def __init__(self, version_str: str):
        self.original = version_str
        self.major, self.minor, self.patch, self.prerelease, self.build = \
            self._parse(version_str)

    def _parse(self, v: str) -> Tuple[int, int, int, str, str]:
        v = v.lstrip('vV')
        build = ''
        prerelease = ''
        if '+' in v:
            v, build = v.split('+', 1)
        if '-' in v:
            v, prerelease = v.split('-', 1)
        parts = v.split('.')
        major = int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0
        minor = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        patch = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        return major, minor, patch, prerelease, build

    def __eq__(self, other):
        if not isinstance(other, Version):
            return False
        return (self.major, self.minor, self.patch, self.prerelease) == \
               (other.major, other.minor, other.patch, other.prerelease)

    def __lt__(self, other):
        if not isinstance(other, Version):
            return NotImplemented
        if (self.major, self.minor, self.patch) != (other.major, other.minor, other.patch):
            return (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)
        if not self.prerelease and other.prerelease:
            return False
        if self.prerelease and not other.prerelease:
            return True
        return self.prerelease < other.prerelease

    def __str__(self):
        return self.original

    def __repr__(self):
        return f"Version('{self.original}')"


# ─────────────────────────────────────────────────────────────────────────────
# Custom VersionRange   (fallback parser)
# ─────────────────────────────────────────────────────────────────────────────
class VersionRange:
    """Parses and evaluates version range specifications.

    Supports:
        >=1.2.3,<2.0.0       PEP-440 / pip style (comma or space separated)
        ^1.2.3               caret — npm compatible-with
        ~1.2.3               tilde — approximately equal
        1.2.*                wildcard
        ==1.2.3              exact
        [1.0.0,2.0.0)        Maven closed/open interval
        (1.0.0,2.0.0]        Maven open/closed interval
    """

    def __init__(self, range_str: str):
        self.range_str = range_str.strip()
        self.constraints = self._parse_constraints()

    def _parse_constraints(self):
        constraints = []
        r = self.range_str

        # Maven interval notation: [1.0,2.0) or (1.0,2.0]
        maven = re.match(r'^([\[\(])\s*([^,]*)\s*,\s*([^,]*)\s*([\]\)])$', r)
        if maven:
            lo_incl, lo, hi, hi_incl = maven.groups()
            if lo.strip():
                op = '>=' if lo_incl == '[' else '>'
                try:
                    constraints.append((op, Version(lo.strip())))
                except Exception:
                    pass
            if hi.strip():
                op = '<=' if hi_incl == ']' else '<'
                try:
                    constraints.append((op, Version(hi.strip())))
                except Exception:
                    pass
            return constraints

        for part in re.split(r'[,\s]+', r):
            part = part.strip()
            if not part:
                continue
            if part.startswith('^'):
                try:
                    v = Version(part[1:])
                    constraints.append(('>=', v))
                    constraints.append(('<', Version(f"{v.major + 1}.0.0")))
                except Exception:
                    pass
            elif part.startswith('~'):
                try:
                    v = Version(part[1:])
                    constraints.append(('>=', v))
                    constraints.append(('<', Version(f"{v.major}.{v.minor + 1}.0")))
                except Exception:
                    pass
            elif '*' in part:
                base = part.replace('.*', '').replace('*', '')
                try:
                    v = Version(base + '.0.0')
                    constraints.append(('>=', v))
                    if base.count('.') == 0:
                        constraints.append(('<', Version(f"{v.major + 1}.0.0")))
                    elif base.count('.') == 1:
                        constraints.append(('<', Version(f"{v.major}.{v.minor + 1}.0")))
                except Exception:
                    pass
            else:
                m = re.match(r'([><=!]+)(.+)', part)
                if m:
                    op, ver = m.groups()
                    try:
                        constraints.append((op, Version(ver)))
                    except Exception:
                        pass
                else:
                    try:
                        constraints.append(('==', Version(part)))
                    except Exception:
                        pass
        return constraints

    def contains(self, version: Version) -> bool:
        for op, cv in self.constraints:
            if op == '==' and version != cv:
                return False
            elif op == '!=' and version == cv:
                return False
            elif op == '>' and not (version > cv):
                return False
            elif op == '>=' and not (version >= cv):
                return False
            elif op == '<' and not (version < cv):
                return False
            elif op == '<=' and not (version <= cv):
                return False
        return True


# ─────────────────────────────────────────────────────────────────────────────
# OSV range dict → constraint string
# ─────────────────────────────────────────────────────────────────────────────
def _osv_range_to_str(osv_range: dict) -> Optional[str]:
    """Convert an OSV range dict to a PEP-440-compatible constraint string.

    OSV format example:
        {"type": "SEMVER", "events": [{"introduced": "1.0"}, {"fixed": "1.5.3"}]}
    """
    events = osv_range.get("events", [])
    parts = []
    for ev in events:
        if "introduced" in ev and ev["introduced"] not in ("0", ""):
            parts.append(f">={ev['introduced']}")
        if "fixed" in ev:
            parts.append(f"<{ev['fixed']}")
        if "last_affected" in ev:
            parts.append(f"<={ev['last_affected']}")
        if "limit" in ev:
            parts.append(f"<{ev['limit']}")
    return ",".join(parts) if parts else None


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────
def is_version_affected(
    installed_version: str,
    affected_range: Union[str, dict, list],
) -> bool:
    """Check whether *installed_version* falls inside *affected_range*.

    Args:
        installed_version: e.g. "1.2.3"
        affected_range:
            str  — ">=1.0,<1.5.3"  |  "^1.2.0"  |  "[1.0,2.0)"
            dict — OSV range object  {"type": ..., "events": [...]}
            list — list of any of the above (OR logic: any match → True)

    Returns:
        True if the installed version is affected (i.e. vulnerable).
    """
    if not installed_version or installed_version in ("latest", "unknown", ""):
        return False

    # List: OR — affected if any range matches
    if isinstance(affected_range, list):
        return any(is_version_affected(installed_version, r) for r in affected_range)

    # OSV dict range → convert to string first
    if isinstance(affected_range, dict):
        range_str = _osv_range_to_str(affected_range)
        if not range_str:
            return False
        affected_range = range_str

    range_str = str(affected_range).strip()
    if not range_str:
        return False

    # ── Tier 1: packaging.specifiers (PEP-440, covers PyPI, npm semver) ──────
    if _PACKAGING_AVAILABLE:
        try:
            v = _PkgVersion(installed_version)
            spec = _SpecifierSet(range_str, prereleases=True)
            return v in spec
        except Exception:
            pass  # fall through

    # ── Tier 2: Custom VersionRange (^, ~, *, Maven intervals) ───────────────
    try:
        v = Version(installed_version)
        vr = VersionRange(range_str)
        return vr.contains(v)
    except Exception:
        pass

    # ── Tier 3: Substring last-resort ────────────────────────────────────────
    return installed_version in range_str or range_str in installed_version


def is_version_fixed(installed_version: str, fixed_version: str) -> bool:
    """Return True if installed_version >= fixed_version (i.e. the patch is applied)."""
    if not fixed_version or fixed_version in ("latest", "unknown", ""):
        return False
    if _PACKAGING_AVAILABLE:
        try:
            return _PkgVersion(installed_version) >= _PkgVersion(fixed_version)
        except Exception:
            pass
    try:
        return Version(installed_version) >= Version(fixed_version)
    except Exception:
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Self-tests
# ─────────────────────────────────────────────────────────────────────────────
def test_version_comparison():
    assert Version("1.2.3") < Version("1.2.4")
    assert Version("1.2.3") < Version("1.3.0")
    assert Version("2.0.0") > Version("1.9.9")
    assert Version("1.0.0-alpha") < Version("1.0.0")
    assert Version("1.0.0") == Version("1.0.0")
    print("✅ Version comparison tests passed")


def test_version_ranges():
    # Standard ranges
    assert is_version_affected("1.2.3", ">=1.0.0,<2.0.0") is True
    assert is_version_affected("2.0.0", ">=1.0.0,<2.0.0") is False
    # Caret / tilde
    assert is_version_affected("1.5.0", "^1.2.0") is True
    assert is_version_affected("2.0.0", "^1.2.0") is False
    assert is_version_affected("1.2.5", "~1.2.3") is True
    assert is_version_affected("1.3.0", "~1.2.3") is False
    # Maven intervals
    assert is_version_affected("1.5.0", "[1.0.0,2.0.0)") is True
    assert is_version_affected("2.0.0", "[1.0.0,2.0.0)") is False
    # OSV dict
    osv = {"type": "SEMVER", "events": [{"introduced": "1.0"}, {"fixed": "1.5.3"}]}
    assert is_version_affected("1.5.2", osv) is True
    assert is_version_affected("1.5.3", osv) is False
    # List of ranges
    assert is_version_affected("1.2.0", [">=1.0,<1.3", ">=2.0,<2.5"]) is True
    assert is_version_affected("1.5.0", [">=1.0,<1.3", ">=2.0,<2.5"]) is False
    # Fixed version
    assert is_version_fixed("2.0.0", "1.9.0") is True
    assert is_version_fixed("1.8.0", "1.9.0") is False
    print("✅ Version range tests passed")


if __name__ == '__main__':
    test_version_comparison()
    test_version_ranges()
    print("\n✅ All version matching tests passed!")
