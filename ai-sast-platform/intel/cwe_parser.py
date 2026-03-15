"""
CWE (Common Weakness Enumeration) XML parser.

Downloads and parses the MITRE CWE catalog XML, then maintains
a local JSON mapping of CWE-ID → {name, description, owasp_category}.

This mapping is used by the normalizer to enrich findings.
"""
import json
import io
import logging
import os
import re
import zipfile
from pathlib import Path
from typing import Optional

import requests

log = logging.getLogger(__name__)

CWE_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
MAPPING_PATH = Path(__file__).parent / "cwe_mapping.json"

# Coarse CWE top-level → OWASP A-category mapping
_CWE_OWASP = {
    **{f"CWE-{n}": "A03" for n in [20, 77, 78, 79, 80, 89, 90, 91, 93, 94, 95, 96, 116]},
    **{f"CWE-{n}": "A02" for n in [259, 295, 296, 311, 312, 319, 320, 321, 322, 323, 325,
                                     326, 327, 328, 329, 330, 331, 335, 338, 347, 590, 798]},
    **{f"CWE-{n}": "A01" for n in [22, 23, 35, 59, 200, 201, 203, 209, 352, 425, 601, 639, 732]},
    **{f"CWE-{n}": "A07" for n in [255, 256, 287, 288, 306, 307, 308, 521, 522, 523, 620]},
    **{f"CWE-{n}": "A08" for n in [434, 494, 502, 565, 915, 917]},
    **{f"CWE-{n}": "A04" for n in [400, 401, 404, 770, 787, 119, 120, 121, 122, 415, 416]},
    **{f"CWE-{n}": "A05" for n in [16, 614, 732, 1004, 1021]},
    **{f"CWE-{n}": "A06" for n in [1035, 1104]},
    **{f"CWE-{n}": "A09" for n in [117, 223, 532, 778]},
    **{f"CWE-{n}": "A10" for n in [918]},
}


class CWEParser:
    """Downloads the MITRE CWE XML and builds/maintains a local JSON mapping."""

    def update_mapping(self) -> dict:
        """
        Download the latest CWE catalog, parse it, and save cwe_mapping.json.
        Returns the mapping dict.
        """
        log.info("[CWE] Downloading CWE catalog from MITRE...")
        try:
            resp = requests.get(CWE_ZIP_URL, timeout=60)
            resp.raise_for_status()
        except requests.RequestException as exc:
            log.error("[CWE] Download failed: %s", exc)
            return self.load_mapping()

        # Unzip in memory
        try:
            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                xml_name = [n for n in zf.namelist() if n.endswith(".xml")][0]
                xml_content = zf.read(xml_name).decode("utf-8")
        except Exception as exc:
            log.error("[CWE] Failed to unzip: %s", exc)
            return self.load_mapping()

        mapping = self._parse_xml(xml_content)
        MAPPING_PATH.write_text(json.dumps(mapping, indent=2))
        log.info("[CWE] Mapping updated: %d entries", len(mapping))
        return mapping

    def load_mapping(self) -> dict:
        """Load existing mapping from disk, or return empty dict."""
        if MAPPING_PATH.exists():
            try:
                return json.loads(MAPPING_PATH.read_text())
            except json.JSONDecodeError:
                pass
        return {}

    def lookup(self, cwe_id: str) -> dict:
        """Look up a CWE entry. Returns {name, description, owasp_category}."""
        mapping = self.load_mapping()
        entry = mapping.get(cwe_id, {})
        entry.setdefault("owasp_category", _CWE_OWASP.get(cwe_id, ""))
        return entry

    # ------------------------------------------------------------------
    # Internal XML parser (regex-based, no lxml dependency)
    # ------------------------------------------------------------------

    def _parse_xml(self, xml: str) -> dict:
        """Extract CWE ID → {name, description, owasp_category} from XML."""
        mapping = {}
        # Match <Weakness ID="..." Name="...">
        for m in re.finditer(
            r'<Weakness\s+ID="(\d+)"\s+Name="([^"]+)".*?</Weakness>',
            xml, re.DOTALL
        ):
            cwe_num = m.group(1)
            name    = m.group(2)
            block   = m.group(0)

            # Short description from <Description>...</Description>
            desc_m  = re.search(r"<Description>(.*?)</Description>", block, re.DOTALL)
            desc    = re.sub(r"<[^>]+>", " ", desc_m.group(1)).strip() if desc_m else ""

            key = f"CWE-{cwe_num}"
            mapping[key] = {
                "name":           name,
                "description":    desc[:300],
                "owasp_category": _CWE_OWASP.get(key, ""),
            }

        return mapping
