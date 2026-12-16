"""
Shared scan service - used by CLI, GUI, and API.
Single entry point for OWASPGuard scanning logic.
"""
from pathlib import Path
from typing import List, Dict, Any, Optional

from core.orchestrator import SCAN_COMPONENTS, ScanOrchestrator


def run_scan(
    project_path: str,
    languages: List[str] = None,
    max_workers: int = 4,
    use_online_cve: bool = True,
    components: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Run a full or selected OWASPGuard scan through the shared orchestrator.

    Args:
        project_path: Path to the project to scan (filesystem path)
        languages: Languages to scan, e.g. ['python', 'javascript']
        max_workers: Worker thread count
        use_online_cve: Whether to use online CVE sources
        components: Optional scanner components to run; None runs the full scan

    Returns:
        dict with keys: findings, stats, categorized
    """
    languages = languages or ['python', 'javascript']
    if components is not None:
        requested = set(components)
        if not requested:
            raise ValueError("At least one scan component must be selected")
        unsupported = requested.difference(SCAN_COMPONENTS)
        if unsupported:
            raise ValueError(f"Unsupported scan components: {', '.join(sorted(unsupported))}")
        components = [component for component in SCAN_COMPONENTS if component in requested]

    orchestrator = ScanOrchestrator(
        project_path=project_path,
        languages=languages,
        max_workers=max_workers,
        use_online_cve=use_online_cve,
        components=set(components) if components is not None else None,
    )
    if components is not None:
        return orchestrator.scan_components(components)
    return orchestrator.scan()
