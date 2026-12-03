"""Orchestrates directory and blob secret scanning with bounded concurrency."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import threading
import time
from typing import Callable, Iterable, List, Optional, Tuple
import uuid

from secretguard.config.settings import SecretGuardSettings, get_settings
from secretguard.rules.base import RuleRegistry, get_default_registry
from .detector import SecretDetector
from .file_walker import discover_files
from .models import Finding, ScanResult, ScanStatus, ScanSummary, utc_now_iso

ProgressCallback = Callable[[int, int, str], None]


class SecretScanner:
    """High-level local-first secret scanner."""

    def __init__(
        self,
        settings: Optional[SecretGuardSettings] = None,
        registry: Optional[RuleRegistry] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.registry = registry or get_default_registry(
            disabled_rules=self.settings.disabled_rules
        )
        self.detector = SecretDetector(
            registry=self.registry,
            entropy_threshold=self.settings.entropy_threshold,
            min_entropy_length=self.settings.min_entropy_length,
        )

    def scan_target(
        self,
        target: Path,
        scan_id: Optional[str] = None,
        scan_mode: str = "directory",
        custom_exclusions: Iterable[str] = (),
        cancel_event: Optional[threading.Event] = None,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> ScanResult:
        """Scan a file or directory target and return a structured ScanResult."""
        start_time = time.monotonic()
        active_scan_id = scan_id or uuid.uuid4().hex[:16]
        resolved = target.expanduser().resolve()

        merged_exclusions = list(self.settings.custom_exclusions) + list(custom_exclusions)
        # Load project-local custom rules if present
        project_rules = (
            (resolved if resolved.is_dir() else resolved.parent)
            / ".secretguard-rules.yaml"
        )
        if project_rules.is_file() and not project_rules.is_symlink():
            self.registry.load_yaml_file(project_rules)

        discovered = discover_files(
            target=resolved,
            max_file_size_bytes=self.settings.max_file_size_bytes,
            custom_exclusions=merged_exclusions,
        )

        files = discovered.files
        total_files = len(files)
        all_findings: List[Finding] = []
        total_lines = 0
        scanned_files = 0
        errors = list(discovered.errors)
        cancelled = False

        if total_files > 0:
            max_workers = min(self.settings.max_workers, max(1, total_files))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_map = {}
                for fpath in files:
                    if cancel_event and cancel_event.is_set():
                        cancelled = True
                        break
                    try:
                        rel = fpath.relative_to(discovered.root).as_posix()
                    except ValueError:
                        rel = fpath.name
                    future = pool.submit(
                        self.detector.scan_file,
                        fpath,
                        rel,
                        active_scan_id,
                    )
                    future_map[future] = rel

                for future in as_completed(future_map):
                    if cancel_event and cancel_event.is_set():
                        cancelled = True
                        for pending in future_map:
                            pending.cancel()
                        break
                    rel = future_map[future]
                    try:
                        file_findings, line_count = future.result()
                        all_findings.extend(file_findings)
                        total_lines += line_count
                        scanned_files += 1
                    except Exception as exc:  # pragma: no cover - defensive
                        errors.append(f"{rel}: {exc}")

                    if progress_cb:
                        progress_cb(scanned_files, total_files, rel)

        if cancel_event and cancel_event.is_set():
            cancelled = True

        duration_ms = int((time.monotonic() - start_time) * 1000)
        summary = build_summary(
            findings=all_findings,
            total_discovered=total_files + discovered.skipped_count,
            total_scanned=scanned_files,
            total_skipped=discovered.skipped_count,
            total_lines=total_lines,
            duration_ms=duration_ms,
        )

        return ScanResult(
            scan_id=active_scan_id,
            target_path=str(resolved),
            scan_mode=scan_mode,
            status=ScanStatus.CANCELLED if cancelled else ScanStatus.COMPLETED,
            completed_at=utc_now_iso(),
            ai_enabled=self.settings.ai_enabled,
            summary=summary,
            findings=all_findings,
            errors=errors,
        )

    def scan_text_blobs(
        self,
        blobs: List[Tuple[str, str]],
        target_path: str,
        scan_id: Optional[str] = None,
        scan_mode: str = "blobs",
        cancel_event: Optional[threading.Event] = None,
    ) -> ScanResult:
        """Scan in-memory (relative_path, text) blobs (used for Git staged/history)."""
        start_time = time.monotonic()
        active_scan_id = scan_id or uuid.uuid4().hex[:16]
        all_findings: List[Finding] = []
        total_lines = 0
        scanned = 0
        cancelled = False

        for rel_path, content in blobs:
            if cancel_event and cancel_event.is_set():
                cancelled = True
                break
            if "\x00" in content[:8192]:
                continue
            file_findings, line_count = self.detector.scan_text(
                text=content,
                file_path=rel_path,
                scan_id=active_scan_id,
            )
            all_findings.extend(file_findings)
            total_lines += line_count
            scanned += 1

        duration_ms = int((time.monotonic() - start_time) * 1000)
        summary = build_summary(
            findings=all_findings,
            total_discovered=len(blobs),
            total_scanned=scanned,
            total_skipped=max(0, len(blobs) - scanned),
            total_lines=total_lines,
            duration_ms=duration_ms,
        )

        return ScanResult(
            scan_id=active_scan_id,
            target_path=target_path,
            scan_mode=scan_mode,
            status=ScanStatus.CANCELLED if cancelled else ScanStatus.COMPLETED,
            completed_at=utc_now_iso(),
            ai_enabled=self.settings.ai_enabled,
            summary=summary,
            findings=all_findings,
        )


def build_summary(
    findings: List[Finding],
    total_discovered: int,
    total_scanned: int,
    total_skipped: int,
    total_lines: int,
    duration_ms: int,
) -> ScanSummary:
    """Compute aggregated severity, confidence, and category counts."""
    summary = ScanSummary(
        total_files_discovered=total_discovered,
        total_files_scanned=total_scanned,
        total_files_skipped=total_skipped,
        total_lines_scanned=total_lines,
        total_findings=len(findings),
        suppressed_findings=sum(1 for f in findings if f.is_suppressed),
        duration_ms=duration_ms,
    )
    for finding in findings:
        sev = finding.severity.value
        conf = finding.confidence.value
        cat = finding.category
        summary.by_severity[sev] = summary.by_severity.get(sev, 0) + 1
        summary.by_confidence[conf] = summary.by_confidence.get(conf, 0) + 1
        summary.by_category[cat] = summary.by_category.get(cat, 0) + 1
    return summary
