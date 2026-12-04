"""Strix scan runner integration for the Cairn dispatcher."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import threading
from pathlib import Path
from typing import Any

from cairn.dispatcher.protocol.client import CairnClient

LOG = logging.getLogger(__name__)

STRIX_RUNS_DIR = Path.home() / "strix_runs"


class StrixScanRunner:
    """Manages Strix scan processes launched from the Cairn dispatcher."""

    def __init__(self, client: CairnClient):
        self._client = client
        self._active: dict[str, subprocess.Popen] = {}
        self._lock = threading.Lock()

    def launch(
        self,
        project_id: str,
        scan_id: str,
        target: str,
        scan_mode: str = "quick",
        max_budget_usd: float | None = None,
        strix_model: str | None = None,
    ) -> None:
        run_name = f"cairn-{project_id}-{scan_id}"
        self._update_scan(project_id, scan_id, status="running", run_name=run_name, started_at=True)

        thread = threading.Thread(
            target=self._run_strix,
            args=(project_id, scan_id, target, scan_mode, max_budget_usd, strix_model, run_name),
            daemon=True,
        )
        thread.start()

    def stop(self, project_id: str, scan_id: str) -> None:
        key = f"{project_id}/{scan_id}"
        with self._lock:
            proc = self._active.get(key)
        if proc and proc.poll() is None:
            proc.terminate()

    def _run_strix(
        self,
        project_id: str,
        scan_id: str,
        target: str,
        scan_mode: str,
        max_budget_usd: float | None,
        strix_model: str | None,
        run_name: str,
    ) -> None:
        key = f"{project_id}/{scan_id}"
        argv = ["strix", "-n", "-t", target, "--scan-mode", scan_mode, "--run-name", run_name]
        if max_budget_usd is not None:
            argv += ["--max-budget", str(max_budget_usd)]

        env_extra: dict[str, str] = {}
        if strix_model:
            env_extra["STRIX_LLM"] = strix_model

        try:
            run_env = {**os.environ, **env_extra}
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=run_env,
            )
            with self._lock:
                self._active[key] = proc

            LOG.info("strix scan started project=%s scan=%s pid=%s", project_id, scan_id, proc.pid)
            proc.wait()
            returncode = proc.returncode
            LOG.info("strix scan finished project=%s scan=%s code=%s", project_id, scan_id, returncode)

            if returncode in (0, 2):
                vulns_imported, facts_imported = self._import_findings(project_id, scan_id, run_name)
                self._update_scan(
                    project_id, scan_id,
                    status="completed",
                    findings_imported=vulns_imported,
                    facts_imported=facts_imported,
                    completed_at=True,
                )
            else:
                stderr_text = ""
                if proc.stderr:
                    stderr_text = proc.stderr.read().decode("utf-8", errors="replace")[:500]
                self._update_scan(
                    project_id, scan_id,
                    status="failed",
                    error=f"Exit code {returncode}: {stderr_text}".strip(),
                    completed_at=True,
                )
        except FileNotFoundError:
            self._update_scan(
                project_id, scan_id,
                status="failed",
                error="strix command not found. Install: curl -sSL https://strix.ai/install | bash",
                completed_at=True,
            )
        except Exception as exc:
            LOG.exception("strix scan error project=%s scan=%s", project_id, scan_id)
            self._update_scan(
                project_id, scan_id,
                status="failed",
                error=str(exc)[:500],
                completed_at=True,
            )
        finally:
            with self._lock:
                self._active.pop(key, None)

    def _import_findings(self, project_id: str, scan_id: str, run_name: str) -> tuple[int, int]:
        vulns_path = STRIX_RUNS_DIR / run_name / "vulnerabilities.json"
        if not vulns_path.exists():
            LOG.info("no vulnerabilities.json for strix scan %s", run_name)
            return 0, 0

        try:
            data = json.loads(vulns_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            LOG.warning("failed to read strix vulnerabilities.json: %s", exc)
            return 0, 0

        if not isinstance(data, list):
            return 0, 0

        vulns_imported = 0
        facts_imported = 0
        for vuln in data:
            if not isinstance(vuln, dict):
                continue
            severity = _map_strix_severity(vuln.get("severity", "info"))
            title = vuln.get("title", "Untitled finding")
            description = vuln.get("description", "")

            fact_description = f"[Strix/{severity.upper()}] {title}"
            if description:
                fact_description += f" — {description[:300]}"

            fact_result = self._client.create_strix_fact(
                project_id,
                source_facts=["origin"],
                description=fact_description,
            )
            fact_id = "origin"
            if fact_result.ok and fact_result.data:
                fact_id = fact_result.data.get("fact", {}).get("id", "origin")
                facts_imported += 1
                LOG.info("created fact %s for strix finding: %s", fact_id, title)

                if severity in ("critical", "high", "medium"):
                    intent_desc = f"Validate and explore: {title}"
                    if vuln.get("poc_description") or vuln.get("poc_script_code"):
                        intent_desc += " (PoC available — verify exploitability)"
                    self._client.create_intent(
                        project_id,
                        from_ids=[fact_id],
                        description=intent_desc,
                        creator="strix",
                    )
            else:
                LOG.warning("failed to create fact for strix vuln %s: %s", vuln.get("id"), fact_result.text)

            vuln_result = self._client.create_vulnerability(
                project_id,
                fact_id,
                title,
                severity,
                cwe_id=vuln.get("cwe"),
                description=description,
                poc=vuln.get("poc_description") or vuln.get("poc_script_code"),
                remediation=vuln.get("remediation_steps"),
                affected_component=vuln.get("target"),
                status="confirmed" if vuln.get("confidence", "").lower() == "high" else "potential",
            )
            if vuln_result.ok:
                vulns_imported += 1
            else:
                LOG.warning("failed to import strix vuln %s: %s", vuln.get("id"), vuln_result.text)

        LOG.info(
            "imported %d vulns, %d facts from %d strix findings for project %s",
            vulns_imported, facts_imported, len(data), project_id,
        )
        return vulns_imported, facts_imported

    def _update_scan(
        self,
        project_id: str,
        scan_id: str,
        *,
        status: str | None = None,
        run_name: str | None = None,
        findings_imported: int | None = None,
        facts_imported: int | None = None,
        error: str | None = None,
        started_at: bool = False,
        completed_at: bool = False,
    ) -> None:
        from cairn.server.db import get_conn
        from cairn.server.services import utcnow

        updates: list[str] = []
        params: list[Any] = []
        if status:
            updates.append("status = ?")
            params.append(status)
        if run_name:
            updates.append("run_name = ?")
            params.append(run_name)
        if findings_imported is not None:
            updates.append("findings_imported = ?")
            params.append(findings_imported)
        if facts_imported is not None:
            updates.append("facts_imported = ?")
            params.append(facts_imported)
        if error is not None:
            updates.append("error = ?")
            params.append(error)
        now = utcnow()
        if started_at:
            updates.append("started_at = ?")
            params.append(now)
        if completed_at:
            updates.append("completed_at = ?")
            params.append(now)
        if not updates:
            return
        params.extend([scan_id, project_id])
        with get_conn() as conn:
            conn.execute(
                f"UPDATE strix_scans SET {', '.join(updates)} WHERE id = ? AND project_id = ?",
                params,
            )


def _map_strix_severity(severity: str) -> str:
    s = severity.lower().strip()
    mapping = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "info",
        "informational": "info",
    }
    return mapping.get(s, "info")
