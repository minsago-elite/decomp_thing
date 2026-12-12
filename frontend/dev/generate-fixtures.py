#!/usr/bin/env python3
"""Create deterministic development records under the shared v1 schema.

The result is read by the Vite development process, never by a production build.
fastjsonschema is the existing pinned Python contract-validation dependency.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

import fastjsonschema

CONTRACT = Path(__file__).resolve().parents[2] / "contracts/web/v1"
sys.path.insert(0, str(CONTRACT))
from verify import check_semantics  # noqa: E402


def source(name: str) -> dict:
    return json.loads((CONTRACT / "fixtures" / f"{name}.json").read_text())


def fixture_job_id(name: str) -> str:
    """Canonical 32-hex job ID; deterministic per scenario and accepted by production URL helpers."""
    return hashlib.sha256(f"SIMULATED_DEVELOPMENT_DATA/job/{name}".encode()).hexdigest()[:32]


def generate(base_path: str, schema_path: Path) -> dict:
    if not re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*", base_path):
        raise ValueError("Development base path must be normalized ASCII path segments")
    schema_bytes = schema_path.read_bytes()
    validate = fastjsonschema.compile(json.loads(schema_bytes))
    routes: dict[str, dict] = {}
    scenarios = []
    jobs = []
    api = base_path + "api/v1"

    def record(path: str, document: dict) -> None:
        validate(document)
        check_semantics(document)
        routes[path] = document

    bootstrap = source("bootstrap")
    bootstrap["data"]["basePath"] = base_path
    bootstrap["data"]["applicationBuildId"] = "SIMULATED_DEVELOPMENT_DATA"
    bootstrap["data"]["uiBuildId"] = "SIMULATED_DEVELOPMENT_DATA"
    bootstrap["data"]["serverInstanceId"] = "SIMULATED_DEVELOPMENT_INSTANCE"
    # Fixed far-future expiry keeps output deterministic while the shell treats the simulated session as live.
    bootstrap["data"]["sessionExpiresAt"] = "2099-12-31T23:59:59Z"
    # The fixture server is GET/HEAD-only. A zero upload limit is the production "no upload support" signal,
    # so the real Upload view keeps submission disabled with its own explanation instead of inviting a 405.
    bootstrap["data"]["limits"]["maxUploadBytes"] = "0"
    record(api + "/bootstrap", bootstrap)
    for name, state, description in [
        ("running", "running", "Simulated active attempt; no native process is running."),
        ("failed", "failed", "Simulated terminal failure; no accepted revision."),
        ("interrupted", "interrupted", "Simulated interrupted attempt; recovery has not started."),
        ("unsupported", "completed", "Simulated completed attempt with an unsupported report adapter; acceptance remains unknown."),
        ("partial", "running", "Simulated partially populated report; usage and revision are unavailable."),
    ]:
        job = source("job-lossless")
        job_id, run_id = fixture_job_id(name), f"fixture_run_{name}"
        job["data"].update(jobId=job_id, displayFilename=f"SIMULATED-{name}.elf", status=state,
                           latestRunId=run_id, acceptedRevisionId=None)
        run = source("run-queued")
        run["data"].update(jobId=job_id, runId=run_id, state=state,
                           startedAt="2026-09-05T00:00:01Z")
        if state in ("failed", "interrupted", "completed"):
            run["data"]["endedAt"] = "2026-09-05T00:00:02Z"
            run["data"]["terminalReason"] = {
                "failed": "FAILED", "interrupted": "PROCESS_INTERRUPTED", "completed": "COMPLETED"
            }[state]
        job_path = api + "/jobs/" + job_id
        run_path = job_path + "/runs/" + run_id
        record(job_path, job)
        record(run_path, run)
        # Read-only simulated start checks: the fixture server registers no workflow option.
        start_controls = source("start-controls-preview")
        start_controls["data"].update(jobId=job_id, jobVersion=job["data"]["version"])
        record(job_path + "/start-controls", start_controls)
        jobs.append(deepcopy(job["data"]))
        events = source("events-poll")
        event = events["data"]["items"][0]
        event.update(jobId=job_id, runId=run_id, cursor=f"fixture_cursor_{name}")
        event["payload"].update(state=state, version=run["data"]["version"])
        events["data"]["nextCursor"] = event["cursor"]
        validate(event)
        check_semantics(event)
        record(run_path + "/events", events)
        snapshot = source("snapshot")
        snapshot["data"].update(run=deepcopy(run["data"]), throughCursor=event["cursor"],
                                  throughSequence=event["sequence"], oldestCursor=event["cursor"])
        record(run_path + "/snapshot", snapshot)
        # Read-only simulated eligibility: the fixture server registers no workflow and owns no worker.
        controls = source("attempt-controls-retry")
        terminal = run["data"]["state"] in ("failed", "interrupted", "completed", "cancelled")
        recovery_reason = ("ATTEMPT_COMPLETED" if run["data"]["state"] == "completed"
                           else "WORKFLOW_UNAVAILABLE" if terminal else "ATTEMPT_ACTIVE")
        controls["data"].update(jobId=job_id, runId=run_id, runVersion=run["data"]["version"], state=run["data"]["state"],
                                inputRevisionId=None, resumeRestores=None, successorRunId=None,
                                cancel={"available": False, "reason": "ATTEMPT_TERMINAL" if terminal else "NO_OWNED_WORKER"},
                                retry={"available": False, "reason": recovery_reason},
                                resume={"available": False, "reason": recovery_reason})
        validate(controls)
        check_semantics(controls)
        record(run_path + "/controls", controls)
        report = source("report-unsupported" if name == "unsupported" else "report-partial" if name == "partial" else "report-missing")
        report["data"]["binding"].update(jobId=job_id, runId=run_id, revisionId=None)
        report["data"]["sourceArtifact"] = None
        report_path = run_path + "/reports/" + report["data"]["reportId"]
        record(report_path, report)
        scenarios.append({"name": name, "description": description, "jobId": job_id, "jobPath": job_path,
                          "runPath": run_path, "reportPath": report_path})

    ids = [job["jobId"] for job in jobs]
    if len(set(ids)) != len(ids) or not all(re.fullmatch(r"[0-9a-f]{32}", i) for i in ids):
        raise ValueError("Fixture job IDs must be distinct canonical 32-hex identifiers")
    page = source("jobs-page")
    page["data"]["items"] = jobs
    record(api + "/jobs", page)
    record(api + "/recovery", source("recovery-empty"))
    download = "SIMULATED_DEVELOPMENT_DATA\nThis synthetic attachment is not execution evidence.\n"
    artifact = source("artifact")
    artifact["data"].update(artifactId="fixture_attachment", displayName="SIMULATED-evidence.txt",
                              mediaType="text/plain", sizeBytes=str(len(download.encode())),
                              sha256=hashlib.sha256(download.encode()).hexdigest())
    attachment_job = fixture_job_id("partial")
    artifact["data"]["binding"].update(jobId=attachment_job, runId="fixture_run_partial", revisionId=None)
    artifact_path = api + "/jobs/" + attachment_job + "/artifacts/fixture_attachment"
    artifact["data"]["contentHref"] = artifact_path + "/content"
    record(artifact_path, artifact)
    errors = {}
    for code, message in [
        ("NOT_FOUND", "No simulated record exists for this route."),
        ("METHOD_NOT_ALLOWED", "Simulated development data is read-only; no action was performed."),
        ("VALIDATION_FAILED", "This deterministic fixture does not support those query parameters."),
    ]:
        error = source("error-validation")
        error["error"].update(code=code, message=message, details=[])
        validate(error)
        check_semantics(error)
        errors[code] = error
    return {"label": "SIMULATED_DEVELOPMENT_DATA", "schemaSha256": hashlib.sha256(schema_bytes).hexdigest(),
            "routes": routes, "scenarios": scenarios, "errors": errors,
            "download": {"path": artifact_path + "/content", "body": download,
                         "sha256": artifact["data"]["sha256"]}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-path", default="/")
    parser.add_argument("--schema", type=Path, default=CONTRACT / "contract.schema.json")
    args = parser.parse_args()
    print(json.dumps(generate(args.base_path, args.schema), sort_keys=True, separators=(",", ":")))
