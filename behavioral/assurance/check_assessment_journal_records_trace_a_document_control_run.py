"""assessment-journal-records-trace-a-document-control-run."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assessment-journal-records-trace-a-document-control-run"
GROUP = "assessments"
SERVICES = ["assurance"]

_ASSESSMENT_TIMEOUT_S = 1200
_ENV_GONE_TIMEOUT_S = 240
_RUNNING = ("SCHEDULED", "IN_PROGRESS")
_ASSESSMENT_ID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-_]{0,127}$")
_POLICY_TEXT = (
    "Access review procedure\n"
    "1. Every user account in the payroll system is reviewed by its owning manager each quarter.\n"
    "2. Accounts that are no longer needed are disabled within five business days of the review.\n"
    "3. The security lead signs the review record and keeps it for three years.\n"
)


def _cap(ctx, want_s: float) -> float:
    """A wait bound that never outlasts the runner's own deadline."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_environment(client, env_arn: str, budget_s: float) -> None:
    """Delete the environment, then wait until a read no longer finds it."""
    try:
        client.delete_environment(environmentArn=env_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            client.get_environment(lookup={"environmentArn": env_arn})
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"environment still readable {budget_s}s after DeleteEnvironment")
        time.sleep(2.0)


def _assessed_control(ctx, client) -> dict:
    """Build a one-control document framework in a fresh environment and project, upload a
    procedure as evidence, assess the control once and return the run's keys and final read."""
    base = ctx.unique_name("sim2real-asr-")
    framework, version, group_id, control_id = f"{base}-fw", "1", "AR", "AR.1"
    project = f"{base}-proj"

    env_arn = client.create_environment(
        environmentName=f"{base}-env",
        environmentScope="SINGLE_ACCOUNT",
        regions=[ctx.region],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["environmentArn"]
    ctx.on_cleanup(lambda: _delete_environment(client, env_arn, _cap(ctx, _ENV_GONE_TIMEOUT_S)))
    arn_form = re.compile(
        rf"^arn:aws[a-zA-Z-]*:assurance:{re.escape(ctx.region)}:{ctx.account}:environment/"
        r"[a-zA-Z0-9][a-zA-Z0-9-]{2,35}$"
    )
    assert arn_form.match(env_arn), f"CreateEnvironment returned an ARN of another form: {env_arn!r}"

    fw_keys = {"environmentArn": env_arn, "framework": framework, "frameworkVersion": version}
    client.create_framework(**fw_keys, title="Access review policy")
    ctx.on_cleanup(_teardown(lambda: client.delete_framework(**fw_keys), "ResourceNotFoundException"))
    # A published framework is deleted together with its group and control.
    client.create_control_group(**fw_keys, controlId=group_id, title="Access management")
    client.create_control(
        **fw_keys, controlId=control_id, parentControlId=group_id, workflowType="document",
        title="User access is reviewed quarterly",
        requirements=[{"id": f"{control_id}-R1",
                       "description": "A written procedure requires a quarterly review of user access."}],
    )
    client.publish_framework(**fw_keys)

    client.create_project(environmentArn=env_arn, project=project,
                          resourceFilters=[f"tag:{base}=owned"])
    ctx.on_cleanup(_teardown(lambda: client.delete_project(environmentArn=env_arn, project=project),
                             "ResourceNotFoundException"))
    client.enable_framework(**fw_keys, project=project)
    ctx.on_cleanup(_teardown(lambda: client.disable_framework(**fw_keys, project=project),
                             "ResourceNotFoundException"))

    title = f"{base}-access-review.txt"
    evidence = client.put_evidence(environmentArn=env_arn, project=project, title=title,
                                   content=_POLICY_TEXT.encode(), contentMIMEType="text/plain")
    evidence_id = evidence["evidenceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_evidence(
        environmentArn=env_arn, project=project, evidenceId=evidence_id), "ResourceNotFoundException"))
    assert evidence_id == f"assurance://{title}", (
        f"a direct upload titled {title!r} got evidenceId {evidence_id!r}"
    )
    assert evidence["version"] == 1, f"the first upload is version {evidence['version']!r}, not 1"

    started = client.start_assessment(**fw_keys, project=project, controlId=control_id,
                                      context=f"Evaluate against {evidence_id}.")
    assessment_id = started.get("assessmentId")
    assert isinstance(assessment_id, str) and _ASSESSMENT_ID.match(assessment_id), (
        f"a control-level StartAssessment returned assessmentId {assessment_id!r}"
    )
    keys = {**fw_keys, "project": project, "controlId": control_id, "assessmentId": assessment_id}

    budget = _cap(ctx, _ASSESSMENT_TIMEOUT_S)
    deadline = time.monotonic() + budget
    while True:
        got = client.get_assessment(**keys)
        if got["status"] not in _RUNNING:
            break
        assert time.monotonic() < deadline, f"assessment still {got['status']!r} after {budget:.0f}s"
        time.sleep(2.0)
    assert got["status"] in ("FINISHED", "NEEDS_ATTENTION"), (
        f"the assessment of a readable procedure ended {got['status']!r}, not a scored status"
    )
    return {"keys": keys, "fw_keys": fw_keys, "env_id": env_arn.rsplit("/", 1)[1],
            "evidence": evidence, "title": title, "assessment": got}
_STAGES = {"gathering_context", "evaluating", "auditor", "finalising"}


def _journal(client, keys: dict) -> list:
    """Every journal record of one assessment, across pages."""
    records, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        page = client.list_assessment_journal_records(**keys, **extra)
        records.extend(page["records"])
        token = page.get("nextToken")
        if not token:
            return records


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A document control's assessment journals its own run: unique record ids, one invocation,
    JSON content, a phase_start for each stage, and an analysis naming the uploaded evidence.
    """
    client = ctx.client("assurance")
    run_ = _assessed_control(ctx, client)
    records = _journal(client, run_["keys"])
    assert records, f"a {run_['assessment']['status']!r} assessment listed no journal records"

    ids = [r.get("recordId") for r in records]
    assert all(ids) and len(set(ids)) == len(ids), f"journal record ids are not unique: {ids!r}"
    invocations = {r.get("invocationId") for r in records}
    assert len(invocations) == 1 and None not in invocations, (
        f"one assessment run carried invocation ids {sorted(map(str, invocations))!r}"
    )
    contents = [json.loads(r["content"]) for r in records]
    assert all(isinstance(c, dict) for c in contents), "a journal record's content is not a JSON object"

    started = {r["phase"] for r in records if r.get("recordType") == "phase_start"}
    assert _STAGES <= started, f"phase_start records cover {sorted(started)!r}, not {sorted(_STAGES)!r}"

    read = [
        src.get("title")
        for r, c in zip(records, contents)
        if r.get("recordType") == "tool_result" and c.get("category") == "analysis"
        for src in (c.get("analysis") or {}).get("sources", [])
    ]
    assert read == [run_["title"]], (
        f"the analysis step read sources {read!r}, not the one uploaded document {run_['title']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
