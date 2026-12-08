"""tag-target-on-parameter-typed-runbook-rejected-as-invalid-target."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-target-on-parameter-typed-runbook-rejected-as-invalid-target"
GROUP = "automation-targets"
SERVICES = ["ssm"]

_SETTLED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
            "CompletedWithFailure"}
_RUN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TYPE = "/AWS::SSM::Parameter"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else max(5.0, left - 30.0)


def _await_document(ssm, name: str, budget_s: float) -> None:
    """Poll until the document is Active."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.describe_document(Name=name)["Document"]["Status"]
        if status == "Active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"a runbook was still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _await_run(ssm, run_id: str, budget_s: float) -> dict:
    """Poll GetAutomationExecution until the run reaches a settled status."""
    deadline = time.monotonic() + budget_s
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _SETTLED:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(
                f"run still {run['AutomationExecutionStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _runs_of(ssm, prefix: str) -> list[dict]:
    rows: list[dict] = []
    for page in ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [prefix]}]
    ):
        rows.extend(page["AutomationExecutionMetadataList"])
    return rows


def _create_runbook(ctx, ssm, name: str, target_type: str | None) -> None:
    content = {
        "schemaVersion": "0.3",
        "description": "Holds briefly for the resource it is handed.",
        "parameters": {"Item": {"type": "String"}},
        "mainSteps": [{"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    }
    extra = {"TargetType": target_type} if target_type else {}
    ssm.create_document(
        Name=name, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps(content), Tags=[{"Key": "sim2real", "Value": CHECK}], **extra,
    )
    ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_document(Name=n), "InvalidDocument"))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A tag-targeted run of a runbook typed to SSM parameters is refused InvalidTarget and starts
    nothing, while the same tag target on an untyped twin runs once per tagged parameter.
    """
    ssm = ctx.client("ssm")
    key = ctx.unique_name("sim2real-sel-")
    typed = ctx.unique_name("sim2real-behav-typed-")
    untyped = ctx.unique_name("sim2real-behav-untyped-")
    chosen = sorted([ctx.unique_name("sim2real-behav-on-a-"),
                     ctx.unique_name("sim2real-behav-on-b-")])
    passed_over = ctx.unique_name("sim2real-behav-off-")

    _create_runbook(ctx, ssm, typed, _TYPE)
    _create_runbook(ctx, ssm, untyped, None)
    for name, value in [(chosen[0], "on"), (chosen[1], "on"), (passed_over, "off")]:
        ssm.put_parameter(
            Name=name, Value="held", Type="String",
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": key, "Value": value}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    _await_document(ssm, typed, 60)
    _await_document(ssm, untyped, 60)

    targets = [{"Key": f"tag:{key}", "Values": ["on"]}]
    got = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=typed, TargetParameterName="Item", Targets=targets,
        MaxConcurrency="2", MaxErrors="0",
    ))
    assert got == ("InvalidTarget", f"Unsupported service=/AWS in ResourceTypeFilter - {_TYPE}"), (
        f"a tag target on a runbook typed {_TYPE} answered {got!r}"
    )

    started = ssm.start_automation_execution(
        DocumentName=untyped, TargetParameterName="Item", Targets=targets,
        MaxConcurrency="2", MaxErrors="0",
    )
    parent_id = started["AutomationExecutionId"]
    assert _RUN_ID.match(parent_id), f"the run id {parent_id!r} is not a UUID"
    done = _await_run(ssm, parent_id, _budget(ctx, 240))
    assert done["AutomationExecutionStatus"] == "Success", (
        f"the untyped twin's run ended {done['AutomationExecutionStatus']!r}, expected 'Success'"
    )
    resolved = sorted(done["ResolvedTargets"]["ParameterValues"])
    assert resolved == chosen, (
        f"the tag target resolved {len(resolved)} value(s) {resolved!r}; expected only the two "
        "parameters tagged 'on'"
    )
    summary = done["TargetsSummary"]
    counts = (summary["TotalCount"], summary["SuccessfulCount"], summary["FailedCount"])
    assert counts == (2, 2, 0), (
        f"targets summary was {summary!r}, expected two targets, both successful"
    )
    handed = sorted(step["Inputs"]["Item"] for step in done["StepExecutions"])
    assert handed == chosen, f"the child runs were handed {handed!r}, expected {chosen!r}"

    deadline = time.monotonic() + 60
    while True:
        rows = _runs_of(ssm, untyped)
        kids = [r for r in rows if r.get("ParentAutomationExecutionId") == parent_id]
        if len(kids) >= 2 or time.monotonic() > deadline:
            break
        time.sleep(2)
    by_target = sorted((k["Target"], k["AutomationExecutionStatus"]) for k in kids)
    assert by_target == [(name, "Success") for name in chosen], (
        f"the listing showed child runs {by_target!r}; expected one Success child per "
        "parameter tagged 'on'"
    )
    assert passed_over not in {k["Target"] for k in kids}, "the parameter tagged 'off' was run"

    typed_runs = _runs_of(ssm, typed)
    assert typed_runs == [], (
        f"the refused start left {len(typed_runs)} run(s) of the typed runbook in the listing"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
