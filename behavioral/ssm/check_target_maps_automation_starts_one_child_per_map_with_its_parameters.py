"""target-maps-automation-starts-one-child-per-map-with-its-parameters."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-maps-automation-starts-one-child-per-map-with-its-parameters"
GROUP = "automation-targets"
SERVICES = ["ssm"]

_SETTLED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
            "CompletedWithFailure"}
_RUN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _budget(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else max(5.0, left - 30.0)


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A run started with target maps starts one child per map, each holding that map's values."""
    ssm = ctx.client("ssm")
    runbook = ctx.unique_name("sim2real-behav-maps-")
    content = {
        "schemaVersion": "0.3",
        "description": "Holds for the duration it is handed under the label it is handed.",
        "parameters": {
            "Hold": {"type": "String", "default": "PT1S", "allowedPattern": "^PT[0-9]S$"},
            "Label": {"type": "String", "default": "unset"},
        },
        "mainSteps": [
            {"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "{{ Hold }}"}}
        ],
    }
    ssm.create_document(
        Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps(content), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=runbook: ssm.delete_document(Name=n), "InvalidDocument"))
    deadline = time.monotonic() + 60
    while ssm.describe_document(Name=runbook)["Document"]["Status"] != "Active":
        if time.monotonic() > deadline:
            raise AssertionError("the runbook did not become Active within 60s")
        time.sleep(2)

    maps = [{"Hold": ["PT1S"], "Label": ["first"]}, {"Hold": ["PT2S"], "Label": ["second"]}]
    started = ssm.start_automation_execution(DocumentName=runbook, TargetMaps=maps,
                                             MaxConcurrency="2", MaxErrors="0")
    parent_id = started["AutomationExecutionId"]
    assert _RUN_ID.match(parent_id), f"the run id {parent_id!r} is not a UUID"
    done = _await_run(ssm, parent_id, _budget(ctx, 240))
    assert done["AutomationExecutionStatus"] == "Success", (
        f"the target-map run ended {done['AutomationExecutionStatus']!r}, expected 'Success'"
    )
    assert done["TargetMaps"] == maps, f"the run reports target maps {done['TargetMaps']!r}"
    summary = done["TargetsSummary"]
    counts = (summary["TotalCount"], summary["SuccessfulCount"], summary["FailedCount"])
    assert counts == (2, 2, 0), (
        f"targets summary was {summary!r}, expected two targets, both successful"
    )
    steps = done["StepExecutions"]
    assert [(st["StepName"], st["Action"]) for st in steps] == [
        ("Target_1", "aws:executeAutomation"), ("Target_2", "aws:executeAutomation")
    ], f"the parent's steps were {[(st['StepName'], st['Action']) for st in steps]!r}"

    seen = []
    for st in steps:
        assert _RUN_ID.match(st["StepExecutionId"]), (
            f"step {st['StepName']!r} has execution id {st['StepExecutionId']!r}, not a UUID"
        )
        kid = ssm.get_automation_execution(AutomationExecutionId=st["StepExecutionId"])
        kid = kid["AutomationExecution"]
        assert kid.get("ParentAutomationExecutionId") == parent_id, (
            f"a child names parent {kid.get('ParentAutomationExecutionId')!r}, not its starter"
        )
        assert kid["AutomationExecutionStatus"] == "Success", (
            f"a child ended {kid['AutomationExecutionStatus']!r}, expected 'Success'"
        )
        seen.append(kid["Parameters"])
    assert sorted(seen, key=json.dumps) == sorted(maps, key=json.dumps), (
        f"the children ran with parameters {seen!r}; expected one child per map {maps!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
