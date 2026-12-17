"""automation-execution-listing-with-unparseable-start-time-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-execution-listing-with-unparseable-start-time-rejected"
GROUP = "automation-execution-filters"
SERVICES = ["ssm"]

_ACTIVE = ("Pending", "InProgress", "Waiting", "Cancelling")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal_of(fn) -> tuple[str, str]:
    """Code and message ``fn`` is refused with; if it is accepted the check fails."""
    try:
        listed = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the filter was expected to be refused, yet the call answered {listed!r}")


def _listed_ids(ssm, filters: list) -> set:
    ids, token = set(), None
    while True:
        page = ssm.describe_automation_executions(
            Filters=filters, **({"NextToken": token} if token else {})
        )
        ids |= {e["AutomationExecutionId"] for e in page["AutomationExecutionMetadataList"]}
        token = page.get("NextToken")
        if not token:
            return ids


def _poll_listed(ssm, filters: list, wanted: str) -> set:
    """The ids the filters list, read until ``wanted`` appears or 60 s pass."""
    deadline = time.monotonic() + 60
    while True:
        ids = _listed_ids(ssm, filters)
        if wanted in ids or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeAutomationExecutions refuses a StartTimeAfter value that is not an ISO 8601 instant
    with InvalidFilterValue, while an ISO 8601 value before the run lists the check's own run.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-datetime-strings.html
    """
    ssm = ctx.client("ssm")
    runbook = ctx.unique_name("sim2real-exectime-rb-")
    ssm.create_document(
        Name=runbook,
        DocumentType="Automation",
        DocumentFormat="JSON",
        Content=json.dumps({
            "schemaVersion": "0.3",
            "description": "Waits one second and ends.",
            "mainSteps": [{"name": "wait", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))

    run_id = ssm.start_automation_execution(DocumentName=runbook)["AutomationExecutionId"]
    deadline = time.monotonic() + 180
    while True:
        execution = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
        if execution["AutomationExecutionStatus"] not in _ACTIVE:
            break
        assert time.monotonic() < deadline, (
            f"the run was still {execution['AutomationExecutionStatus']!r} after 180 s"
        )
        time.sleep(2)
    assert execution["AutomationExecutionStatus"] == "Success", (
        f"the run ended {execution['AutomationExecutionStatus']!r}, expected 'Success'"
    )

    began = execution["ExecutionStartTime"].astimezone(datetime.timezone.utc)
    iso_before = (began - datetime.timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    own = {"Key": "DocumentNamePrefix", "Values": [runbook]}
    good = [own, {"Key": "StartTimeAfter", "Values": [iso_before]}]
    listed = _poll_listed(ssm, good, run_id)
    assert listed == {run_id}, (
        f"the runbook and an ISO 8601 StartTimeAfter listed {len(listed)} run(s), "
        f"own run present: {run_id in listed}; expected exactly the check's run"
    )

    loose = "yesterday"
    got = _refusal_of(
        lambda: ssm.describe_automation_executions(
            Filters=[own, {"Key": "StartTimeAfter", "Values": [loose]}]
        )
    )
    assert got == (
        "InvalidFilterValue",
        f"Fail to parse the StartTime filter value: {loose}. "
        "Please use date time in format 2018-01-01T00:00:00Z",
    ), f"a StartTimeAfter of {loose!r} was refused as {got!r}"

    restored = _listed_ids(ssm, good)
    assert restored == {run_id}, (
        f"the ISO 8601 filter listed {len(restored)} run(s) after the refusal, "
        f"own run present: {run_id in restored}; expected exactly the check's run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
