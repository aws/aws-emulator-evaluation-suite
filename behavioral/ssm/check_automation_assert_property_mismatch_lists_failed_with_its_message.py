"""automation-assert-property-mismatch-lists-failed-with-its-message."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-assert-property-mismatch-lists-failed-with-its-message"
GROUP = "automation"
SERVICES = ["ssm"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_HELD = "observed-blue"
_WANTED = "wanted-green"
_DONE = ("Success", "Failed", "Cancelled", "TimedOut")


def _mismatch_message(actual: str, desired: list[str]) -> str:
    """Automation's run-level message for a property outside the desired values."""
    shown = "[" + ", ".join(f"'{d}'" for d in desired) + "]"
    return (
        "Step fails when it is Execute/Cancelling action. "
        f"Property value '{actual}' from the API output is not in the desired values. "
        f"Desired values: {shown}.. "
        "Please refer to Automation Service Troubleshooting Guide for more diagnosis details."
    )


def _runbook() -> str:
    """One aws:assertAwsResourceProperty step comparing a parameter's value with Accepted."""
    return json.dumps(
        {
            "schemaVersion": "0.3",
            "description": "sim2real-behav: assert a parameter holds an accepted value",
            "parameters": {
                "Subject": {"type": "String", "description": "parameter to inspect"},
                "Accepted": {"type": "StringList", "description": "values that pass"},
            },
            "mainSteps": [
                {
                    "name": "confirmValue",
                    "action": "aws:assertAwsResourceProperty",
                    "isEnd": True,
                    "inputs": {
                        "Service": "ssm",
                        "Api": "GetParameter",
                        "Name": "{{Subject}}",
                        "PropertySelector": "$.Parameter.Value",
                        "DesiredValues": "{{Accepted}}",
                    },
                }
            ],
        }
    )


def _gone_ok(fn, code):
    """Run a delete; only ``code`` means the resource was already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _settle(ctx, ssm, execution_id):
    """Poll GetAutomationExecution until the run reaches a terminal status."""
    budget_s = _budget(ctx, 150.0)
    deadline = time.monotonic() + budget_s
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)
        run = run["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _DONE:
            return run
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"automation never reached a terminal status in {budget_s:.0f}s; "
                f"last {run['AutomationExecutionStatus']!r}"
            )
        time.sleep(2.0)


def _listed(ssm, filters):
    pages = ssm.get_paginator("describe_automation_executions").paginate(Filters=filters)
    return [m for page in pages for m in page["AutomationExecutionMetadataList"]]


def _listed_until(ctx, ssm, filters, want_ids):
    """Poll the filtered listing until it names exactly ``want_ids`` (the listing may lag)."""
    budget_s = _budget(ctx, 60.0)
    deadline = time.monotonic() + budget_s
    while True:
        rows = _listed(ssm, filters)
        if {m["AutomationExecutionId"] for m in rows} == want_ids:
            return rows
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"DescribeAutomationExecutions never listed exactly the expected "
                f"{len(want_ids)} run(s) in {budget_s:.0f}s; it listed {len(rows)}: "
                f"{[m['AutomationExecutionStatus'] for m in rows]!r}"
            )
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A property assertion outside its desired values fails the run, and the execution listing
    reports it Failed with a message naming the observed and desired values; a match succeeds.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-assertAwsResourceProperty.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeAutomationExecutions.html
    """
    ssm = ctx.client("ssm")

    subject = "/" + ctx.unique_name("sim2real-behav-assert-subject-")
    ssm.put_parameter(Name=subject, Value=_HELD, Type="String", Tags=_MARK)
    ctx.on_cleanup(lambda: _gone_ok(lambda: ssm.delete_parameter(Name=subject), "ParameterNotFound"))

    doc = ctx.unique_name("sim2real-behav-assert-")
    ssm.create_document(
        Name=doc, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON", Tags=_MARK
    )
    ctx.on_cleanup(lambda: _gone_ok(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    # Positive control: the held value is among the accepted ones.
    ok_id = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Subject": [subject], "Accepted": [_WANTED, _HELD]}
    )["AutomationExecutionId"]
    ok_run = _settle(ctx, ssm, ok_id)
    assert ok_run["AutomationExecutionStatus"] == "Success", (
        f"an assertion whose desired values include the held value must end Success; got "
        f"{ok_run['AutomationExecutionStatus']!r} / {ok_run.get('FailureMessage')!r}"
    )

    bad_id = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Subject": [subject], "Accepted": [_WANTED]}
    )["AutomationExecutionId"]
    bad_run = _settle(ctx, ssm, bad_id)
    assert bad_run["AutomationExecutionStatus"] == "Failed", (
        f"an assertion whose desired values exclude the held value must end Failed; got "
        f"{bad_run['AutomationExecutionStatus']!r}"
    )

    expected = _mismatch_message(_HELD, [_WANTED])
    by_id = _listed_until(
        ctx, ssm, [{"Key": "ExecutionId", "Values": [bad_id]}], {bad_id}
    )
    row = by_id[0]
    assert (row["AutomationExecutionStatus"], row.get("FailureMessage")) == ("Failed", expected), (
        f"the listing must report the mismatched run Failed with {expected!r}; got "
        f"{(row['AutomationExecutionStatus'], row.get('FailureMessage'))!r}"
    )
    assert row["DocumentName"] == doc, (
        f"the listed run must name its runbook; got a DocumentName of length "
        f"{len(row['DocumentName'])}"
    )

    # Of this runbook's two runs, a Failed status filter selects only the mismatch.
    failed_rows = _listed_until(
        ctx,
        ssm,
        [
            {"Key": "DocumentNamePrefix", "Values": [doc]},
            {"Key": "ExecutionStatus", "Values": ["Failed"]},
        ],
        {bad_id},
    )
    assert [m.get("FailureMessage") for m in failed_rows] == [expected], (
        f"the Failed filter must list the mismatched run with its message; got "
        f"{[m.get('FailureMessage') for m in failed_rows]!r}"
    )
    ok_rows = _listed_until(
        ctx, ssm, [{"Key": "ExecutionId", "Values": [ok_id]}], {ok_id}
    )
    assert (ok_rows[0]["AutomationExecutionStatus"], "FailureMessage" in ok_rows[0]) == (
        "Success",
        False,
    ), (
        f"the matching run must be listed Success with no FailureMessage; got "
        f"{(ok_rows[0]['AutomationExecutionStatus'], ok_rows[0].get('FailureMessage'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
