"""cfn-archive-update-after-backing-record-deleted-out-of-band-rejected."""
from __future__ import annotations

import json
import re
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-archive-update-after-backing-record-deleted-out-of-band-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "events"]

_PATTERN = {"source": ["orders"]}
_STACK_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
})


def _template(archive_name: str, control_name: str, retention: int) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Parameters": {"BusArnA": {"Type": "String"}, "BusArnB": {"Type": "String"}},
            "Resources": {
                "Archive": {
                    "Type": "AWS::Events::Archive",
                    "Properties": {
                        "ArchiveName": archive_name,
                        "SourceArn": {"Ref": "BusArnA"},
                        "EventPattern": _PATTERN,
                        "RetentionDays": retention,
                    },
                },
                "ArchiveControl": {
                    "Type": "AWS::Events::Archive",
                    "Properties": {
                        "ArchiveName": control_name,
                        "SourceArn": {"Ref": "BusArnB"},
                        "EventPattern": _PATTERN,
                        "RetentionDays": retention,
                    },
                },
            },
        }
    )


@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:deploy", "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Updating RetentionDays on an archive with no backing record fails NotFound and rolls
    the stack back, yet the resource settles at UPDATE_COMPLETE though the archive is still
    absent, while a sibling archive on an untouched bus truly reverts to its old value.
    """
    events = ctx.client("events")
    cfn = ctx.client("cloudformation")

    bus_a_name = ctx.unique_name("sim2real-xsvc-busa-")
    bus_a_arn = events.create_event_bus(Name=bus_a_name)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus_a_name), "ResourceNotFoundException"))
    bus_b_name = ctx.unique_name("sim2real-xsvc-busb-")
    bus_b_arn = events.create_event_bus(Name=bus_b_name)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus_b_name), "ResourceNotFoundException"))

    archive_name = ctx.unique_name("sim2real-xsvc-arc-")[:48]
    control_name = ctx.unique_name("sim2real-xsvc-arcctl-")[:48]

    stack_name = ctx.unique_name("sim2real-xsvc-stk-")
    cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(archive_name, control_name, 7),
        Parameters=[
            {"ParameterKey": "BusArnA", "ParameterValue": bus_a_arn},
            {"ParameterKey": "BusArnB", "ParameterValue": bus_b_arn},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_name))
    stack = _settled_stack(cfn, stack_name)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"create ended in {stack['StackStatus']!r}"

    events.delete_archive(ArchiveName=archive_name)
    still_there = events.describe_archive(ArchiveName=control_name)
    assert still_there["RetentionDays"] == 7, (
        f"control archive {control_name!r} should still have RetentionDays 7 before the "
        f"update, got {still_there['RetentionDays']!r}"
    )

    cfn.update_stack(
        StackName=stack_name,
        TemplateBody=_template(archive_name, control_name, 30),
        Parameters=[
            {"ParameterKey": "BusArnA", "ParameterValue": bus_a_arn},
            {"ParameterKey": "BusArnB", "ParameterValue": bus_b_arn},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    stack = _settled_stack(cfn, stack_name)
    assert stack["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"updating RetentionDays on an archive with no backing record must roll back the "
        f"whole stack, got {stack['StackStatus']!r}"
    )

    evs = _events(cfn, stack_name)
    archive_failed = [
        e for e in evs if e["LogicalResourceId"] == "Archive" and e["ResourceStatus"] == "UPDATE_FAILED"
    ]
    assert len(archive_failed) == 1, f"expected exactly one Archive UPDATE_FAILED, got {archive_failed!r}"
    reason = _masked(archive_failed[0].get("ResourceStatusReason") or "")
    want_reason = (
        f'Resource handler returned message: "Archive {archive_name} does not exist. '
        '(Service: EventBridge, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)" '
        "(RequestToken: <token>, HandlerErrorCode: NotFound)"
    )
    assert reason == want_reason, (
        f"Archive UPDATE_FAILED reason {reason!r}, expected {want_reason!r}"
    )

    control_failed = [
        e for e in evs
        if e["LogicalResourceId"] == "ArchiveControl" and e["ResourceStatus"] == "UPDATE_FAILED"
    ]
    assert len(control_failed) == 1, f"expected exactly one ArchiveControl UPDATE_FAILED, got {control_failed!r}"
    assert control_failed[0].get("ResourceStatusReason") == "Resource update cancelled", (
        f"the untouched sibling's own update should be cancelled by the stack failure, "
        f"got {control_failed[0].get('ResourceStatusReason')!r}"
    )

    archive_resource = cfn.describe_stack_resource(
        StackName=stack_name, LogicalResourceId="Archive"
    )["StackResourceDetail"]
    assert archive_resource["ResourceStatus"] == "UPDATE_COMPLETE", (
        f"the rollback settles the Archive resource at UPDATE_COMPLETE even though its "
        f"backing record is gone, got {archive_resource['ResourceStatus']!r}"
    )
    assert archive_resource["PhysicalResourceId"] == archive_name, (
        f"rollback must not change the archive's physical id, got "
        f"{archive_resource['PhysicalResourceId']!r}"
    )
    err = _error(lambda: events.describe_archive(ArchiveName=archive_name))
    expected_err = ("ResourceNotFoundException", f"Archive {archive_name} does not exist.")
    assert err == expected_err, (
        f"the archive CloudFormation reports as UPDATE_COMPLETE must still be absent from "
        f"EventBridge, expected {expected_err}, got {err}"
    )

    # Positive control: the untouched sibling's rollback is a real one, not a global no-op.
    reverted = events.describe_archive(ArchiveName=control_name)
    assert reverted["RetentionDays"] == 7, (
        f"the control archive must revert to RetentionDays 7 on rollback, got "
        f"{reverted['RetentionDays']!r}"
    )


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def _events(cfn, stack_name: str) -> list[dict[str, Any]]:
    """Every stack event, oldest first (DescribeStackEvents pages newest first)."""
    newest_first = [
        e for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_name)
        for e in page["StackEvents"]
    ]
    return list(reversed(newest_first))


def _settled_stack(cfn, stack_name: str, timeout_s: float = 300.0, interval_s: float = 5.0):
    """The stack description once its status leaves every IN_PROGRESS state; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    stack = None
    while time.monotonic() < deadline:
        stack = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
        if stack["StackStatus"] in _STACK_SETTLED:
            return stack
        time.sleep(interval_s)
    status = stack["StackStatus"] if stack else None
    raise AssertionError(f"stack {stack_name} still in {status!r} after {timeout_s}s")


def _stack_status(cfn, stack_name: str):
    """The stack's status, or None once CloudFormation no longer knows the name."""
    try:
        return cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        err = exc.response["Error"]
        if (err.get("Code"), err.get("Message")) == (
            "ValidationError", f"Stack with id {stack_name} does not exist"
        ):
            return None
        raise


def _remove_stack(cfn, stack_name: str, timeout_s: float = 300.0, interval_s: float = 5.0) -> None:
    """Let any running operation finish, delete the stack, and wait until it is gone."""
    deadline = time.monotonic() + timeout_s
    status = _stack_status(cfn, stack_name)
    while status is not None and status.endswith("_IN_PROGRESS") and time.monotonic() < deadline:
        time.sleep(interval_s)
        status = _stack_status(cfn, stack_name)
    if status is None:
        return
    cfn.delete_stack(StackName=stack_name)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        status = _stack_status(cfn, stack_name)
        if status in (None, "DELETE_COMPLETE"):
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack_name} ended in DELETE_FAILED")
        time.sleep(interval_s)
    raise AssertionError(f"stack {stack_name} still {status!r} {timeout_s}s after DeleteStack")


def _masked(reason: str) -> str:
    """``reason`` with only its per-request values (Request ID, RequestToken, attempt count) masked."""
    reason = re.sub(r"Request ID: [^,;)]+", "Request ID: <id>", reason)
    reason = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", reason)
    return re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", reason)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
