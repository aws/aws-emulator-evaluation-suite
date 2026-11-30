"""task-contact-segment-lookup-not-found."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-contact-segment-lookup-not-found"
GROUP = "real-contact-lookup"
SERVICES = ["connect-contact-lens"]

ANALYSIS_ABSENT = "Real-time contact analysis not found."
ROUTING_FLOW = "Sample queue configurations flow"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(fn):
    """The error ``fn`` raises as ``(code, message, http status)``; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        body = exc.response["Error"]
        return body["Code"], body.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"segment lookup for a task contact succeeded: {answer!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s``, cut to the time left less ``reserve_s`` but never under half the time left."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A task contact is never analysed as voice: its real-time segment lookup answers
    ResourceNotFoundException (404), though DescribeContact finds the TASK contact.
    """
    connect = ctx.client("connect")
    lens = ctx.client("connect-contact-lens")

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cl-task-"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id = made["Id"]
    ctx.on_cleanup(
        _teardown(lambda: connect.delete_instance(InstanceId=instance_id), "ResourceNotFoundException")
    )

    cap_s = 400.0
    timeout_s = _budget_s(ctx, cap_s, 120.0)
    deadline = time.monotonic() + timeout_s
    while True:
        state = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if state == "ACTIVE":
            break
        assert state == "CREATION_IN_PROGRESS", f"new instance reached {state!r} instead of ACTIVE"
        if time.monotonic() >= deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    f"new instance still {state!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"new instance was still {state!r} at the deadline")
        time.sleep(2)

    flow_ids = []
    for page in connect.get_paginator("list_contact_flows").paginate(
        InstanceId=instance_id, ContactFlowTypes=["CONTACT_FLOW"]
    ):
        flow_ids += [f["Id"] for f in page["ContactFlowSummaryList"] if f["Name"] == ROUTING_FLOW]
    assert len(flow_ids) == 1, f"a new instance should hold one {ROUTING_FLOW!r}, got {flow_ids!r}"

    task = connect.start_task_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_ids[0],
        Name="sim2real follow-up task",
        Description="Task contact with no voice leg",
    )
    task_id = task["ContactId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.stop_contact(ContactId=task_id, InstanceId=instance_id),
            "ContactNotFoundException",
            "InvalidRequestException",
        )
    )

    # Control: the id is a live TASK contact of this instance.
    seen = connect.describe_contact(InstanceId=instance_id, ContactId=task_id)["Contact"]
    assert (seen["Id"], seen["Channel"]) == (task_id, "TASK"), (
        f"DescribeContact did not return the task contact: {seen.get('Channel')!r}"
    )

    answer = _refused_with(
        lambda: lens.list_realtime_contact_analysis_segments(
            InstanceId=instance_id, ContactId=task_id, MaxResults=1
        )
    )
    assert answer == ("ResourceNotFoundException", ANALYSIS_ABSENT, 404), (
        f"segment lookup for the task contact answered {answer!r}"
    )

    # The refusal leaves the contact readable as the same TASK contact.
    after = connect.describe_contact(InstanceId=instance_id, ContactId=task_id)["Contact"]
    assert (after["Id"], after["Channel"]) == (task_id, "TASK"), (
        f"the task contact read differently after the lookup: {after.get('Channel')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
