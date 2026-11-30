"""chat-contact-has-no-voice-analysis-before-or-after-stop."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chat-contact-has-no-voice-analysis-before-or-after-stop"
GROUP = "real-contact-lookup"
SERVICES = ["connect-contact-lens"]

ANALYSIS_ABSENT = "Real-time contact analysis not found."
FLOW_NAME = "Sample inbound flow (first contact experience)"


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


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


def _refusal(fn):
    """``(code, message, http status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the segment lookup to be refused, it returned {result!r}")


def _await_active(connect, instance_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status == "ACTIVE":
            return
        assert status == "CREATION_IN_PROGRESS", f"instance went to {status!r}, not ACTIVE"
        assert time.monotonic() < deadline, f"instance still {status!r} after {budget_s:.0f}s"
        time.sleep(2)


def _flow_id(connect, instance_id: str, name: str) -> str:
    found = []
    pages = connect.get_paginator("list_contact_flows").paginate(
        InstanceId=instance_id, ContactFlowTypes=["CONTACT_FLOW"]
    )
    for page in pages:
        found += [f for f in page["ContactFlowSummaryList"] if f["Name"] == name]
    assert len(found) == 1, f"expected one flow named {name!r} on a new instance, found {found!r}"
    return found[0]["Id"]


@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:data", "dp:api"
)
def run(ctx) -> None:
    """A chat contact that DescribeContact finds has no voice real-time analysis: the segment
    lookup answers ResourceNotFoundException (404) while the chat is open and after it ends.
    """
    connect = ctx.client("connect")
    lens = ctx.client("connect-contact-lens")

    instance = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cl-chat-"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id = instance["Id"]
    ctx.on_cleanup(
        _teardown(lambda: connect.delete_instance(InstanceId=instance_id), "ResourceNotFoundException")
    )
    _await_active(connect, instance_id, min(400.0, _wait_budget(ctx, 120)))

    flow_id = _flow_id(connect, instance_id, FLOW_NAME)
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Chat customer"},
    )
    contact_id = chat["ContactId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.stop_contact(ContactId=contact_id, InstanceId=instance_id),
            "ContactNotFoundException",
            "InvalidRequestException",
        )
    )

    # Control: the same id under the same instance names a real chat contact.
    contact = connect.describe_contact(InstanceId=instance_id, ContactId=contact_id)["Contact"]
    assert contact["Id"] == contact_id, f"DescribeContact returned a different contact: {contact!r}"
    assert contact["Channel"] == "CHAT", f"contact channel is {contact['Channel']!r}, not CHAT"

    open_answer = _refusal(
        lambda: lens.list_realtime_contact_analysis_segments(
            InstanceId=instance_id, ContactId=contact_id
        )
    )
    assert open_answer == ("ResourceNotFoundException", ANALYSIS_ABSENT, 404), (
        f"segment lookup on the open chat answered {open_answer!r}"
    )

    connect.stop_contact(ContactId=contact_id, InstanceId=instance_id)
    deadline = time.monotonic() + min(120.0, _wait_budget(ctx, 90))
    while True:
        ended = connect.describe_contact(InstanceId=instance_id, ContactId=contact_id)["Contact"]
        if ended.get("DisconnectTimestamp"):
            break
        assert time.monotonic() < deadline, "the stopped chat never recorded a DisconnectTimestamp"
        time.sleep(2)

    ended_answer = _refusal(
        lambda: lens.list_realtime_contact_analysis_segments(
            InstanceId=instance_id, ContactId=contact_id, MaxResults=100
        )
    )
    assert ended_answer == ("ResourceNotFoundException", ANALYSIS_ABSENT, 404), (
        f"segment lookup on the ended chat answered {ended_answer!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
