"""unissued-next-token-on-chat-contact-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unissued-next-token-on-chat-contact-rejected"
GROUP = "pagination"
SERVICES = ["connect-contact-lens"]

NO_SESSION = "Real-time contact analysis not found."
BLANK_TOKEN = (
    'Invalid request body: [ECMA 262 regex ".*\\S.*" does not match input string " ", '
    'format attribute "int32" not supported]'
)

# A flow whose only block ends the chat, so the contact needs no agent or queue.
HANGUP_FLOW = {
    "Version": "2019-10-30",
    "StartAction": "hangup",
    "Actions": [{"Identifier": "hangup", "Type": "DisconnectParticipant", "Parameters": {},
                 "Transitions": {}}],
}


def _refusal(call):
    """The (code, message) of call's ClientError; a call that succeeds fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _until_active(connect, instance_id, budget_s=300.0):
    """Poll DescribeInstance until the new instance is ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status == "ACTIVE":
            return
        assert status == "CREATION_IN_PROGRESS", f"instance went to {status!r}, not ACTIVE"
        assert time.monotonic() < deadline, f"instance still {status!r} after {budget_s:.0f}s"
        time.sleep(2)


def _drop_instance(connect, instance_id):
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_flow(connect, instance_id, flow_id):
    try:
        connect.delete_contact_flow(InstanceId=instance_id, ContactFlowId=flow_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing a live chat contact's real-time segments is ResourceNotFoundException with no token
    and with a well-formed unissued NextToken, while a blank NextToken is InvalidRequestException.

    Reference: https://docs.aws.amazon.com/contact-lens/latest/APIReference/API_ListRealtimeContactAnalysisSegments.html
    """
    connect = ctx.client("connect")
    lens = ctx.client("connect-contact-lens")
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cl-tok"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _drop_instance(connect, iid))
    _until_active(connect, instance_id)

    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-hangup"),
        Type="CONTACT_FLOW",
        Content=json.dumps(HANGUP_FLOW),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]
    ctx.on_cleanup(lambda fid=flow_id: _drop_flow(connect, instance_id, fid))

    contact_id = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Customer"},
    )["ContactId"]

    # Positive control: the contact the refusals name exists in this instance, on the chat channel.
    contact = connect.describe_contact(InstanceId=instance_id, ContactId=contact_id)["Contact"]
    assert contact["Id"] == contact_id, f"DescribeContact returned another contact: {contact!r}"
    assert contact["Channel"] == "CHAT", f"expected Channel 'CHAT', got {contact['Channel']!r}"
    assert contact["InitiationMethod"] == "API", (
        f"expected InitiationMethod 'API', got {contact['InitiationMethod']!r}"
    )

    first = _refusal(lambda: lens.list_realtime_contact_analysis_segments(
        InstanceId=instance_id, ContactId=contact_id, MaxResults=10))
    assert first == ("ResourceNotFoundException", NO_SESSION), (
        f"first page of a chat contact: expected the no-session refusal, got {first!r}"
    )

    unissued = base64.b64encode(json.dumps({"page": 2, "contact": contact_id}).encode()).decode()
    paged = _refusal(lambda: lens.list_realtime_contact_analysis_segments(
        InstanceId=instance_id, ContactId=contact_id, MaxResults=10, NextToken=unissued))
    assert paged == ("ResourceNotFoundException", NO_SESSION), (
        f"unissued NextToken on a chat contact: expected the no-session refusal, got {paged!r}"
    )

    # The token is read, not ignored: one that breaks its pattern is refused before the lookup.
    blank = _refusal(lambda: lens.list_realtime_contact_analysis_segments(
        InstanceId=instance_id, ContactId=contact_id, MaxResults=10, NextToken=" "))
    assert blank == ("InvalidRequestException", BLANK_TOKEN), (
        f"blank NextToken on a chat contact: expected the pattern refusal, got {blank!r}"
    )

    # The refused reads leave the contact as it was: still the same chat contact.
    again = connect.describe_contact(InstanceId=instance_id, ContactId=contact_id)["Contact"]
    assert (again["Id"], again["Channel"]) == (contact_id, "CHAT"), (
        f"contact changed after the refused reads: {again.get('Channel')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
