"""get-authentication-url-without-authentication-session-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-authentication-url-without-authentication-session-rejected"
GROUP = "chat-authentication"
SERVICES = ["connectparticipant"]

#: The answer GetAuthenticationUrl gives when the chat has no such authentication session.
_NO_SESSION = "Specified request parameter(s) are invalid."
#: The answer it gives for the same request once the participant's connection has ended.
_ENDED = "Access denied"


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data"
)
def run(ctx) -> None:
    """GetAuthenticationUrl on a live connection refuses a session id no authentication issued with a
    ValidationException; the same request after the participant disconnects is denied access instead.

    Reference: https://docs.aws.amazon.com/connect-participant/latest/APIReference/API_GetAuthenticationUrl.html
    """
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    instance_id = _new_instance(ctx, connect)
    token = _join_chat(connect, cp, instance_id, _greeting_flow(ctx, connect, instance_id))

    before = f"before the lookup {uuid.uuid4()}"
    assert cp.send_message(ContentType="text/plain", Content=before, ConnectionToken=token).get("Id"), (
        "the control SendMessage on the fresh connection returned no Id"
    )

    unissued = str(uuid.uuid4())

    def lookup():
        return cp.get_authentication_url(
            SessionId=unissued, RedirectUri="https://example.com/signed-in", ConnectionToken=token
        )

    refused = _refusal(lookup)
    assert refused == ("ValidationException", _NO_SESSION), (
        f"expected ('ValidationException', {_NO_SESSION!r}) for a session id the chat never issued, "
        f"got {refused!r}"
    )

    after = f"after the lookup {uuid.uuid4()}"
    assert cp.send_message(ContentType="text/plain", Content=after, ConnectionToken=token).get("Id"), (
        "SendMessage after the refused lookup returned no Id"
    )
    items = _settle(
        lambda: _transcript(cp, token),
        lambda got: {before, after} <= {i.get("Content") for i in got},
        "both control messages in the transcript",
    )
    order = [i.get("Content") for i in items if i.get("Content") in (before, after)]
    assert order == [before, after], f"expected the two control messages once each in send order, got {order!r}"
    auth_items = [i for i in items if "authentication" in (i.get("ContentType") or "")]
    assert auth_items == [], f"a refused lookup left authentication items in the transcript: {auth_items!r}"

    # The identical request with a connection that has ended fails on the token, not on the session id.
    cp.disconnect_participant(ClientToken=str(uuid.uuid4()), ConnectionToken=token)
    denied = _refusal(lookup)
    assert denied == ("AccessDeniedException", _ENDED), (
        f"expected ('AccessDeniedException', {_ENDED!r}) once the participant disconnected, got {denied!r}"
    )


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


def _settle(read, done, what, budget_s=120.0):
    """Poll ``read`` until ``done`` holds on its value; raise naming ``what`` when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not appear within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _transcript(cp, token):
    """Every item of the chat's transcript, oldest first, across pages."""
    items, kwargs = [], {"ConnectionToken": token, "SortOrder": "ASCENDING", "MaxResults": 100}
    while True:
        page = cp.get_transcript(**kwargs)
        items.extend(page.get("Transcript", []))
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


def _retire_instance(connect, instance_id, budget_s=300.0):
    """Delete the instance and wait until DescribeInstance no longer finds it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A just-created instance answers InvalidRequestException until it settles.
            if code != "InvalidRequestException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"Connect instance still present {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _new_instance(ctx, connect):
    """A CONNECT_MANAGED instance of this check's own, ACTIVE, deleted at the end."""
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpau-").lower()[:45],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _retire_instance(connect, iid))
    status = _settle(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "the instance leaving CREATION_IN_PROGRESS",
        budget_s=300.0,
    )
    assert status == "ACTIVE", f"Connect instance ended {status!r}, expected ACTIVE"
    return instance_id


def _greeting_flow(ctx, connect, instance_id):
    """A published flow that greets the customer and ends its own part; the chat stays open."""
    greet, leave = str(uuid.uuid4()), str(uuid.uuid4())
    content = {
        "Version": "2019-10-30",
        "StartAction": greet,
        "Actions": [
            {
                "Identifier": greet,
                "Type": "MessageParticipant",
                "Parameters": {"Text": "Welcome to the chat."},
                "Transitions": {"NextAction": leave, "Errors": [], "Conditions": []},
            },
            {"Identifier": leave, "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
        ],
    }
    return connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpau-flow-"),
        Type="CONTACT_FLOW",
        Content=json.dumps(content),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]


def _join_chat(connect, cp, instance_id, flow_id, **chat_options):
    """Start a chat on the flow and return the customer's connection token."""
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Customer"},
        ChatDurationInMinutes=60,
        **chat_options,
    )
    joined = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )
    return joined["ConnectionCredentials"]["ConnectionToken"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
