"""send-message-content-type-not-enabled-on-contact-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-content-type-not-enabled-on-contact-rejected"
GROUP = "chat-messaging"
SERVICES = ["connectparticipant"]

#: The answer SendMessage gives for a content type the contact was not started with.
_NOT_ENABLED = "Specified request parameter(s) are invalid."
_MARKDOWN = "**markdown body** for the twin contacts"


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data"
)
def run(ctx) -> None:
    """SendMessage refuses text/markdown on a chat started without it in SupportedMessagingContentTypes,
    stores nothing, and accepts the identical message on a twin chat that enabled text/markdown.

    Reference: https://docs.aws.amazon.com/connect-participant/latest/APIReference/API_SendMessage.html
    """
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    instance_id = _new_instance(ctx, connect)
    flow_id = _greeting_flow(ctx, connect, instance_id)

    plain_only = _join_chat(connect, cp, instance_id, flow_id)
    with_markdown = _join_chat(
        connect, cp, instance_id, flow_id, SupportedMessagingContentTypes=["text/plain", "text/markdown"]
    )

    marker = f"plain control {uuid.uuid4()}"
    sent = cp.send_message(ContentType="text/plain", Content=marker, ConnectionToken=plain_only)
    assert sent.get("Id"), f"text/plain SendMessage on the default chat returned no Id: {sent!r}"

    refused = _refusal(
        lambda: cp.send_message(ContentType="text/markdown", Content=_MARKDOWN, ConnectionToken=plain_only)
    )
    assert refused == ("ValidationException", _NOT_ENABLED), (
        f"expected ('ValidationException', {_NOT_ENABLED!r}) for text/markdown on a text/plain-only chat, "
        f"got {refused!r}"
    )

    accepted = cp.send_message(ContentType="text/markdown", Content=_MARKDOWN, ConnectionToken=with_markdown)
    assert accepted.get("Id"), f"text/markdown SendMessage on the enabled chat returned no Id: {accepted!r}"

    twin_items = _settle(
        lambda: _transcript(cp, with_markdown),
        lambda items: any(i.get("Id") == accepted["Id"] for i in items),
        "the accepted markdown message in the enabled chat's transcript",
    )
    stored = next(i for i in twin_items if i.get("Id") == accepted["Id"])
    assert (stored.get("ContentType"), stored.get("Content")) == ("text/markdown", _MARKDOWN), (
        f"enabled chat stored {stored.get('ContentType')!r} / {stored.get('Content')!r}, "
        f"expected text/markdown / {_MARKDOWN!r}"
    )

    own_items = _settle(
        lambda: _transcript(cp, plain_only),
        lambda items: any(i.get("Content") == marker for i in items),
        "the text/plain control message in the default chat's transcript",
    )
    leaked = [i for i in own_items if i.get("Content") == _MARKDOWN or i.get("ContentType") == "text/markdown"]
    assert leaked == [], f"the refused markdown message reached the default chat's transcript: {leaked!r}"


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
        InstanceAlias=ctx.unique_name("sim2real-cpct-").lower()[:45],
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
        Name=ctx.unique_name("sim2real-cpct-flow-"),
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
