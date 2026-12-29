"""describe-view-token-rejected-on-another-chat."""
from __future__ import annotations

import json
import re
import ssl
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-view-token-rejected-on-another-chat"
GROUP = "views"
SERVICES = ["connectparticipant"]

_INTERACTIVE = "application/vnd.amazonaws.connect.message.interactive"
_INTERACTIVE_REPLY = "application/vnd.amazonaws.connect.message.interactive.response"
_TEMPLATE = {
    "Head": {"Title": "Order check", "Configuration": {"Layout": {"Columns": ["12"]}}},
    "Body": [{"_id": "confirm_order", "Type": "Button", "Props": {"Action": "Confirm"}, "Content": ["Looks right"]}],
}
_LATER = {
    "Head": {"Title": "Order recheck", "Configuration": {"Layout": {"Columns": ["12"]}}},
    "Body": [{"_id": "reject_order", "Type": "Button", "Props": {"Action": "Reject"}, "Content": ["Not right"]}],
}
_DRAFT = {
    "Head": {"Title": "Order hold", "Configuration": {"Layout": {"Columns": ["12"]}}},
    "Body": [{"_id": "hold_order", "Type": "Button", "Props": {"Action": "Hold"}, "Content": ["Wait"]}],
}
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Show view step that pins an earlier view version posts the chat customer a view token that DescribeView
    resolves to the view's latest published content, neither the pinned version nor a saved draft; the token is
    refused on another chat's connection, which resolves its own token to the same content.

    Reference: https://docs.aws.amazon.com/connect-participant/latest/APIReference/API_DescribeView.html
    """
    import websocket

    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    instance_id = _new_instance(ctx, connect)
    view = _published_view(ctx, connect, instance_id)
    flow_id = _show_view_flow(ctx, connect, instance_id, view)

    first = _customer(ctx, websocket, connect, cp, instance_id, flow_id)
    shown = _view_message(cp, first)
    assert (shown.get("templateType"), shown["content"].get("viewId")) == ("ViewResource", view["arn"]), (
        f"the interactive item should name the shown view by its ARN, got {shown!r}"
    )
    first_token = shown["content"].get("viewToken")
    assert isinstance(first_token, str) and 1 <= len(first_token) <= 1000, (
        f"the interactive item should carry a 1-1000 character viewToken, got {first_token!r}"
    )
    own = cp.describe_view(ViewToken=first_token, ConnectionToken=first)["View"]
    assert _summary(own) == _expected(view), f"DescribeView on the showing chat answered {_summary(own)!r}"

    second = _customer(ctx, websocket, connect, cp, instance_id, flow_id)
    second_token = _view_message(cp, second)["content"].get("viewToken")
    assert isinstance(second_token, str) and 1 <= len(second_token) <= 1000, (
        f"the second chat's interactive item should carry a 1-1000 character viewToken, got {second_token!r}"
    )
    assert second_token != first_token, "each chat should be handed its own viewToken, got the same token twice"
    crossed = _refusal(lambda: cp.describe_view(ViewToken=first_token, ConnectionToken=second))
    assert crossed == ("AccessDeniedException", "Access denied"), (
        f"another chat's view token should be refused on this connection, got {crossed!r}"
    )
    theirs = cp.describe_view(ViewToken=second_token, ConnectionToken=second)["View"]
    assert _summary(theirs) == _expected(view), f"DescribeView on the second chat's own token answered {_summary(theirs)!r}"
    again = cp.describe_view(ViewToken=first_token, ConnectionToken=first)["View"]
    assert _summary(again) == _expected(view), f"the first token stopped resolving on its own chat: {_summary(again)!r}"


def _expected(view: dict) -> tuple:
    """The view's latest published content; the pinned version holds _TEMPLATE and the saved draft _DRAFT."""
    return view["name"], _LATER, ["Reject"]


def _summary(got: dict) -> tuple:
    """(name, parsed template, actions) of a participant DescribeView answer."""
    content = got.get("Content") or {}
    template = content.get("Template")
    return got.get("Name"), json.loads(template) if template else None, content.get("Actions")


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(call) -> tuple:
    """(code, message) of the refused call; a call that succeeds raises, quoting its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call should have been refused, but it answered {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _code(exc) in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    """A TLS context that follows the target's verify setting."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _poll(read, done, what: str, budget_s: float = 120.0):
    """read() until done(value); raises naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen in {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _gone(connect, instance_id: str) -> None:
    """Delete the instance and wait until DescribeInstance answers not-found."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240.0
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the instance still describes 240 s after DeleteInstance")
        time.sleep(2)


def _new_instance(ctx, connect) -> str:
    """A fresh Connect-managed instance, ACTIVE, deleted at the end."""
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpv-").lower()[:40],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda i=instance_id: _gone(connect, i))
    assert isinstance(instance_id, str) and re.fullmatch(_UUID, instance_id), (
        f"CreateInstance should answer a UUID instance id, got {instance_id!r}"
    )
    status = _poll(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "the instance leaving CREATION_IN_PROGRESS",
        300.0,
    )
    assert status == "ACTIVE", f"the new instance ended {status!r}, not ACTIVE"
    return instance_id


def _published_view(ctx, connect, instance_id: str) -> dict:
    """A customer-managed view whose numbered version holds a Confirm button, whose latest published content
    holds a Reject button and whose saved draft holds a Hold button."""
    name = ctx.unique_name("sim2real-cpv-view-")
    created = connect.create_view(
        InstanceId=instance_id,
        Name=name,
        Status="PUBLISHED",
        Content={"Template": json.dumps(_TEMPLATE), "Actions": ["Confirm"]},
        Tags={"sim2real": CHECK},
    )["View"]
    view_id = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda v=view_id: connect.delete_view(InstanceId=instance_id, ViewId=v), "ResourceNotFoundException")
    )
    assert isinstance(view_id, str) and re.fullmatch(r"[a-zA-Z0-9_\-]{1,500}", view_id), (
        f"CreateView should answer a view id of letters, digits, '_' and '-', got {view_id!r}"
    )
    arn = created["Arn"]
    want_arn = rf"arn:aws:connect:{ctx.region}:{ctx.account}:instance/{instance_id}/view/{re.escape(view_id)}"
    assert isinstance(arn, str) and re.fullmatch(want_arn, arn), (
        f"CreateView should answer the view's ARN under this instance, got one of {len(str(arn))} characters"
    )
    version = connect.create_view_version(InstanceId=instance_id, ViewId=view_id)["View"].get("Version")
    assert isinstance(version, int) and version >= 1, f"CreateViewVersion should number the version, got {version!r}"
    connect.update_view_content(
        InstanceId=instance_id,
        ViewId=view_id,
        Status="PUBLISHED",
        Content={"Template": json.dumps(_LATER), "Actions": ["Reject"]},
    )
    connect.update_view_content(
        InstanceId=instance_id,
        ViewId=view_id,
        Status="SAVED",
        Content={"Template": json.dumps(_DRAFT), "Actions": ["Hold"]},
    )
    # A content update may reach the view's aliases after UpdateViewContent returns.
    _poll(
        lambda: connect.describe_view(InstanceId=instance_id, ViewId=f"{view_id}:$LATEST")["View"],
        lambda v: _summary(v)[1:] == (_LATER, ["Reject"]),
        "the published content on the view's $LATEST alias",
        60.0,
    )
    _poll(
        lambda: connect.describe_view(InstanceId=instance_id, ViewId=f"{view_id}:$SAVED")["View"],
        lambda v: _summary(v)[1:] == (_DRAFT, ["Hold"]),
        "the saved draft on the view's $SAVED alias",
        60.0,
    )
    pinned = connect.describe_view(InstanceId=instance_id, ViewId=f"{view_id}:{version}")["View"]
    assert (pinned.get("Version"), _summary(pinned)[1:]) == (version, (_TEMPLATE, ["Confirm"])), (
        f"version {version} of the view reads Version {pinned.get('Version')!r}, content {_summary(pinned)!r}"
    )
    return {"arn": arn, "name": name, "version": version}


def _show_view_flow(ctx, connect, instance_id: str, view: dict) -> str:
    """A flow that shows the view to the chat customer and ends the chat once it is answered or fails."""
    show = {
        "Identifier": "show",
        "Type": "ShowView",
        "Parameters": {
            "ViewResource": {"Id": view["arn"], "Version": str(view["version"])},
            "InvocationTimeLimitSeconds": "600",
            "ViewData": {},
        },
        "Transitions": {
            "NextAction": "bye",
            "Conditions": [{"NextAction": "bye", "Condition": {"Operator": "Equals", "Operands": ["Confirm"]}}],
            "Errors": [
                {"NextAction": "bye", "ErrorType": e} for e in ("NoMatchingError", "NoMatchingCondition", "TimeLimitExceeded")
            ],
        },
    }
    bye = {"Identifier": "bye", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}}
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpv-flow-"),
        Type="CONTACT_FLOW",
        Content=json.dumps({"Version": "2019-10-30", "StartAction": "show", "Actions": [show, bye]}),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]
    ctx.on_cleanup(
        _teardown(
            lambda f=flow_id: connect.delete_contact_flow(InstanceId=instance_id, ContactFlowId=f),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(flow_id, str) and re.fullmatch(_UUID, flow_id), (
        f"CreateContactFlow should answer a UUID flow id, got {flow_id!r}"
    )
    return flow_id


def _customer(ctx, websocket, connect, cp, instance_id: str, flow_id: str) -> str:
    """A chat that accepts interactive messages, its customer subscribed on the websocket; the connection token."""
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "sim2real-viewer"},
        SupportedMessagingContentTypes=["text/plain", _INTERACTIVE, _INTERACTIVE_REPLY],
        ChatDurationInMinutes=60,
    )
    ctx.on_cleanup(
        _teardown(
            lambda c=chat["ContactId"]: connect.stop_contact(InstanceId=instance_id, ContactId=c),
            "ContactNotFoundException",
        )
    )
    assert isinstance(chat["ContactId"], str) and re.fullmatch(_UUID, chat["ContactId"]), (
        f"StartChatContact should answer a UUID ContactId, got {chat['ContactId']!r}"
    )
    participant_token = chat["ParticipantToken"]
    assert isinstance(participant_token, str) and 1 <= len(participant_token) <= 1000, (
        f"StartChatContact should answer a 1-1000 character ParticipantToken, got {len(str(participant_token))}"
    )
    creds = cp.create_participant_connection(
        ParticipantToken=participant_token, Type=["WEBSOCKET", "CONNECTION_CREDENTIALS"]
    )
    connection_token = creds["ConnectionCredentials"]["ConnectionToken"]
    assert isinstance(connection_token, str) and 1 <= len(connection_token) <= 1000, (
        f"CreateParticipantConnection should answer a 1-1000 character ConnectionToken, got {len(str(connection_token))}"
    )
    # The flow starts once the customer subscribes on the chat's websocket.
    sock = websocket.create_connection(
        ctx.endpoint_url(creds["Websocket"]["Url"]), timeout=20, sslopt={"context": _ssl_context(ctx.http_verify)}
    )
    ctx.on_cleanup(sock.close)
    sock.send(json.dumps({"topic": "aws/subscribe", "content": {"topics": ["aws/chat"]}}))
    ack = json.loads(sock.recv())
    assert ack == {"topic": "aws/subscribe", "content": {"status": "success", "topics": ["aws/chat"]}}, (
        f"the chat subscription was answered with {ack!r}"
    )
    return connection_token


def _view_message(cp, token: str) -> dict:
    """The parsed content of the chat's one interactive transcript item."""
    items = _poll(
        lambda: [i for i in _transcript(cp, token) if i.get("ContentType") == _INTERACTIVE],
        bool,
        "the Show view item in the transcript",
    )
    assert len(items) == 1, f"the chat should hold one interactive item, got {len(items)}"
    shown = json.loads(items[0]["Content"])
    assert isinstance(shown.get("data", {}).get("content"), dict), f"the interactive item carried {shown!r}"
    return {"templateType": shown.get("templateType"), "content": shown["data"]["content"]}


def _transcript(cp, token: str) -> list:
    """Every transcript item, oldest first, across all pages."""
    items, kwargs = [], {"ConnectionToken": token, "SortOrder": "ASCENDING", "MaxResults": 100}
    while True:
        page = cp.get_transcript(**kwargs)
        items += page["Transcript"]
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
