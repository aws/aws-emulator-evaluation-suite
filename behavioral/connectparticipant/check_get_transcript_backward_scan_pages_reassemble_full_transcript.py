"""get-transcript-backward-scan-pages-reassemble-full-transcript."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-transcript-backward-scan-pages-reassemble-full-transcript"
GROUP = "data-plane"
SERVICES = ["connectparticipant"]

_PAGE = 2
_MESSAGES = 5


def _wait_for(read, done, what: str, ctx, cap_s: float = 240.0):
    """Re-read until ``done(value)`` holds, bounded by the check's remaining time; raises on timeout."""
    left = ctx.time_left()
    budget_s = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _drop_instance(connect, instance_id: str) -> None:
    """Delete the instance and wait until DescribeInstance no longer finds it."""
    for attempt in range(4):
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidRequestException" or attempt == 3:
                raise
            time.sleep(2)
    deadline = time.monotonic() + 45
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the Connect instance was still described 45s after its deletion")
        time.sleep(2)


def _greeting_flow() -> str:
    """A chat flow that greets the customer once and then ends its own execution."""
    greet, finish = "a0c1e2d3-0000-4000-8000-00000000000a", "a0c1e2d3-0000-4000-8000-00000000000b"
    actions = [
        {
            "Identifier": greet,
            "Type": "MessageParticipant",
            "Parameters": {"Text": "Welcome, a transcript is being kept."},
            "Transitions": {"NextAction": finish, "Errors": [], "Conditions": []},
        },
        {"Identifier": finish, "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
    ]
    return json.dumps({"Version": "2019-10-30", "StartAction": greet, "Actions": actions})


def _open_chat(ctx):
    """A participant connection token on a chat in an instance the check owns."""
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-trpage-").lower()[:45].rstrip("-"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _drop_instance(connect, iid))
    status = _wait_for(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "instance creation",
        ctx,
    )
    assert status == "ACTIVE", f"the new instance settled in {status!r}, expected 'ACTIVE'"
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-trpage-flow-"),
        Type="CONTACT_FLOW",
        Content=_greeting_flow(),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Transcript Reader"},
        ChatDurationInMinutes=60,
    )
    conn = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )
    return cp, conn["ConnectionCredentials"]["ConnectionToken"]


def _walk(cp, token, size: int) -> list[list[str]]:
    """Ascending item ids page by page at ``size``, following each NextToken until one is empty."""
    pages: list[list[str]] = []
    marker = None
    for _ in range(25):
        kwargs = {"ConnectionToken": token, "MaxResults": size, "SortOrder": "ASCENDING"}
        if marker:
            kwargs["NextToken"] = marker
        page = cp.get_transcript(**kwargs)
        ids = [_chat_item_id(item["Id"]) for item in page["Transcript"]]
        assert len(ids) <= size, f"page {len(pages) + 1} held {len(ids)} items under MaxResults={size}"
        pages.append(ids)
        # The last page carries an empty NextToken or none at all.
        marker = page.get("NextToken")
        if not marker:
            sizes = [len(p) for p in pages]
            assert all(n == size for n in sizes[:-1]) and 1 <= sizes[-1] <= size, (
                f"pages at MaxResults={size} held {sizes!r} items; every page but the last should hold "
                f"exactly {size} and the last 1 to {size}"
            )
            return pages
    raise AssertionError(f"GetTranscript still returned a NextToken after {len(pages)} pages of {size}")


def _chat_item_id(value) -> str:
    """A chat item Id as the model bounds it: a string of 1 to 256 characters."""
    assert isinstance(value, str) and 1 <= len(value) <= 256, (
        f"a chat item Id was {type(value).__name__} of length {len(value) if isinstance(value, str) else '-'}, "
        "expected a string of 1 to 256 characters"
    )
    return value


def _whole(cp, token) -> list[str]:
    """The transcript read at the largest page size."""
    return [i for page in _walk(cp, token, 100) for i in page]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Under the default backward scan, ascending GetTranscript pages of 2 run newest first, each
    page in send order; joined in reverse they are exactly the read at 100 per page, nothing lost or
    repeated, and the walk ends on a page with an empty NextToken.
    """
    cp, token = _open_chat(ctx)
    bodies = [f"line {n} of {_MESSAGES}: {ctx.unique_name('')}" for n in range(1, _MESSAGES + 1)]
    sent = [
        _chat_item_id(cp.send_message(ConnectionToken=token, ContentType="text/plain", Content=b)["Id"])
        for b in bodies
    ]
    assert len(set(sent)) == _MESSAGES, f"SendMessage returned {len(set(sent))} distinct ids for {_MESSAGES} sends"

    _wait_for(
        lambda: len(set(sent) & set(_whole(cp, token))),
        lambda n: n == _MESSAGES,
        "every sent message in the transcript",
        ctx,
    )

    # Flow and participant events may still be landing; compare against a transcript that held
    # still across the whole paged walk.
    for _ in range(5):
        before = _whole(cp, token)
        pages = _walk(cp, token, _PAGE)
        after = _whole(cp, token)
        if before == after:
            break
    else:
        raise AssertionError(
            f"the transcript kept changing across five paged walks; last {len(before)} then {len(after)} items"
        )

    joined = [i for page in reversed(pages) for i in page]
    assert len(before) > _PAGE * 2, f"the transcript held {len(before)} items, too few to span three pages"
    assert len(pages) >= 3, f"{len(before)} items at MaxResults={_PAGE} came back in {len(pages)} page(s)"
    assert len(joined) == len(set(joined)), (
        f"{len(joined) - len(set(joined))} item(s) appeared on more than one page"
    )
    layout = [[before.index(i) if i in before else -1 for i in page] for page in pages]
    assert layout[0][-1:] == [len(before) - 1], (
        f"the first page did not end with the newest item; pages as positions of the full read {layout!r}"
    )
    assert joined == before, (
        f"the pages joined in reverse differ from the {len(before)} items read at 100 per page; "
        f"pages as positions of the full read {layout!r}"
    )
    assert [before.index(i) for i in sent] == sorted(before.index(i) for i in sent), (
        f"the ascending read holds the sent messages at positions {[before.index(i) for i in sent]!r}, "
        "not in the order they were sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
