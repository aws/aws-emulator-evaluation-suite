"""get-transcript-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-transcript-unissued-next-token-rejected"
GROUP = "data-plane"
SERVICES = ["connectparticipant"]

# Well formed for the NextToken member (1-1000 characters) but never handed out by GetTranscript.
_FORGED = "c2ltMnJlYWwtdW5pc3N1ZWQtcGFnZS1tYXJrZXI="
_EXPECTED = ("ValidationException", "Specified request parameter(s) are invalid.")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _bounded_str(value, what: str, top: int) -> str:
    """``value`` as the model bounds it: a string of 1 to ``top`` characters."""
    assert isinstance(value, str) and 1 <= len(value) <= top, (
        f"{what} was {type(value).__name__} of length {len(value) if isinstance(value, str) else '-'}, "
        f"expected a string of 1 to {top} characters"
    )
    return value


def _tampered(issued: str) -> str:
    """The issued token with its middle character swapped for another of the same alphabet."""
    mid = len(issued) // 2
    swap = "B" if issued[mid] == "A" else "A"
    return issued[:mid] + swap + issued[mid + 1 :]


def _until(read, done, what: str, ctx, cap_s: float = 240.0):
    """Repeat ``read`` until ``done`` accepts its value, within the check's remaining time."""
    left = ctx.time_left()
    budget_s = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(2)


def _remove_instance(connect, instance_id: str) -> None:
    """DeleteInstance, then wait for DescribeInstance to answer ResourceNotFoundException."""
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
            raise AssertionError("DescribeInstance still found the instance 45s after DeleteInstance")
        time.sleep(2)


def _flow() -> str:
    hello, bye = "5e1f0c3a-1111-4222-8333-0000000000c1", "5e1f0c3a-1111-4222-8333-0000000000c2"
    return json.dumps(
        {
            "Version": "2019-10-30",
            "StartAction": hello,
            "Actions": [
                {
                    "Identifier": hello,
                    "Type": "MessageParticipant",
                    "Parameters": {"Text": "Thanks for reaching out."},
                    "Transitions": {"NextAction": bye, "Errors": [], "Conditions": []},
                },
                {"Identifier": bye, "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
            ],
        }
    )


def _chat_token(ctx):
    """A connection token for a customer on a chat in the check's own Connect instance."""
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-trtok-").lower()[:45].rstrip("-"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _remove_instance(connect, iid))
    status = _until(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "the instance to finish creating",
        ctx,
    )
    assert status == "ACTIVE", f"instance creation ended in {status!r}, not 'ACTIVE'"
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-trtok-flow-"),
        Type="CONTACT_FLOW",
        Content=_flow(),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]
    started = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Page Token Tester"},
        ChatDurationInMinutes=60,
    )
    creds = cp.create_participant_connection(
        ParticipantToken=started["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )["ConnectionCredentials"]
    return cp, creds["ConnectionToken"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTranscript refuses a NextToken it never issued, arbitrary or the issued one with a character
    altered, with ValidationException, while the token it did issue for the same request reads the
    next page both before and after the refusals.
    """
    cp, token = _chat_token(ctx)
    sent = [
        _bounded_str(
            cp.send_message(ConnectionToken=token, ContentType="text/plain", Content=f"entry {n} {ctx.unique_name('')}")["Id"],
            "a SendMessage Id",
            256,
        )
        for n in range(3)
    ]

    def everything():
        return [_bounded_str(i["Id"], "a transcript item Id", 256) for i in cp.get_transcript(ConnectionToken=token, MaxResults=100, SortOrder="ASCENDING")["Transcript"]]

    _until(lambda: len(set(sent) & set(everything())), lambda n: n == len(sent), "the sent messages to reach the transcript", ctx)

    first = cp.get_transcript(ConnectionToken=token, MaxResults=1, SortOrder="ASCENDING")
    issued = _bounded_str(first.get("NextToken"), "the NextToken of a one-item page over at least 3 items", 1000)
    first_ids = [_bounded_str(i["Id"], "a transcript item Id", 256) for i in first["Transcript"]]

    def next_page(marker):
        return cp.get_transcript(ConnectionToken=token, MaxResults=1, SortOrder="ASCENDING", NextToken=marker)

    second_ids = [_bounded_str(i["Id"], "a transcript item Id", 256) for i in next_page(issued)["Transcript"]]
    assert len(second_ids) == 1 and second_ids[0] not in first_ids, (
        f"the issued NextToken gave {len(second_ids)} item(s), repeating the first page: {bool(set(second_ids) & set(first_ids))}"
    )

    assert _FORGED != issued, "the fabricated token happens to equal the issued one"
    got = _refusal(lambda: next_page(_FORGED))
    assert got == _EXPECTED, f"an unissued NextToken drew {got!r}, expected {_EXPECTED!r}"

    # A token shaped like the issued one, differing in one character, is refused the same way.
    altered = _tampered(issued)
    assert altered != issued and len(altered) == len(issued), "the altered token should differ from the issued one in one character"
    got = _refusal(lambda: next_page(altered))
    assert got == _EXPECTED, f"the issued NextToken with one character altered drew {got!r}, expected {_EXPECTED!r}"

    again = [i["Id"] for i in next_page(issued)["Transcript"]]
    assert again == second_ids, (
        f"after the refusal the issued NextToken read {len(again)} item(s), the same page as before: {again == second_ids}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
