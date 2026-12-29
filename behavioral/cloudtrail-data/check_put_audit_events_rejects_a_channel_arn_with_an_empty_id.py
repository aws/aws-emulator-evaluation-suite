"""put-audit-events-rejects-a-channel-arn-with-an-empty-id."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-audit-events-rejects-a-channel-arn-with-an-empty-id"
GROUP = "channel-resolution"
SERVICES = ["cloudtrail-data"]


def _code_and_message(send):
    """The refusal ``send()`` draws, as (code, message); an accepted request fails the check."""
    try:
        accepted = send()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"expected a refusal, PutAuditEvents answered {accepted!r}")


def _events(ctx) -> list[dict]:
    body = {
        "version": "1.0",
        "userIdentity": {"type": "Operator", "principalId": "badge-reader-7"},
        "eventSource": "doors.example.net",
        "eventName": "OpenDoor",
        "eventTime": "2026-05-03T17:45:00Z",
        "UID": str(uuid.uuid4()),
        "recipientAccountId": ctx.account,
    }
    return [{"id": f"door-{uuid.uuid4().hex[:16]}", "eventData": json.dumps(body)}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A channel ARN ending in channel/ with no id is malformed and refused as InvalidChannelARN,
    while the same ARN completed with an id is a valid ARN that resolves to ChannelNotFound.
    """
    ctd = ctx.client("cloudtrail-data")
    head = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:channel/"

    complete = head + str(uuid.uuid4())
    code, message = _code_and_message(
        lambda: ctd.put_audit_events(channelArn=complete, auditEvents=_events(ctx))
    )
    assert code == "ChannelNotFound", (
        f"a channel ARN with an id answered {code!r} ({message!r}), expected ChannelNotFound"
    )
    assert message == f"The channel {complete} could not be found.", (
        f"unexpected not-found message: {message!r}"
    )

    code, message = _code_and_message(
        lambda: ctd.put_audit_events(channelArn=head, auditEvents=_events(ctx))
    )
    assert code == "InvalidChannelARN", (
        f"a channel ARN with an empty id answered {code!r} ({message!r}), expected InvalidChannelARN"
    )
    assert message == "The specified channel ARN is not a valid channel ARN.", (
        f"unexpected malformed-ARN message for the empty id: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
