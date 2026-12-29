"""put-audit-events-channel-arn-in-another-region-is-not-found."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-audit-events-channel-arn-in-another-region-is-not-found"
GROUP = "channel-resolution"
SERVICES = ["cloudtrail-data"]


def _refusal(call):
    """(code, message, HTTP status) of the ClientError ``call`` raises; success is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response["Error"]
        return (
            error.get("Code"),
            error.get("Message") or "",
            exc.response["ResponseMetadata"].get("HTTPStatusCode"),
        )
    raise AssertionError(f"PutAuditEvents was expected to be refused but answered {answer!r}")


def _one_event(ctx) -> list[dict]:
    payload = {
        "version": "1.0",
        "userIdentity": {"type": "ApplicationUser", "principalId": "region-probe-user"},
        "eventSource": "orders.example.com",
        "eventName": "ShipOrder",
        "eventTime": "2026-03-01T12:00:00Z",
        "UID": f"region-probe-{uuid.uuid4().hex}",
        "recipientAccountId": ctx.account,
    }
    return [{"id": f"region-probe-{uuid.uuid4().hex[:12]}", "eventData": json.dumps(payload)}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A channel ARN whose Region differs from the endpoint's is still a valid channel ARN: it is
    looked up and refused as ChannelNotFound naming that ARN, exactly as a same-Region absent one.
    """
    ctd = ctx.client("cloudtrail-data")
    elsewhere = "us-east-2" if ctx.region == "us-east-1" else "us-east-1"
    channel_id = str(uuid.uuid4())

    local_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:channel/{channel_id}"
    code, message, status = _refusal(
        lambda: ctd.put_audit_events(channelArn=local_arn, auditEvents=_one_event(ctx))
    )
    assert (code, status) == ("ChannelNotFound", 400), (
        f"an absent same-Region channel answered {code!r} / {status!r}, expected ChannelNotFound / 400"
    )
    assert message == f"The channel {local_arn} could not be found.", (
        f"unexpected not-found message for the same-Region channel: {message!r}"
    )

    remote_arn = f"arn:aws:cloudtrail:{elsewhere}:{ctx.account}:channel/{channel_id}"
    code, message, status = _refusal(
        lambda: ctd.put_audit_events(channelArn=remote_arn, auditEvents=_one_event(ctx))
    )
    assert code == "ChannelNotFound", (
        f"a channel ARN naming {elsewhere} answered {code!r} ({message!r}); expected ChannelNotFound, "
        "not a malformed-ARN refusal"
    )
    assert status == 400, f"expected HTTP 400 for the other-Region channel ARN, got {status!r}"
    assert message == f"The channel {remote_arn} could not be found.", (
        f"the refusal must name the other-Region ARN as sent, got {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
