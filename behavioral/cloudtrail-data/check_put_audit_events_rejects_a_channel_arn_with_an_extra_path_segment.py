"""put-audit-events-rejects-a-channel-arn-with-an-extra-path-segment."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-audit-events-rejects-a-channel-arn-with-an-extra-path-segment"
GROUP = "channel-resolution"
SERVICES = ["cloudtrail-data"]


def _why_refused(request):
    """Run ``request``; give back the refusal's code and message, or fail if it went through."""
    try:
        reply = request()
    except ClientError as exc:
        details = exc.response["Error"]
        return details.get("Code"), details.get("Message") or ""
    raise AssertionError(f"PutAuditEvents should have refused the request, it answered {reply!r}")


def _payload(ctx) -> list[dict]:
    content = {
        "version": "1.0",
        "userIdentity": {"type": "BatchJob", "principalId": "nightly-export"},
        "eventSource": "exports.example.com",
        "eventName": "ExportReport",
        "eventTime": "2026-06-04T02:15:00Z",
        "UID": f"export-{uuid.uuid4()}",
        "recipientAccountId": ctx.account,
    }
    return [{"id": f"export-{uuid.uuid4().hex[:20]}", "eventData": json.dumps(content)}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A channel ARN is channel/<id> with nothing after the id: appending a further path segment
    is refused as InvalidChannelARN, while the bare channel/<id> resolves and is not found.
    """
    ctd = ctx.client("cloudtrail-data")
    channel_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:channel/{uuid.uuid4()}"

    code, message = _why_refused(
        lambda: ctd.put_audit_events(channelArn=channel_arn, auditEvents=_payload(ctx))
    )
    assert code == "ChannelNotFound", (
        f"channel/<id> answered {code!r} ({message!r}), expected ChannelNotFound"
    )
    assert message == f"The channel {channel_arn} could not be found.", (
        f"unexpected message for channel/<id>: {message!r}"
    )

    nested = f"{channel_arn}/events"
    code, message = _why_refused(
        lambda: ctd.put_audit_events(channelArn=nested, auditEvents=_payload(ctx))
    )
    assert code == "InvalidChannelARN", (
        f"channel/<id>/events answered {code!r} ({message!r}), expected InvalidChannelARN"
    )
    assert message == "The specified channel ARN is not a valid channel ARN.", (
        f"unexpected message for the ARN with an extra segment: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
