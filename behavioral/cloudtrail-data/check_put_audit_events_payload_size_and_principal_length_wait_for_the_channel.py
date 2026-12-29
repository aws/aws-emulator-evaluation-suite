"""put-audit-events-payload-size-and-principal-length-wait-for-the-channel."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-audit-events-payload-size-and-principal-length-wait-for-the-channel"
GROUP = "audit-event-ingestion"
SERVICES = ["cloudtrail-data"]

# The request quota is 1 MB; these paddings put one event, and a two-event batch, past it.
_ONE_EVENT_PAD = 1_100_000
_HALF_BATCH_PAD = 600_000
# userIdentity.principalId allows at most 1024 characters.
_PRINCIPAL_MAX = 1024


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"PutAuditEvents was accepted for a channel that does not exist: {result!r}")


def _entry(*, pad: int = 0, principal: str = "ledger-writer", entry_id: str | None = None) -> dict:
    body = {
        "version": "1.0",
        "userIdentity": {"type": "ServiceAccount", "principalId": principal},
        "eventSource": "ledger.example.com",
        "eventName": "RecordPosted",
        "eventTime": "2026-03-01T12:00:00Z",
        "UID": uuid.uuid4().hex,
    }
    if pad:
        body["additionalEventData"] = {"note": "n" * pad}
    return {"id": entry_id or uuid.uuid4().hex, "eventData": json.dumps(body)}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Over-1 MB requests and a 1025-character principalId to an absent channel get ChannelNotFound,
    exactly as a compliant event does, while the same oversized request with a 129-character id is
    refused with ValidationException naming only the id: neither limit is enforced before the channel."""
    ctd = ctx.client("cloudtrail-data")
    absent = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:channel/{uuid.uuid4()}"
    not_found = ("ChannelNotFound", f"The channel {absent} could not be found.", 400)

    compliant = _refusal(lambda: ctd.put_audit_events(channelArn=absent, auditEvents=[_entry()]))
    assert compliant == not_found, f"a compliant event to an absent channel got {compliant!r}"

    big = [_entry(pad=_ONE_EVENT_PAD)]
    big_size = len(json.dumps({"auditEvents": big}).encode())
    assert big_size > 1_000_000, f"the oversized request body is only {big_size} bytes"
    one_big = _refusal(lambda: ctd.put_audit_events(channelArn=absent, auditEvents=big))
    assert one_big == not_found, (
        f"a {big_size}-byte single-event request to an absent channel got {one_big!r}"
    )

    pair = [_entry(pad=_HALF_BATCH_PAD), _entry(pad=_HALF_BATCH_PAD)]
    pair_size = len(json.dumps({"auditEvents": pair}).encode())
    assert pair_size > 1_000_000, f"the two-event request body is only {pair_size} bytes"
    two_halves = _refusal(lambda: ctd.put_audit_events(channelArn=absent, auditEvents=pair))
    assert two_halves == not_found, (
        f"a {pair_size}-byte two-event request to an absent channel got {two_halves!r}"
    )

    long_principal = [_entry(principal="p" * (_PRINCIPAL_MAX + 1))]
    principal = _refusal(lambda: ctd.put_audit_events(channelArn=absent, auditEvents=long_principal))
    assert principal == not_found, (
        f"a {_PRINCIPAL_MAX + 1}-character principalId to an absent channel got {principal!r}"
    )

    # The pre-channel constraint layer runs on the same oversized request: it reports the id and
    # nothing about the payload size.
    long_id = "k" * 129
    flagged = [_entry(pad=_ONE_EVENT_PAD, entry_id=long_id)]
    constraint = _refusal(lambda: ctd.put_audit_events(channelArn=absent, auditEvents=flagged))
    assert constraint == (
        "ValidationException",
        f"1 validation error detected: Value '{long_id}' at 'auditEvents.1.member.id' failed to "
        "satisfy constraint: Member must have length less than or equal to 128",
        400,
    ), f"an oversized request with a 129-character id got {constraint!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
