"""import-key-naming-an-alias-without-a-key-rejected-and-audited-with-its-error-code."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-key-naming-an-alias-without-a-key-rejected-and-audited-with-its-error-code"
GROUP = "audit"
SERVICES = ["cloudtrail", "payment-cryptography"]

# Event history typically lists a management event within minutes and promises fifteen.
_AUDIT_WAIT_S = 1080.0
_SOURCE = "payment-cryptography.amazonaws.com"


def _teardown(undo, *not_found: str):
    """A teardown that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _import_refused(ctx, pc, material: dict) -> ClientError:
    """The refusal of ImportKey; a key it unexpectedly makes is scheduled for deletion, then fails."""
    try:
        made = pc.import_key(KeyMaterial=material)
    except ClientError as exc:
        return exc
    arn = made["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3),
                             "ResourceNotFoundException"))
    raise AssertionError(f"ImportKey was accepted and made a key in state {made['Key']['KeyState']!r}")


def _event(ct, name: str, request_id: str, start: datetime.datetime) -> dict | None:
    """The event-history record of request ``request_id``, or None while it is not listed."""
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
        StartTime=start,
    )
    for page in pages:
        for event in page["Events"]:
            body = json.loads(event["CloudTrailEvent"])
            if body.get("requestID") == request_id:
                return body
    return None


def _await(ctx, ct, name: str, request_id: str, start: datetime.datetime) -> dict:
    """Poll event history for the record of ``request_id``, within the check's budget."""
    left = ctx.time_left()
    budget = _AUDIT_WAIT_S if left is None else max(5.0, min(_AUDIT_WAIT_S, left - 90.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        body = _event(ct, name, request_id, start)
        if body is not None:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"event history never listed the {name} request in {budget:.0f} s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ImportKey naming an alias that points at no key is refused with ValidationException, and the
    refused request is audited with that errorCode and the alias as its wrapping key.
    """
    pc = ctx.client("payment-cryptography")
    ct = ctx.client("cloudtrail")
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    alias = ctx.unique_name("alias/sim2real-xsvc-wrap-")
    made = pc.create_alias(AliasName=alias)
    ctx.on_cleanup(_teardown(lambda a=alias: pc.delete_alias(AliasName=a),
                             "ResourceNotFoundException"))
    assert made["Alias"] == {"AliasName": alias}, f"CreateAlias returned {made['Alias']!r}"
    # The alias exists and resolves to no key.
    read = pc.get_alias(AliasName=alias)["Alias"]
    assert read == {"AliasName": alias}, f"the new alias reads {read!r}, expected no KeyArn"

    block = "D0144D0AB00E0000" + "FEDCBA9876543210" * 8
    refused = _import_refused(ctx, pc, {"Tr31KeyBlock": {
        "WrappingKeyIdentifier": alias, "WrappedKeyBlock": block}})
    got = (refused.response["Error"]["Code"], refused.response["Error"].get("Message"))
    assert got == ("ValidationException", "KeyIdentifier or KeyArn must not be null"), (
        f"ImportKey under a key-less alias answered {got!r}"
    )

    # Nothing was attached to the alias by the refused import.
    after = pc.get_alias(AliasName=alias)["Alias"]
    assert after == {"AliasName": alias}, f"after the refusal the alias reads {after!r}"

    record = _await(ctx, ct, "ImportKey", refused.response["ResponseMetadata"]["RequestId"], start)
    summary = {k: record.get(k) for k in (
        "eventSource", "eventName", "errorCode", "readOnly", "eventCategory", "responseElements")}
    assert summary == {
        "eventSource": _SOURCE, "eventName": "ImportKey", "errorCode": "ValidationException",
        "readOnly": False, "eventCategory": "Management", "responseElements": None,
    }, f"the ImportKey record reads {summary!r}"
    tr31 = (record.get("requestParameters") or {}).get("keyMaterial", {}).get("tr31KeyBlock", {})
    assert tr31.get("wrappingKeyIdentifier") == alias, (
        f"the record names wrapping key {tr31.get('wrappingKeyIdentifier')!r}, expected the alias"
    )
    assert block not in json.dumps(record), "the wrapped key block appears in the audit record"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
