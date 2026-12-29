"""import-key-with-an-unknown-wrapping-key-rejected-and-audited-with-its-error-code."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-key-with-an-unknown-wrapping-key-rejected-and-audited-with-its-error-code"
GROUP = "audit"
SERVICES = ["cloudtrail", "payment-cryptography"]

# Event history typically lists a management event within minutes and promises fifteen.
_AUDIT_WAIT_S = 1080.0
_SOURCE = "payment-cryptography.amazonaws.com"
_REDACTED = "HIDDEN_DUE_TO_SECURITY_REASONS"


def _teardown(undo, *not_found: str):
    """A cleanup whose failure raises, unless AWS answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; a success is itself a failure of the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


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


def _history(ct, name: str, start: datetime.datetime) -> dict[str, dict]:
    """Every event-history record named ``name`` since ``start``, keyed by request id."""
    records: dict[str, dict] = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
        StartTime=start,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            records[record.get("requestID", "")] = record
    return records


def _await_record(ctx, ct, name: str, request_id: str, start: datetime.datetime) -> dict:
    """Poll event history until the record of request ``request_id`` appears."""
    left = ctx.time_left()
    budget = _AUDIT_WAIT_S if left is None else max(5.0, min(_AUDIT_WAIT_S, left - 90.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        record = _history(ct, name, start).get(request_id)
        if record is not None:
            return record
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {name} event for the request appeared in event history within {budget:.0f} s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An ImportKey refused with ResourceNotFoundException for a wrapping key that does not exist
    is still audited: its event carries that errorCode, names the key and hides the key block.
    """
    pc = ctx.client("payment-cryptography")
    ct = ctx.client("cloudtrail")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    # Positive control: an accepted call through the same service is audited without an error.
    alias = ctx.unique_name("alias/sim2real-xsvc-audit-")
    created = pc.create_alias(AliasName=alias)
    ctx.on_cleanup(_teardown(lambda a=alias: pc.delete_alias(AliasName=a),
                             "ResourceNotFoundException"))
    assert created["Alias"]["AliasName"] == alias, f"CreateAlias echoed {created['Alias']!r}"
    control_id = created["ResponseMetadata"]["RequestId"]

    key_id = ctx.unique_name("sim2realnokey").replace("-", "")
    absent_arn = f"arn:aws:payment-cryptography:{ctx.region}:{ctx.account}:key/{key_id}"
    block = "D0144D0AB00E0000" + "0123456789ABCDEF" * 8
    refused = _import_refused(ctx, pc, {"Tr31KeyBlock": {
        "WrappingKeyIdentifier": absent_arn, "WrappedKeyBlock": block}})
    got = (refused.response["Error"]["Code"], refused.response["Error"].get("Message"))
    assert got == ("ResourceNotFoundException", ""), (
        f"ImportKey under a never-created wrapping key answered {got!r}"
    )
    status = refused.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"the refusal carried HTTP status {status!r}, expected 400"
    refused_id = refused.response["ResponseMetadata"]["RequestId"]

    # The refusal created nothing: a read of the named key is still not found.
    missing = _refusal(lambda: pc.get_key(KeyIdentifier=absent_arn))
    got = (missing.response["Error"]["Code"], missing.response["Error"].get("Message"))
    assert got == ("ResourceNotFoundException", ""), f"GetKey of the wrapping key answered {got!r}"

    control = _await_record(ctx, ct, "CreateAlias", control_id, start)
    assert control.get("eventSource") == _SOURCE, f"control event source {control.get('eventSource')!r}"
    assert "errorCode" not in control, f"the accepted CreateAlias carries {control.get('errorCode')!r}"
    assert control.get("responseElements") == {"alias": {"aliasName": alias}}, (
        f"the CreateAlias record holds responseElements {control.get('responseElements')!r}"
    )

    record = _await_record(ctx, ct, "ImportKey", refused_id, start)
    summary = {k: record.get(k) for k in (
        "eventSource", "eventName", "errorCode", "readOnly", "eventCategory", "managementEvent",
        "awsRegion", "recipientAccountId", "responseElements")}
    assert summary == {
        "eventSource": _SOURCE, "eventName": "ImportKey", "errorCode": "ResourceNotFoundException",
        "readOnly": False, "eventCategory": "Management", "managementEvent": True,
        "awsRegion": ctx.region, "recipientAccountId": ctx.account, "responseElements": None,
    }, f"the ImportKey record reads {summary!r}"
    assert record.get("userIdentity", {}).get("arn") == caller, (
        "the ImportKey record names a principal other than the caller"
    )
    tr31 = (record.get("requestParameters") or {}).get("keyMaterial", {}).get("tr31KeyBlock", {})
    assert tr31 == {"wrappingKeyIdentifier": absent_arn, "wrappedKeyBlock": _REDACTED}, (
        f"the record's TR-31 parameters read {sorted(tr31)!r}, expected the key ARN and a "
        "redacted block"
    )
    assert block not in json.dumps(record), "the wrapped key block appears in the audit record"
    named = {(r.get("type"), r.get("ARN")) for r in record.get("resources") or []}
    assert ("AWS::PaymentCryptography::Key", absent_arn) in named, (
        f"the record's resources {sorted(t for t, _ in named)!r} omit the wrapping key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
