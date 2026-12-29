"""create-alias-for-absent-key-rejected-and-recorded-with-error-code."""
from __future__ import annotations

import datetime
import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-for-absent-key-rejected-and-recorded-with-error-code"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "payment-cryptography"]

# A management event reaches event history within about 15 minutes of the call.
_HISTORY_WAIT_S = 1200.0


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, str | None]:
    """(code, message, ResourceId) of the error ``fn`` raises; a success fails naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("ResourceId")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _create_alias_records(ct, alias_name: str, since) -> list[dict]:
    """Parsed CreateAlias records since ``since`` whose request named ``alias_name``."""
    hits = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateAlias"}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("aliasName") == alias_name:
                hits.append(record)
    return hits


def _await_both(ctx, ct, alias_name: str, since) -> tuple[list[dict], list[dict]]:
    """Poll until both the refused and the accepted CreateAlias are recorded; raise on timeout."""
    left = ctx.time_left()
    cap = _HISTORY_WAIT_S if left is None else max(30.0, min(_HISTORY_WAIT_S, left - 60.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        records = _create_alias_records(ct, alias_name, since)
        failed = [r for r in records if "errorCode" in r]
        served = [r for r in records if "errorCode" not in r]
        if failed and served:
            return failed, served
        if time.monotonic() > deadline:
            raise AssertionError(
                f"within {cap:.0f}s event history held {len(failed)} refused and {len(served)} "
                "accepted CreateAlias records for the alias, expected at least one of each"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _shown(record: dict) -> str:
    """The record without the caller's identity and address, cut for a failure message."""
    kept = {k: v for k, v in record.items() if k not in ("userIdentity", "sourceIPAddress")}
    return json.dumps(kept, default=str)[:260]


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAlias naming a key that does not exist is refused ResourceNotFoundException and creates
    no alias, and event history records the refused call with that errorCode and the requested
    keyArn beside the accepted keyless CreateAlias of the same name, recorded without one.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/cloudtrail-logging.html
    """
    pc = ctx.client("payment-cryptography")
    ct = ctx.client("cloudtrail")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    base = ctx.unique_name("sim2real-xsvc-pcabsent-")
    alias_name = f"alias/{base}"
    key_id = hashlib.sha256(base.encode()).hexdigest()[:16]
    absent_key = f"arn:{partition}:payment-cryptography:{ctx.region}:{ctx.account}:key/{key_id}"

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    # Registered before the refused call, so an alias a target wrongly creates is still removed.
    ctx.on_cleanup(_teardown(lambda a=alias_name: pc.delete_alias(AliasName=a),
                             "ResourceNotFoundException"))
    refused = _refusal(lambda: pc.create_alias(AliasName=alias_name, KeyArn=absent_key))
    want = ("ResourceNotFoundException", "", absent_key)
    assert refused == want, f"CreateAlias for an absent key answered {refused!r}, expected {want!r}"

    after = _refusal(lambda: pc.get_alias(AliasName=alias_name))
    absent = ("ResourceNotFoundException", "", alias_name)
    assert after == absent, f"the refused alias reads back as {after!r}, expected {absent!r}"

    made = pc.create_alias(AliasName=alias_name)["Alias"]
    assert made == {"AliasName": alias_name}, f"the keyless CreateAlias answered {made!r}"

    failed, served = _await_both(ctx, ct, alias_name, since)
    bad = failed[0]
    shown = _shown(bad)
    assert bad.get("errorCode") == "ResourceNotFoundException", f"refused record errorCode: {shown}"
    assert "errorMessage" not in bad, f"refused record carries an errorMessage: {shown}"
    assert bad.get("requestParameters") == {"aliasName": alias_name, "keyArn": absent_key}, (
        f"refused record requestParameters: {shown}"
    )
    assert bad.get("responseElements") is None, f"refused record carries responseElements: {shown}"
    assert bad.get("eventSource") == "payment-cryptography.amazonaws.com", f"eventSource: {shown}"
    assert bad.get("readOnly") is False, f"refused record readOnly: {shown}"

    good = served[0]
    assert good.get("requestParameters") == {"aliasName": alias_name}, (
        f"accepted record requestParameters: {_shown(good)}"
    )
    assert good.get("eventTime", "") >= bad.get("eventTime", ""), (
        f"the accepted call is recorded before the refused one: {_shown(good)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
