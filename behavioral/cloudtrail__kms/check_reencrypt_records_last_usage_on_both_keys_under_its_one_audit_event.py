"""reencrypt-records-last-usage-on-both-keys-under-its-one-audit-event."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reencrypt-records-last-usage-on-both-keys-under-its-one-audit-event"
GROUP = "eventing"
SERVICES = ["cloudtrail", "kms"]

# KMS documents up to an hour before a cryptographic operation shows in last-usage data.
_LAST_USAGE_BUDGET_S = 1500.0
# Event history indexes a management event within minutes; AWS states no upper bound.
_HISTORY_BUDGET_S = 600.0
_EVENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(0.0, min(wanted, left - 30.0))


def _new_key(ctx, kms, label: str) -> dict:
    meta = kms.create_key(
        Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}]
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return meta


def _last_usage_after(kms, key_ids: list, operation: str, budget_s: float) -> dict:
    """Poll GetKeyLastUsage until every key reports ``operation``; ``{key_id: KeyLastUsage}``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    seen: dict = {}
    while True:
        for key_id in key_ids:
            if key_id not in seen:
                usage = kms.get_key_last_usage(KeyId=key_id).get("KeyLastUsage") or {}
                if usage.get("Operation") == operation:
                    seen[key_id] = usage
        if len(seen) == len(key_ids):
            return seen
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"{len(key_ids) - len(seen)} of {len(key_ids)} key(s) never reported {operation} "
                f"as their last usage within {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _history_event(ct, *, event_id: str, start, budget_s: float) -> dict:
    """Poll event history for the ReEncrypt event ``event_id``; raise when it never shows."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        token = None
        for _ in range(10):
            kwargs = {
                "LookupAttributes": [
                    {"AttributeKey": "EventName", "AttributeValue": "ReEncrypt"}
                ],
                "StartTime": start,
            }
            if token:
                kwargs["NextToken"] = token
            page = ct.lookup_events(**kwargs)
            for event in page["Events"]:
                if event["EventId"] == event_id:
                    return event
            token = page.get("NextToken")
            if not token:
                break
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"the event id KMS reported was not in event history within {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """After ReEncrypt, both the source and destination keys report ReEncrypt as their last usage
    with the call's KMS request id and one CloudTrail event id that event history resolves.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/monitoring-keys-determining-usage.html
    """
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    source = _new_key(ctx, kms, ctx.unique_name("sim2real-xsvc-ctre-src-"))
    target = _new_key(ctx, kms, ctx.unique_name("sim2real-xsvc-ctre-dst-"))

    plaintext = b"rewrapped between two keys"
    blob = kms.encrypt(KeyId=source["KeyId"], Plaintext=plaintext)["CiphertextBlob"]

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)
    rewrapped = kms.re_encrypt(CiphertextBlob=blob, DestinationKeyId=target["KeyId"])
    request_id = rewrapped["ResponseMetadata"]["RequestId"]
    assert rewrapped["SourceKeyId"] == source["Arn"], "ReEncrypt named another source key"
    assert rewrapped["KeyId"] == target["Arn"], "ReEncrypt named another destination key"
    usage = _last_usage_after(
        kms, [source["KeyId"], target["KeyId"]], "ReEncrypt",
        _wait_budget(ctx, _LAST_USAGE_BUDGET_S),
    )
    src_use, dst_use = usage[source["KeyId"]], usage[target["KeyId"]]
    for role, use in (("source", src_use), ("destination", dst_use)):
        assert use.get("KmsRequestId") == request_id, (
            f"the {role} key's last usage carries another KMS request id than the ReEncrypt call"
        )
        event_id = use.get("CloudTrailEventId") or ""
        assert _EVENT_ID.fullmatch(event_id), (
            f"the {role} key's last usage event id is not a UUID: {len(event_id)} character(s)"
        )
    assert src_use["CloudTrailEventId"] == dst_use["CloudTrailEventId"], (
        "in one account the source and destination keys should share the ReEncrypt event id"
    )

    event = _history_event(
        ct, event_id=src_use["CloudTrailEventId"], start=start,
        budget_s=_wait_budget(ctx, _HISTORY_BUDGET_S),
    )
    record = json.loads(event["CloudTrailEvent"])
    assert record["eventName"] == "ReEncrypt", record["eventName"]
    assert record["requestID"] == request_id, "the event's requestID is not the ReEncrypt call's"
    resources = sorted(r.get("ARN") for r in record.get("resources") or [])
    assert resources == sorted([source["Arn"], target["Arn"]]), (
        f"the ReEncrypt record should list both keys; got {len(resources)} resource(s), "
        f"source present: {source['Arn'] in resources}, "
        f"destination present: {target['Arn'] in resources}"
    )

    # Decrypting last, so the destination key's last usage above is still the ReEncrypt.
    opened = kms.decrypt(CiphertextBlob=rewrapped["CiphertextBlob"], KeyId=target["KeyId"])
    assert opened["Plaintext"] == plaintext, "the rewrapped ciphertext did not decrypt back"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
