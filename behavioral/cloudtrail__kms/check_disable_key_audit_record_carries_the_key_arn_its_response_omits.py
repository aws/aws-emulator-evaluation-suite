"""disable-key-audit-record-carries-the-key-arn-its-response-omits."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-key-audit-record-carries-the-key-arn-its-response-omits"
GROUP = "eventing"
SERVICES = ["cloudtrail", "kms"]

# Event history indexes a management event within minutes; AWS states no upper bound.
_HISTORY_BUDGET_S = 900.0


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


def _find_record(ct, *, event_name: str, start, match, budget_s: float) -> dict:
    """Poll event history for an ``event_name`` record ``match`` accepts; raise when none shows."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        kwargs = {
            "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
            "StartTime": start,
            "MaxResults": 50,
        }
        for _ in range(10):
            page = ct.lookup_events(**kwargs)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if match(record):
                    return record
            if not page.get("NextToken"):
                break
            kwargs["NextToken"] = page["NextToken"]
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"no {event_name} record for this check's key reached event history "
                f"within {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DisableKey answers with no key identifier, yet its management-event record names the key's
    ARN in responseElements.keyId and resources, beside the bare key id the caller sent.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/ct-disablekey.html
    """
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    label = ctx.unique_name("sim2real-xsvc-ctdk-")

    key = kms.create_key(
        Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}]
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    assert key_arn == f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{key_id}", (
        f"CreateKey returned an ARN not of the key form for its own id: {key_arn!r}"
    )

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)
    resp = kms.disable_key(KeyId=key_id)
    request_id = resp["ResponseMetadata"]["RequestId"]
    body = sorted(k for k in resp if k != "ResponseMetadata")
    assert body == [], f"DisableKey is documented to return no output, got members {body!r}"

    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"DescribeKey after DisableKey reported {state!r}"

    record = _find_record(
        ct, event_name="DisableKey", start=start,
        match=lambda r: r.get("requestID") == request_id,
        budget_s=_wait_budget(ctx, _HISTORY_BUDGET_S),
    )
    assert record["eventSource"] == "kms.amazonaws.com", record["eventSource"]
    assert record["awsRegion"] == ctx.region, record["awsRegion"]
    assert record["readOnly"] is False, f"readOnly was {record.get('readOnly')!r}"
    assert record["requestParameters"] == {"keyId": key_id}, (
        f"requestParameters should hold the bare key id the caller sent, got "
        f"{sorted(record['requestParameters'])!r} with keyId of length "
        f"{len(str(record['requestParameters'].get('keyId')))}"
    )
    assert record["responseElements"] == {"keyId": key_arn}, (
        "responseElements should carry the key ARN the response omitted; keys were "
        f"{sorted(record['responseElements'] or {})!r}, keyId equal to the ARN: "
        f"{(record['responseElements'] or {}).get('keyId') == key_arn}"
    )
    resource_arns = [r.get("ARN") for r in record.get("resources") or []]
    assert resource_arns == [key_arn], (
        f"resources should list exactly the disabled key; got {len(resource_arns)} ARN(s), "
        f"key present: {key_arn in resource_arns}"
    )
    assert record["recipientAccountId"] == ctx.account, "recipientAccountId is not this account"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
