"""delete-alias-audit-record-carries-the-target-key-arn-its-response-omits."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-alias-audit-record-carries-the-target-key-arn-its-response-omits"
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


def _alias_lookup(kms, alias: str, *, resolves: bool, budget_s: float = 120.0):
    """DescribeKey through ``alias`` once its eventually consistent state settles.

    Returns the key ARN when ``resolves`` holds, otherwise the ``(code, message)`` refusal.
    """
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            arn = kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "NotFoundException" or not resolves:
                return err["Code"], err.get("Message")
            seen = "a NotFoundException"
        else:
            if resolves:
                return arn
            seen = "the key"
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"within {budget_s:.0f}s DescribeKey through the alias kept "
                                 f"answering {seen}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _wait_budget(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(0.0, min(wanted, left - 30.0))


def _aliases_without(kms, key_id: str, alias: str, budget_s: float = 120.0) -> list:
    """The key's aliases from ListAliases once ``alias`` has left the eventually consistent list."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        names = []
        for page in kms.get_paginator("list_aliases").paginate(KeyId=key_id):
            names.extend(a["AliasName"] for a in page["Aliases"])
        if alias not in names or time.monotonic() + pause > deadline:
            return names
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _history_record(ct, *, event_name: str, start, request_id: str, budget_s: float) -> dict:
    """Poll event history until the ``event_name`` record of ``request_id`` shows; raise if not."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        token = None
        for _ in range(10):
            kwargs = {
                "LookupAttributes": [
                    {"AttributeKey": "EventName", "AttributeValue": event_name}
                ],
                "StartTime": start,
            }
            if token:
                kwargs["NextToken"] = token
            page = ct.lookup_events(**kwargs)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if record.get("requestID") == request_id:
                    return record
            token = page.get("NextToken")
            if not token:
                break
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"event history showed no {event_name} record for the request within "
                f"{budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteAlias returns nothing about the key, but its audit record names the key's ARN in
    responseElements.keyId and lists both the alias ARN and the key ARN as resources.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/ct-deletealias.html
    """
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    label = ctx.unique_name("sim2real-xsvc-ctda-")
    alias = f"alias/{label}"
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"

    key = kms.create_key(
        Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}]
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(_teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))

    via_alias = _alias_lookup(kms, alias, resolves=True)
    assert via_alias == key_arn, "the new alias does not resolve to the key it was created for"

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)
    resp = kms.delete_alias(AliasName=alias)
    request_id = resp["ResponseMetadata"]["RequestId"]
    body = sorted(k for k in resp if k != "ResponseMetadata")
    assert body == [], f"DeleteAlias returned members {body!r}; it is documented to return none"

    code, message = _alias_lookup(kms, alias, resolves=False)
    assert code == "NotFoundException", f"a lookup through the deleted alias answered {code!r}"
    assert message.startswith("Alias ") and message.endswith(" is not found.") \
        and alias in message, f"the deleted alias's NotFoundException read {message!r}"
    remaining = _aliases_without(kms, key_id, alias)
    assert alias not in remaining, f"ListAliases still lists the deleted alias: {remaining!r}"
    key_state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert key_state == "Enabled", f"deleting the alias changed the key state to {key_state!r}"

    record = _history_record(
        ct, event_name="DeleteAlias", start=start, request_id=request_id,
        budget_s=_wait_budget(ctx, _HISTORY_BUDGET_S),
    )
    assert record["eventSource"] == "kms.amazonaws.com", record["eventSource"]
    assert record["readOnly"] is False, f"readOnly was {record.get('readOnly')!r}"
    assert record["requestParameters"] == {"aliasName": alias}, (
        f"requestParameters should hold the alias name sent; got {record['requestParameters']!r}"
    )
    elements = record.get("responseElements") or {}
    assert sorted(elements) == ["keyId"] and elements["keyId"] == key_arn, (
        f"responseElements should be keyId set to the target key ARN; keys {sorted(elements)!r}, "
        f"keyId is the key ARN: {elements.get('keyId') == key_arn}"
    )
    resources = sorted(r.get("ARN") for r in record.get("resources") or [])
    assert resources == sorted([alias_arn, key_arn]), (
        f"resources should be the alias ARN and the key ARN; got {len(resources)} entries, "
        f"alias present: {alias_arn in resources}, key present: {key_arn in resources}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
