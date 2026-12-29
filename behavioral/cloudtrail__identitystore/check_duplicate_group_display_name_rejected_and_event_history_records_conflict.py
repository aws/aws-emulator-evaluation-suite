"""duplicate-group-display-name-rejected-and-event-history-records-conflict."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-group-display-name-rejected-and-event-history-records-conflict"
GROUP = "audit"
SERVICES = ["cloudtrail", "identitystore"]

_ACTIVE_WAIT_S = 240.0
_INSTANCE_GONE_WAIT_S = 90.0
# Event history usually shows a management event within about five minutes; never a bound.
_HISTORY_WAIT_S = 1200.0
_INSTANCE_ARN = r"arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}"
_STORE_ID = r"d-[0-9a-f]{10}"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _listed(sso, arn: str) -> bool:
    return any(i["InstanceArn"] == arn
               for p in sso.get_paginator("list_instances").paginate() for i in p["Instances"])


def _create_instance(sso, name: str) -> str:
    """CreateInstance, retried while the service-linked role of an earlier instance is deleting."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])[
                "InstanceArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ConflictException" or "Service-linked role" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
        time.sleep(pause)
        pause = min(30.0, pause * 2)
    raise AssertionError("unreachable")


def _own_store(ctx, sso, name: str):
    """This check's own Identity Center account instance, ACTIVE; returns (store id, store arn)."""
    arn = _create_instance(sso, name)

    def _remove() -> None:
        # A deleted instance answers DeleteInstance with AccessDeniedException, so read first.
        if _listed(sso, arn):
            sso.delete_instance(InstanceArn=arn)
        deadline = time.monotonic() + _INSTANCE_GONE_WAIT_S
        while _listed(sso, arn):
            if time.monotonic() > deadline:
                raise AssertionError(f"instance still listed {_INSTANCE_GONE_WAIT_S:.0f}s after delete")
            time.sleep(2)

    ctx.on_cleanup(_remove)
    assert re.fullmatch(_INSTANCE_ARN, arn), f"CreateInstance returned InstanceArn {arn!r}"
    deadline = time.monotonic() + _cap(ctx, _ACTIVE_WAIT_S)
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            store, store_arn = desc["IdentityStoreId"], desc.get("IdentityStoreArn")
            assert re.fullmatch(_STORE_ID, store), f"the instance names identity store {store!r}"
            want = rf"arn:aws[a-z-]*:identitystore::{ctx.account}:identitystore/{store}"
            assert store_arn and re.fullmatch(want, store_arn), (
                f"the instance names identity store ARN {store_arn!r} for {store!r}")
            return store, store_arn
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {desc.get('Status')!r} after {_ACTIVE_WAIT_S:.0f}s")
        time.sleep(2)


def _history(ctx, trail, since, request_ids: set) -> dict:
    """CreateGroup records in Event history keyed by requestID, once every one asked for is there."""
    deadline = time.monotonic() + _cap(ctx, _HISTORY_WAIT_S)
    pause = 2.0
    while True:
        found = {}
        for page in trail.get_paginator("lookup_events").paginate(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateGroup"}],
                StartTime=since):
            for row in page["Events"]:
                record = json.loads(row["CloudTrailEvent"])
                if record.get("requestID") in request_ids:
                    found[record["requestID"]] = record
        if set(found) == request_ids:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"Event history holds {sorted(found)!r} of {sorted(request_ids)!r} "
                                 f"after {_HISTORY_WAIT_S:.0f}s")
        time.sleep(pause)
        pause = min(30.0, pause * 2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """A second CreateGroup with a taken display name is refused with ConflictException, and Event
    history records that refusal with its error code beside the accepted create, names withheld.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/userguide/logging-using-cloudtrail.html
    """
    sso = ctx.client("sso-admin")
    ids = ctx.client("identitystore")
    trail = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-ctdup-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    store, store_arn = _own_store(ctx, sso, name)

    taken = f"{name}-finance"
    accepted = ids.create_group(IdentityStoreId=store, DisplayName=taken)
    group = accepted["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ids.delete_group(IdentityStoreId=store, GroupId=group),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_UUID, group), f"CreateGroup returned GroupId {group!r}"
    try:
        extra = ids.create_group(IdentityStoreId=store, DisplayName=taken)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        refused_request = exc.response["ResponseMetadata"]["RequestId"]
    else:
        ids.delete_group(IdentityStoreId=store, GroupId=extra["GroupId"])
        raise AssertionError(f"a second group with a taken display name was created: {extra!r}")
    assert refusal == ("ConflictException", "Duplicate GroupDisplayName"), (
        f"the duplicate CreateGroup answered {refusal!r}")
    deadline = time.monotonic() + _cap(ctx, _ACTIVE_WAIT_S)
    while True:
        groups = {g["GroupId"]: g.get("DisplayName") for p in ids.get_paginator(
            "list_groups").paginate(IdentityStoreId=store) for g in p["Groups"]}
        if groups == {group: taken}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"after the refusal the store holds {groups!r}")
        time.sleep(2)
    group_arn = ids.describe_group(IdentityStoreId=store, GroupId=group).get("GroupArn")
    assert group_arn and re.fullmatch(rf"arn:aws[a-z-]*:identitystore:::group/{group}", group_arn), (
        f"DescribeGroup names GroupArn {group_arn!r} for group {group!r}")

    accepted_request = accepted["ResponseMetadata"]["RequestId"]
    records = _history(ctx, trail, since, {accepted_request, refused_request})
    shared = {
        "eventSource": "identitystore.amazonaws.com", "eventName": "CreateGroup",
        "awsRegion": ctx.region, "recipientAccountId": ctx.account, "readOnly": False,
        "eventType": "AwsApiCall", "managementEvent": True,
        "requestParameters": {"identityStoreId": store,
                              "displayName": "HIDDEN_DUE_TO_SECURITY_REASONS"},
        "resources": [{"accountId": ctx.account, "type": "AWS::IdentityStore::IdentityStore",
                       "ARN": store_arn}],
    }
    for request_id, record in records.items():
        got = {k: record.get(k) for k in shared}
        assert got == shared, f"the record of {request_id!r} reads {got!r}, expected {shared!r}"
        assert taken not in json.dumps(record), f"the record of {request_id!r} names the group"

    refused = records[refused_request]
    got = (refused.get("errorCode"), refused.get("errorMessage"), refused.get("responseElements"))
    assert got == (refusal[0], refusal[1], None), f"the refused create is recorded as {got!r}"
    ok = records[accepted_request]
    got = ("errorCode" in ok, {k: ok["responseElements"].get(k)
                               for k in ("identityStoreId", "groupId", "groupArn")})
    assert got == (False, {"identityStoreId": store, "groupId": group, "groupArn": group_arn}), (
        f"the accepted create is recorded as {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
