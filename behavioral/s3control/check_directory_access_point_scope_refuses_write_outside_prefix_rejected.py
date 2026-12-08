"""directory-access-point-scope-refuses-write-outside-prefix-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-access-point-scope-refuses-write-outside-prefix-rejected"
GROUP = "state-machine"
SERVICES = ["s3control"]

# A directory bucket lives in one zone; one documented S3 Express One Zone zone ID per region.
_EXPRESS_ZONE = {"us-west-2": "usw2-az1", "us-east-1": "use1-az4", "us-east-2": "use2-az1"}
_INSIDE = "inbox/"


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A directory-bucket access point scoped to one prefix and two operations admits a write
    inside that prefix, refuses one outside it, and admits it once the scope is deleted.
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no documented S3 Express One Zone zone ID for region {ctx.region!r}"
    s3c = ctx.client("s3control")
    bucket_ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    account = ctx.client("sts").get_caller_identity()["Account"]
    bucket = ctx.unique_name("sim2real-behav-dscb-") + f"--{zone}--x-s3"
    point = ctx.unique_name("sim2real-behav-dsc-") + f"--{zone}--xa-s3"

    bucket_ctl.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
        },
    )
    ctx.on_cleanup(lambda: _empty_and_delete(ctx, bucket_ctl, bucket))

    created = s3c.create_access_point(AccountId=account, Name=point, Bucket=bucket)
    ctx.on_cleanup(_teardown(lambda: s3c.delete_access_point(AccountId=account, Name=point),
                             "NoSuchAccessPoint"))
    want_arn = f"arn:aws:s3express:{ctx.region}:{account}:accesspoint/{point}"
    assert created["AccessPointArn"] == want_arn, (
        "CreateAccessPoint did not return the s3express accesspoint ARN of the requested name"
    )
    alias = created["Alias"]
    assert alias == point, f"the directory access point alias is {alias!r}, expected its name"

    s3c.put_access_point_scope(
        AccountId=account, Name=point,
        Scope={"Prefixes": [_INSIDE], "Permissions": ["PutObject", "GetObject"]},
    )
    scope = s3c.get_access_point_scope(AccountId=account, Name=point)["Scope"]
    assert scope == {"Prefixes": [_INSIDE], "Permissions": ["PutObject", "GetObject"]}, (
        f"GetAccessPointScope returned {scope!r}"
    )

    # Object calls go to the access point by its alias, through a session client.
    data = ctx.client("s3")
    inside_key, outside_key = f"{_INSIDE}kept.txt", "elsewhere/blocked.txt"
    inside_body, outside_body = b"inside the scope prefix", b"outside the scope prefix"

    # Positive control: the write inside the prefix succeeds and reads back through the point.
    _poll(ctx, lambda: _put_ok(data, alias, inside_key, inside_body), "an in-scope PutObject")
    got = data.get_object(Bucket=alias, Key=inside_key)["Body"].read()
    assert got == inside_body, f"GetObject through the access point returned {got!r}"

    refused = _error(lambda: data.put_object(Bucket=alias, Key=outside_key, Body=outside_body))
    assert refused == ("AccessDenied", "Access Denied"), (
        f"a PutObject outside the scope prefix was answered {refused!r}"
    )

    # The refused write left nothing behind: the bucket itself does not hold the key.
    keys = _keys(data, bucket)
    assert keys == [inside_key], f"the bucket lists {keys!r}, expected only {inside_key!r}"

    # Restore: with the scope deleted the identical write is admitted.
    s3c.delete_access_point_scope(AccountId=account, Name=point)
    cleared = s3c.get_access_point_scope(AccountId=account, Name=point).get("Scope", {})
    assert not cleared.get("Prefixes") and not cleared.get("Permissions"), (
        f"GetAccessPointScope after DeleteAccessPointScope returned {cleared!r}"
    )
    # Session credentials are cached per client; a second client opens a session under the
    # scope as it now stands.
    fresh = ctx.client("s3", config=Config(retries={"max_attempts": 4}))
    _poll(ctx, lambda: _put_ok(fresh, alias, outside_key, outside_body),
          "the same PutObject once the scope is deleted")
    got = data.get_object(Bucket=bucket, Key=outside_key)["Body"].read()
    assert got == outside_body, f"the bucket holds {got!r} at {outside_key!r}"
    keys = _keys(data, bucket)
    assert keys == sorted([inside_key, outside_key]), f"the bucket lists {keys!r}"


# ===== helpers =====

def _error(fn):
    """The ``(code, message)`` of the AWS error ``fn`` raises; raises if it succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _put_ok(data, alias: str, key: str, body: bytes) -> bool:
    """True once PutObject through the point succeeds; False on AccessDenied."""
    try:
        data.put_object(Bucket=alias, Key=key, Body=body)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessDenied":
            raise
        return False
    return True


def _poll(ctx, attempt, what: str) -> None:
    """Retry ``attempt`` with backoff while a scope change propagates; raise when it never holds."""
    left = ctx.time_left()
    budget = 120.0 if left is None else min(120.0, left - 60.0)
    deadline = time.monotonic() + max(30.0, budget)
    delay = 1.0
    for _ in range(10):
        if attempt():
            return
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} was still refused with AccessDenied")


def _keys(s3, bucket: str) -> list:
    out: list = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(out)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(ctx, bucket_ctl, bucket: str) -> None:
    data = ctx.client("s3")
    try:
        keys = _keys(data, bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return
    if keys:
        data.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
    _teardown(lambda: bucket_ctl.delete_bucket(Bucket=bucket), "NoSuchBucket")()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
