"""create-resolver-query-log-config-token-of-deleted-config-makes-a-new-config."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-query-log-config-token-of-deleted-config-makes-a-new-config"
GROUP = "query-log-config"
SERVICES = ["route53resolver"]

_LABEL = [{"Key": "sim2real", "Value": "qlc-token-after-delete"}]


def _purge_bucket(s3, bucket: str) -> None:
    """Remove the bucket's objects and the bucket, retrying a delivery object that lands late."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if doomed:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _absent(r53r, config_id: str) -> bool:
    """True once GetResolverQueryLogConfig answers not-found for ``config_id``."""
    try:
        r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _await_absent(r53r, config_id: str, budget_s: float = 120.0) -> None:
    """Poll until the configuration reads as not found; raise when the budget runs out."""
    end = time.monotonic() + budget_s
    while not _absent(r53r, config_id):
        if time.monotonic() > end:
            raise AssertionError(f"the configuration still read back {budget_s} s after its delete")
        time.sleep(2)


def _discard(r53r, config_id: str) -> None:
    """Delete a configuration if it is still there and wait until it is gone."""
    try:
        r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await_absent(r53r, config_id)


def _under_token(r53r, token: str) -> list[str]:
    """Every configuration id whose CreatorRequestId is ``token``, paged."""
    hits: list[str] = []
    for page in r53r.get_paginator("list_resolver_query_log_configs").paginate(
        Filters=[{"Name": "CreatorRequestId", "Values": [token]}]
    ):
        hits.extend(c["Id"] for c in page["ResolverQueryLogConfigs"])
    return hits


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a query logging configuration is deleted, its CreatorRequestId no longer replays it:
    a create with that token makes a new configuration with a new id, and the old id stays gone.
    """
    r53r = ctx.client("route53resolver")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-qlcdel-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _purge_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})

    token = ctx.unique_name("sim2real-qlcdel-req-")
    request = {
        "Name": ctx.unique_name("sim2real-qlcdel-"),
        "DestinationArn": f"arn:aws:s3:::{bucket}",
        "CreatorRequestId": token,
        "Tags": _LABEL,
    }
    old = r53r.create_resolver_query_log_config(**request)["ResolverQueryLogConfig"]
    old_id = old["Id"]
    ctx.on_cleanup(lambda c=old_id: _discard(r53r, c))
    assert re.fullmatch(r"rqlc-[0-9a-f]+", old_id), f"the first create minted an id shaped {old_id[:6]!r}..."

    gone = r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=old_id)["ResolverQueryLogConfig"]
    assert gone["Id"] == old_id, "DeleteResolverQueryLogConfig answered for a different configuration"
    _await_absent(r53r, old_id)

    new = r53r.create_resolver_query_log_config(**request)["ResolverQueryLogConfig"]
    new_id = new["Id"]
    ctx.on_cleanup(lambda c=new_id: _discard(r53r, c))
    assert re.fullmatch(r"rqlc-[0-9a-f]+", new_id), f"the second create minted an id shaped {new_id[:6]!r}..."
    assert new_id != old_id, "the create after the delete answered with the deleted configuration's id"
    assert new["CreatorRequestId"] == token, (
        f"the new configuration carries CreatorRequestId {new['CreatorRequestId']!r}, sent {token!r}"
    )

    live = r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=new_id)["ResolverQueryLogConfig"]
    assert live["Name"] == request["Name"], f"the new configuration reads Name {live['Name']!r}"
    assert _absent(r53r, old_id), "the deleted configuration became readable again after the new create"

    stop = time.monotonic() + 60
    while True:
        listed = _under_token(r53r, token)
        if listed == [new_id] or time.monotonic() > stop:
            break
        time.sleep(2)
    assert listed == [new_id], (
        f"{len(listed)} configuration(s) list under the token; expected only the new one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
