"""create-resolver-query-log-config-identical-replay-returns-the-first-config."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-query-log-config-identical-replay-returns-the-first-config"
GROUP = "query-log-config"
SERVICES = ["route53resolver"]

_LABEL = [{"Key": "sim2real", "Value": "qlc-identical-replay"}]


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


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and remove the log bucket, retrying while a late delivery object lands."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if objs:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _drop_config(r53r, config_id: str, budget_s: float = 120.0) -> None:
    """Delete the configuration and poll until reads answer not-found."""
    _teardown(
        lambda: r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id),
        "ResourceNotFoundException",
    )()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"configuration still readable {budget_s} s after its delete")
        time.sleep(2)


def _ids_with_token(r53r, token: str) -> list[str]:
    """Ids of every configuration whose CreatorRequestId equals ``token``, across pages."""
    found: list[str] = []
    pages = r53r.get_paginator("list_resolver_query_log_configs").paginate(
        Filters=[{"Name": "CreatorRequestId", "Values": [token]}]
    )
    for page in pages:
        found.extend(c["Id"] for c in page["ResolverQueryLogConfigs"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Resending CreateResolverQueryLogConfig with the same CreatorRequestId and parameters answers
    with the configuration the first call made and creates no second one, so a retry is safe.
    """
    r53r = ctx.client("route53resolver")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-qlcrep-").lower()
    make = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        make["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**make)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})

    token = ctx.unique_name("sim2real-qlcrep-tok-")
    request = {
        "Name": ctx.unique_name("sim2real-qlcrep-"),
        "DestinationArn": f"arn:aws:s3:::{bucket}",
        "CreatorRequestId": token,
        "Tags": _LABEL,
    }
    first = r53r.create_resolver_query_log_config(**request)["ResolverQueryLogConfig"]
    first_id = first["Id"]
    ctx.on_cleanup(lambda c=first_id: _drop_config(r53r, c))
    assert re.fullmatch(r"rqlc-[0-9a-f]+", first_id), f"first create minted an id shaped {first_id[:6]!r}..."
    assert first["CreatorRequestId"] == token, (
        f"first create echoed CreatorRequestId {first['CreatorRequestId']!r}, sent {token!r}"
    )

    second = r53r.create_resolver_query_log_config(**request)["ResolverQueryLogConfig"]
    if second["Id"] != first_id:
        ctx.on_cleanup(lambda c=second["Id"]: _drop_config(r53r, c))
    for field in ("Id", "Arn", "Name", "DestinationArn", "CreatorRequestId", "CreationTime"):
        assert second.get(field) == first.get(field), (
            f"the replayed create answered {field}={second.get(field)!r}, "
            f"the first create {first.get(field)!r}"
        )

    deadline = time.monotonic() + 60
    while True:
        held = _ids_with_token(r53r, token)
        if held == [first_id] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert held == [first_id], (
        f"{len(held)} configuration(s) carry the token after the replay; expected only the first one"
    )

    stored = r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=first_id)[
        "ResolverQueryLogConfig"
    ]
    assert (stored["Name"], stored["DestinationArn"]) == (request["Name"], request["DestinationArn"]), (
        f"the stored configuration reads {stored['Name']!r} -> {stored['DestinationArn']!r}, "
        f"expected {request['Name']!r} -> {request['DestinationArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
