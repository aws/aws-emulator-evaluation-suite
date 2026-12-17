"""list-resolver-query-log-configs-item-agrees-with-get."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolver-query-log-configs-item-agrees-with-get"
GROUP = "consistency"
SERVICES = ["route53resolver"]

_MEMBERS = (
    "Arn", "AssociationCount", "CreationTime", "CreatorRequestId", "DestinationArn",
    "Id", "Name", "OwnerId", "ShareStatus", "Status",
)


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


def _empty_and_delete(s3, bucket: str, attempts: int = 5) -> None:
    """Remove every object (Resolver writes a prefix marker into its destination), then the bucket."""
    for attempt in range(attempts):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == attempts - 1:
                raise
        time.sleep(2 ** attempt)


def _make_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-qlc-dest-").lower()[:63]
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "qlc-dest"}]})
    return bucket


def _delete_config(r53r, config_id: str, budget_s: float = 120.0) -> None:
    """Delete the configuration and wait until it no longer reads, so its bucket goes after it."""
    try:
        r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + budget_s
    while True:
        try:
            r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"query logging configuration still reads after {budget_s} s")
        time.sleep(2)


def _get_created(r53r, config_id: str, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        cfg = r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
        cfg = cfg["ResolverQueryLogConfig"]
        if cfg["Status"] in ("CREATED", "FAILED"):
            assert cfg["Status"] == "CREATED", f"the configuration reached {cfg['Status']!r}"
            return cfg
        assert time.monotonic() < deadline, f"configuration still {cfg['Status']!r} after {budget_s} s"
        time.sleep(2)


def _listed(r53r, filter_name: str, value: str) -> tuple[list[dict], list[int]]:
    items, filtered_counts = [], []
    kwargs = {"Filters": [{"Name": filter_name, "Values": [value]}]}
    while True:
        page = r53r.list_resolver_query_log_configs(**kwargs)
        items.extend(page["ResolverQueryLogConfigs"])
        filtered_counts.append(page["TotalFilteredCount"])
        if not page.get("NextToken"):
            return items, filtered_counts
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one query logging configuration, the ListResolverQueryLogConfigs item found by Name and
    by Id carries the same value as GetResolverQueryLogConfig for every member the two share.
    """
    r53r = ctx.client("route53resolver")
    bucket = _make_bucket(ctx)
    name = ctx.unique_name("sim2real-behav-qlc-agree-")[:64]
    token = ctx.unique_name("sim2real-crq-qlc-")

    created = r53r.create_resolver_query_log_config(
        Name=name,
        DestinationArn=f"arn:aws:s3:::{bucket}",
        CreatorRequestId=token,
        Tags=[{"Key": "sim2real", "Value": "qlc-list-get"}],
    )["ResolverQueryLogConfig"]
    config_id = created["Id"]
    ctx.on_cleanup(lambda i=config_id: _delete_config(r53r, i))
    assert re.fullmatch(r"rqlc-[0-9a-f]+", config_id), f"the create returned id {config_id!r}"
    arn = rf"arn:[^:]+:route53resolver:{re.escape(ctx.region)}:{ctx.account}:resolver-query-log-config/{config_id}"
    assert re.fullmatch(arn, created["Arn"]), f"the create returned ARN {created['Arn']!r}"

    got = _get_created(r53r, config_id)
    assert got["Name"] == name and got["CreatorRequestId"] == token, (
        f"Get returned name/token {got['Name']!r}/{got['CreatorRequestId']!r}"
    )
    assert got["DestinationArn"] == f"arn:aws:s3:::{bucket}", (
        f"Get returned destination {got['DestinationArn']!r}, expected the bucket ARN"
    )
    assert got["OwnerId"] == ctx.account, "Get returned an OwnerId other than the caller's account"

    for filter_name, value in (("Name", name), ("Id", config_id)):
        items, counts = _listed(r53r, filter_name, value)
        assert [i["Id"] for i in items] == [config_id], (
            f"List filtered by {filter_name} returned {len(items)} item(s), expected only the own config"
        )
        assert set(counts) == {1}, f"TotalFilteredCount under the {filter_name} filter was {counts!r}"
        item = items[0]
        for member in _MEMBERS:
            assert item.get(member) == got.get(member), (
                f"under the {filter_name} filter, List has {member}={item.get(member)!r} "
                f"but Get has {got.get(member)!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
