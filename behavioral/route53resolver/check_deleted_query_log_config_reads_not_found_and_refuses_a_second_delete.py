"""deleted-query-log-config-reads-not-found-and-refuses-a-second-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-query-log-config-reads-not-found-and-refuses-a-second-delete"
GROUP = "query-log-config"
SERVICES = ["route53resolver"]

_TRACE = ' Trace Id: "'


def _refusal(fn) -> tuple[str, str]:
    """(code, message without its per-request trace suffix) of the refusal; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        message = err.get("Message", "")
        if _TRACE in message:
            message = message[: message.index(_TRACE)]
        return err["Code"], message
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _gone(r53r, config_id: str) -> bool:
    try:
        r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _wait_gone(r53r, config_id: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while not _gone(r53r, config_id):
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted query logging configuration was readable after {budget_s} s")
        time.sleep(2)


def _delete_config(r53r, config_id: str) -> None:
    """Delete the configuration and wait until it is gone, so its bucket outlives it."""
    try:
        r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_gone(r53r, config_id)


def _delete_bucket(s3, bucket: str) -> None:
    """Empty the bucket (Resolver writes a delivery-check object into it) and delete it."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _listed_ids(r53r, name: str) -> list[str]:
    ids: list[str] = []
    for page in r53r.get_paginator("list_resolver_query_log_configs").paginate(
        Filters=[{"Name": "Name", "Values": [name]}]
    ):
        ids.extend(c["Id"] for c in page["ResolverQueryLogConfigs"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a query logging configuration is deleted, GetResolverQueryLogConfig answers
    ResourceNotFoundException, the listing drops it, and a second delete is refused the same way.
    """
    r53r = ctx.client("route53resolver")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-qlc-").lower()
    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    name = ctx.unique_name("sim2real-qlc-")
    config = r53r.create_resolver_query_log_config(
        Name=name,
        DestinationArn=f"arn:aws:s3:::{bucket}",
        CreatorRequestId=ctx.unique_name("sim2real-qlc-req-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverQueryLogConfig"]
    config_id = config["Id"]
    ctx.on_cleanup(lambda c=config_id: _delete_config(r53r, c))
    assert re.fullmatch(r"rqlc-[0-9a-f]+", config_id), (
        f"CreateResolverQueryLogConfig returned an Id shaped {config_id[:5]!r}..."
    )

    deadline = time.monotonic() + 120
    while True:
        live = r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)[
            "ResolverQueryLogConfig"
        ]
        if live["Status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert live["Status"] == "CREATED", f"the configuration settled in status {live['Status']!r}"
    assert live["Name"] == name, f"GetResolverQueryLogConfig named it {live['Name']!r}"
    assert _listed_ids(r53r, name) == [config_id], "the live configuration is not listed by its Name"

    deleted = r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)[
        "ResolverQueryLogConfig"
    ]
    assert deleted["Id"] == config_id, "DeleteResolverQueryLogConfig answered for another id"
    _wait_gone(r53r, config_id)

    missing = "[RSLVR-01601] The specified query logging configuration doesn't exist."
    got = _refusal(lambda: r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id))
    assert got == ("ResourceNotFoundException", missing), f"reading the deleted configuration gave {got!r}"

    assert _listed_ids(r53r, name) == [], "ListResolverQueryLogConfigs still lists the deleted configuration"

    again = _refusal(lambda: r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id))
    assert again == ("ResourceNotFoundException", missing), f"a second delete gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
