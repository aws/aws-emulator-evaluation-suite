"""create-resolver-query-log-config-all-digit-name-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-query-log-config-all-digit-name-rejected"
GROUP = "query-log-config"
SERVICES = ["route53resolver"]

_LABEL = [{"Key": "sim2real", "Value": "qlc-digit-name"}]


def _rejection(fn) -> tuple[str, str]:
    """The (code, message) AWS refuses ``fn`` with; an accepted call is itself a failure."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {reply!r}")


def _clear_bucket(s3, bucket: str) -> None:
    """Delete the destination bucket after removing whatever Resolver wrote to it."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _clear_config(r53r, config_id: str, budget_s: float = 120.0) -> None:
    """Delete a configuration and hold until it reads as not found."""
    try:
        r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit = time.monotonic() + budget_s
    while True:
        try:
            r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"configuration readable {budget_s} s after its delete")
        time.sleep(2)


def _with_token(r53r, token: str) -> list[str]:
    """Configuration ids created under ``token``, all pages."""
    out: list[str] = []
    for page in r53r.get_paginator("list_resolver_query_log_configs").paginate(
        Filters=[{"Name": "CreatorRequestId", "Values": [token]}]
    ):
        out.extend(c["Id"] for c in page["ResolverQueryLogConfigs"])
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A query logging configuration Name made only of digits fails the Name pattern and creates
    nothing, while the same digits with one letter in front are accepted.
    """
    r53r = ctx.client("route53resolver")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-qlcdig-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=bucket: _clear_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    destination = f"arn:aws:s3:::{bucket}"

    seed = ctx.unique_name("sim2real-qlcdig-n-").encode()
    digits = str(int(hashlib.sha256(seed).hexdigest()[:12], 16))
    refused_token = ctx.unique_name("sim2real-qlcdig-bad-")
    created: dict = {}

    def digit_create():
        reply = r53r.create_resolver_query_log_config(
            Name=digits, DestinationArn=destination, CreatorRequestId=refused_token, Tags=_LABEL
        )
        created["id"] = reply["ResolverQueryLogConfig"]["Id"]
        return reply

    try:
        got = _rejection(digit_create)
    finally:
        if created.get("id"):
            ctx.on_cleanup(lambda c=created["id"]: _clear_config(r53r, c))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{digits}' at 'name' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: (?!^[0-9]+$)([a-zA-Z0-9\\-_' ']+)",
    )
    assert got == expected, f"an all-digit Name drew {got!r}, expected {expected!r}"
    assert _with_token(r53r, refused_token) == [], "the refused create left a configuration behind"

    letter_name = f"q{digits}"
    good_token = ctx.unique_name("sim2real-qlcdig-ok-")
    control = r53r.create_resolver_query_log_config(
        Name=letter_name, DestinationArn=destination, CreatorRequestId=good_token, Tags=_LABEL
    )["ResolverQueryLogConfig"]
    control_id = control["Id"]
    ctx.on_cleanup(lambda c=control_id: _clear_config(r53r, c))
    assert re.fullmatch(r"rqlc-[0-9a-f]+", control_id), f"control id shaped {control_id[:6]!r}..."
    read = r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=control_id)["ResolverQueryLogConfig"]
    assert read["Name"] == letter_name, f"the accepted configuration reads Name {read['Name']!r}"

    deadline = time.monotonic() + 60
    while True:
        listed = _with_token(r53r, good_token)
        if listed == [control_id] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == [control_id], (
        f"the listing filtered on the accepted create's token holds {len(listed)} configuration(s), "
        "expected exactly the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
