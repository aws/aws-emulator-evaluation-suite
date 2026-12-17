"""put-query-log-config-policy-malformed-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-query-log-config-policy-malformed-arn-rejected"
GROUP = "validation"
SERVICES = ["route53resolver"]

# Resolver ends these refusal messages with a per-request X-Ray trace id; only that tail is masked.
_TRACE_TAIL = re.compile(r' Trace Id: "[^"]+"$')
_GRANTED = [
    "route53resolver:AssociateResolverQueryLogConfig",
    "route53resolver:ListResolverQueryLogConfigs",
]


def _refusal(call):
    """(HTTP status, error code, message with its trace id tail removed) of what ``call`` raises."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, error.get("Code"), _TRACE_TAIL.sub("", error.get("Message", ""))
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _wait_for(read, done, what, budget_s):
    """Call ``read`` every 2 s until ``done`` holds on its result, for at most ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} was still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _budget(ctx, cap_s):
    """``cap_s`` capped by the check's remaining time less a cleanup margin, never under 20 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 30.0))


def _grant(account, resource_arn):
    """A policy letting the owning account associate and list the configuration ``resource_arn``."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "OwningAccountUse",
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                    "Action": _GRANTED,
                    "Resource": resource_arn,
                }
            ],
        }
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutResolverQueryLogConfigPolicy refuses an Arn without the ARN form (InvalidParameterException)
    and an ARN naming no configuration (ResourceNotFoundException), storing nothing; the same policy
    on the ARN of an existing configuration is accepted and read back.
    """
    s3 = ctx.client("s3")
    resolver = ctx.client("route53resolver")
    account = ctx.client("sts").get_caller_identity()["Account"]
    assert re.fullmatch(r"\d{12}", account), f"caller account has an unexpected shape: {account!r}"

    bucket = ctx.unique_name("sim2real-behav-r53r-arnq-")
    # S3 refuses a LocationConstraint that names us-east-1.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    config = resolver.create_resolver_query_log_config(
        Name=ctx.unique_name("sim2real-behav-r53r-arnq-cfg-"),
        DestinationArn=f"arn:aws:s3:::{bucket}",
        CreatorRequestId=ctx.unique_name("sim2real-behav-r53r-arnq-req-"),
    )["ResolverQueryLogConfig"]
    config_id, config_arn = config["Id"], config["Arn"]
    ctx.on_cleanup(lambda: _remove_config(ctx, resolver, config_id), holds_earlier=True)
    assert re.fullmatch(r"rqlc-[0-9a-f]{8,}", config_id), f"configuration id shape: {config_id!r}"
    assert config_arn == (
        f"arn:aws:route53resolver:{ctx.region}:{account}:resolver-query-log-config/{config_id}"
    ), f"configuration ARN {config_arn!r} does not name configuration {config_id!r}"

    settled = _wait_for(
        lambda: resolver.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)[
            "ResolverQueryLogConfig"
        ]["Status"],
        lambda status: status != "CREATING",
        "the query logging configuration status",
        _budget(ctx, 120.0),
    )
    assert settled == "CREATED", f"the query logging configuration settled in {settled!r}"

    not_an_arn = _refusal(
        lambda: resolver.put_resolver_query_log_config_policy(
            Arn="query-log-config-without-arn-form",
            ResolverQueryLogConfigPolicy=_grant(account, config_arn),
        )
    )
    assert not_an_arn == (
        400,
        "InvalidParameterException",
        "[RSLVR-01010] The specified Amazon Resource Name (ARN) is invalid.",
    ), f"an Arn without the ARN form answered {not_an_arn!r}"

    absent_arn = (
        f"arn:aws:route53resolver:{ctx.region}:{account}:resolver-query-log-config/rqlc-0a1b2c3d4e5f60718"
    )
    no_such_config = _refusal(
        lambda: resolver.put_resolver_query_log_config_policy(
            Arn=absent_arn, ResolverQueryLogConfigPolicy=_grant(account, absent_arn)
        )
    )
    assert no_such_config == (
        400,
        "ResourceNotFoundException",
        "[RSLVR-01601] The specified query logging configuration doesn't exist.",
    ), f"a well-formed ARN of an absent configuration answered {no_such_config!r}"

    still_unset = _refusal(lambda: resolver.get_resolver_query_log_config_policy(Arn=config_arn))
    assert still_unset == (400, "AccessDeniedException", "[RSLVR-01600] Access denied"), (
        f"after both refusals, reading the configuration's policy answered {still_unset!r}"
    )

    accepted = resolver.put_resolver_query_log_config_policy(
        Arn=config_arn, ResolverQueryLogConfigPolicy=_grant(account, config_arn)
    )
    assert accepted["ReturnValue"] is True, f"the policy on the existing ARN answered {accepted!r}"

    stored = json.loads(
        resolver.get_resolver_query_log_config_policy(Arn=config_arn)["ResolverQueryLogConfigPolicy"]
    )
    assert stored == json.loads(_grant(account, config_arn)), f"the stored policy reads {stored!r}"


def _remove_config(ctx, resolver, config_id):
    """Delete the query logging configuration, then wait until a read reports it not found."""
    try:
        resolver.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except resolver.exceptions.ResourceNotFoundException:
        return

    def status():
        try:
            return resolver.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)[
                "ResolverQueryLogConfig"
            ]["Status"]
        except resolver.exceptions.ResourceNotFoundException:
            return "NOT_FOUND"

    _wait_for(status, lambda s: s == "NOT_FOUND", "the deleted configuration", _budget(ctx, 180.0))


def _remove_bucket(s3, bucket):
    """Delete every object log delivery left in the bucket, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
