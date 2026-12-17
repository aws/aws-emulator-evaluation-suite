"""put-query-log-config-policy-disallowed-action-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-query-log-config-policy-disallowed-action-rejected"
GROUP = "validation"
SERVICES = ["route53resolver"]

_TRACE_SUFFIX = re.compile(r' Trace Id: "[^"]+"$')
_SHAREABLE = [
    "route53resolver:AssociateResolverQueryLogConfig",
    "route53resolver:DisassociateResolverQueryLogConfig",
    "route53resolver:ListResolverQueryLogConfigs",
]


def _refusal(call):
    """(HTTP status, code, message without its per-request trace id) of the error ``call`` raises."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, error.get("Code"), _TRACE_SUFFIX.sub("", error.get("Message", ""))
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _poll(read, done, what, budget_s):
    """Read until ``done`` holds, for at most ``budget_s`` seconds."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)


def _budget(ctx, cap_s):
    """``cap_s``, bounded by what the check has left, with a 20 s floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 30.0))


def _share_policy(account, actions, config_arn):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": [f"arn:aws:iam::{account}:root"]},
                    "Action": actions,
                    "Resource": [config_arn],
                }
            ],
        }
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A query logging sharing policy that grants an action outside the three shareable ones is
    refused with InvalidRequestException and stores nothing; the same policy limited to the
    shareable actions is stored and read back.
    """
    s3 = ctx.client("s3")
    resolver = ctx.client("route53resolver")
    account = ctx.client("sts").get_caller_identity()["Account"]
    assert re.fullmatch(r"\d{12}", account), f"caller account has an unexpected shape: {account!r}"

    bucket = ctx.unique_name("sim2real-behav-r53r-qlpol-")
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))

    created = resolver.create_resolver_query_log_config(
        Name=ctx.unique_name("sim2real-behav-qlpol-"),
        DestinationArn=f"arn:aws:s3:::{bucket}",
        CreatorRequestId=ctx.unique_name("sim2real-behav-qlpol-req-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverQueryLogConfig"]
    config_id, config_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(lambda: _delete_config(ctx, resolver, config_id), holds_earlier=True)
    assert re.fullmatch(r"rqlc-[0-9a-f]{8,}", config_id), f"config id shape: {config_id!r}"
    assert config_arn == (
        f"arn:aws:route53resolver:{ctx.region}:{account}:resolver-query-log-config/{config_id}"
    ), f"config ARN {config_arn!r} does not name the new configuration"

    status = _poll(
        lambda: resolver.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)[
            "ResolverQueryLogConfig"
        ]["Status"],
        lambda s: s != "CREATING",
        "query logging configuration status",
        _budget(ctx, 120.0),
    )
    assert status == "CREATED", f"query logging configuration settled in {status!r}"

    widened = _share_policy(
        account, [*_SHAREABLE[:2], "route53resolver:DeleteResolverQueryLogConfig"], config_arn
    )
    refused = _refusal(
        lambda: resolver.put_resolver_query_log_config_policy(
            Arn=config_arn, ResolverQueryLogConfigPolicy=widened
        )
    )
    expected = (
        400,
        "InvalidRequestException",
        "[RSLVR-00312] The specified IAM policy for sharing a query logging configuration with "
        "another AWS account is invalid.",
    )
    assert refused == expected, f"a policy granting DeleteResolverQueryLogConfig answered {refused!r}"

    nothing_stored = _refusal(lambda: resolver.get_resolver_query_log_config_policy(Arn=config_arn))
    assert nothing_stored == (400, "AccessDeniedException", "[RSLVR-01600] Access denied"), (
        f"after the refused put, reading the policy answered {nothing_stored!r}"
    )

    accepted = resolver.put_resolver_query_log_config_policy(
        Arn=config_arn, ResolverQueryLogConfigPolicy=_share_policy(account, _SHAREABLE, config_arn)
    )
    assert accepted["ReturnValue"] is True, f"the shareable policy answered {accepted!r}"

    stored = json.loads(
        resolver.get_resolver_query_log_config_policy(Arn=config_arn)["ResolverQueryLogConfigPolicy"]
    )
    statement = stored["Statement"][0]
    actions = statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]]
    resources = statement["Resource"] if isinstance(statement["Resource"], list) else [
        statement["Resource"]
    ]
    assert sorted(actions) == sorted(_SHAREABLE), f"stored actions {actions!r}"
    assert resources == [config_arn], f"stored resources {resources!r}"


def _delete_config(ctx, resolver, config_id):
    """Delete the configuration and wait until it reads not found."""
    try:
        resolver.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except resolver.exceptions.ResourceNotFoundException:
        return

    def state():
        try:
            return resolver.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)[
                "ResolverQueryLogConfig"
            ]["Status"]
        except resolver.exceptions.ResourceNotFoundException:
            return "GONE"

    _poll(state, lambda s: s == "GONE", "deleted query logging configuration", _budget(ctx, 180.0))


def _empty_and_delete_bucket(s3, bucket):
    """Remove the objects log delivery wrote into the bucket, then the bucket."""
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
