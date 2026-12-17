"""query-log-config-policy-over-30000-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-log-config-policy-over-30000-characters-rejected"
GROUP = "limits"
SERVICES = ["route53resolver"]

_POLICY_MAX = 30000
_SHAREABLE = [
    "route53resolver:AssociateResolverQueryLogConfig",
    "route53resolver:DisassociateResolverQueryLogConfig",
    "route53resolver:ListResolverQueryLogConfigs",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _policy_of_length(account: str, config_arn: str, sid: str, length: int) -> str:
    """A policy sharing ``config_arn`` with this account, padded with JSON whitespace."""
    doc = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": sid,
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                    "Action": _SHAREABLE,
                    "Resource": config_arn,
                }
            ],
        },
        separators=(",", ":"),
    )
    pad = length - len(doc)
    assert pad >= 0, f"the policy is already {len(doc)} characters, over {length}"
    return "{" + " " * pad + doc[1:]


def _stored_statement(r53r, config_arn: str) -> dict:
    stored = r53r.get_resolver_query_log_config_policy(Arn=config_arn)
    return json.loads(stored["ResolverQueryLogConfigPolicy"])["Statement"][0]


def _wait_config(r53r, config_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)[
            "ResolverQueryLogConfig"
        ]["Status"]
        if status in ("CREATED", "FAILED") or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _delete_config(r53r, config_id: str) -> None:
    """Delete the configuration and wait until it is gone, so its bucket can go after it."""
    r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    deadline = time.monotonic() + 40
    while True:
        try:
            r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"query logging configuration {config_id} still present")
        time.sleep(2)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A query logging configuration policy of exactly 30000 characters is stored, and one of
    30001 is refused with a validation error while the stored policy stays the 30000 one.
    """
    r53r = ctx.client("route53resolver")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-qlp-").lower()

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    created = r53r.create_resolver_query_log_config(
        Name=ctx.unique_name("sim2real-behav-qlp-cfg-")[:64],
        DestinationArn=f"arn:aws:s3:::{bucket}",
        CreatorRequestId=ctx.unique_name("sim2real-qlp-req-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverQueryLogConfig"]
    config_id, config_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_config(r53r, config_id), "ResourceNotFoundException")
    )
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 90.0))
    status = _wait_config(r53r, config_id, cap)
    assert status == "CREATED", f"the query logging configuration reached {status!r}"

    sid_at_limit = "AtLimit" + config_id.replace("-", "")
    at_limit = _policy_of_length(ctx.account, config_arn, sid_at_limit, _POLICY_MAX)
    assert len(at_limit) == _POLICY_MAX, f"built a policy of {len(at_limit)} characters"
    put = r53r.put_resolver_query_log_config_policy(
        Arn=config_arn, ResolverQueryLogConfigPolicy=at_limit
    )
    assert put["ReturnValue"] is True, f"a {_POLICY_MAX}-character policy answered {put!r}"
    stored = _stored_statement(r53r, config_arn)
    assert stored["Sid"] == sid_at_limit and stored["Resource"] == config_arn, (
        f"the stored statement is {stored!r}; expected Sid {sid_at_limit!r} on {config_arn!r}"
    )

    over = _policy_of_length(ctx.account, config_arn, "OverLimit" + sid_at_limit, _POLICY_MAX + 1)
    got = _refusal(
        lambda: r53r.put_resolver_query_log_config_policy(
            Arn=config_arn, ResolverQueryLogConfigPolicy=over
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'resolverQueryLogConfigPolicy' "
        f"failed to satisfy constraint: Member must have length less than or equal to "
        f"{_POLICY_MAX}",
    )
    assert got == expected, (
        f"a {_POLICY_MAX + 1}-character policy was refused with code {got[0]!r} and a "
        f"{len(got[1])}-character message starting {got[1][:160]!r}; expected {expected[0]!r} "
        f"and a {len(expected[1])}-character message starting {expected[1][:160]!r}"
    )

    after = _stored_statement(r53r, config_arn)
    assert after["Sid"] == sid_at_limit, (
        f"after the refused put the stored statement is {after!r}; expected Sid {sid_at_limit!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
