"""put-resource-policy-under-a-non-default-name-rejected-and-reads-stay-open."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resource-policy-under-a-non-default-name-rejected-and-reads-stay-open"
GROUP = "resource-policy"
SERVICES = ["secretsmanager"]

VALUE = "named-policy-probe-value"
OTHER_NAME = "reader-lock"
MISSING = "ResourceNotFoundException"
DENIED = "AccessDeniedException"
EXPLICIT_DENY = "with an explicit deny in a resource-based policy"


def _outcome(fn) -> tuple:
    """("ok", result) when ``fn`` succeeds, else ("error", code, message)."""
    try:
        return ("ok", fn())
    except ClientError as exc:
        err = exc.response["Error"]
        return ("error", err["Code"], err["Message"])


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, but it returned {result!r}")


def _read(sm, arn: str) -> tuple:
    got = _outcome(lambda: sm.get_secret_value(SecretId=arn))
    return ("ok", got[1]["SecretString"]) if got[0] == "ok" else got


def _settle(probe, done, *, budget_s: float, what: str) -> tuple:
    """Poll ``probe`` (read first, 2 s apart) until ``done`` holds; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f} s; last read {last!r}")
        time.sleep(2)


def _policy_names(sm, arn: str) -> list[str]:
    names: list[str] = []
    for page in sm.get_paginator("list_resource_policies").paginate(SecretId=arn):
        names.extend(p["PolicyName"] for p in page["ResourcePolicies"])
    return names


def _drop_secret(sm, arn: str) -> None:
    """Force-delete the secret, then poll DescribeSecret until it reports the secret missing."""
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != MISSING:
            raise
    for _ in range(30):
        try:
            sm.describe_secret(SecretId=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == MISSING:
                return
            raise
        time.sleep(2)
    raise AssertionError("the secret was still described 60 s after its forced delete")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutResourcePolicy under a name other than default is refused and attaches nothing: reads stay
    open and no policy lists, while the same deny document under default refuses GetSecretValue.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutResourcePolicy.html
    """
    sm = ctx.client("secretsmanager")

    made = sm.create_secret(
        Name=ctx.unique_name("sim2real-behav-pnamed-"),
        SecretString=VALUE,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = made["ARN"]
    ctx.on_cleanup(lambda a=arn: _drop_secret(sm, a))

    opened = _read(sm, arn)
    assert opened == ("ok", VALUE), f"the new secret must read back its value first; got {opened!r}"

    # Deny every principal of the owning account the value read; nothing else is denied.
    deny_reads = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoValueReads",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "secretsmanager:GetSecretValue",
            "Resource": "*",
        }],
    })

    refused = _refused(lambda: sm.put_resource_policy(
        SecretId=arn, ResourcePolicy=deny_reads, PolicyName=OTHER_NAME
    ))
    want = (
        "InvalidParameterException",
        "Resource policy name is not valid for PutResourcePolicy.",
    )
    assert refused == want, f"attaching under {OTHER_NAME!r}: expected {want!r}, got {refused!r}"

    listed = _policy_names(sm, arn)
    assert listed == [], f"the refused attach left policies listed: {listed!r}"
    still_open = _read(sm, arn)
    assert still_open == ("ok", VALUE), (
        f"after the refused attach the value must still read; got {still_open!r}"
    )

    # The legal neighbour: the identical document under the default name is attached and enforced.
    attached = sm.put_resource_policy(SecretId=arn, ResourcePolicy=deny_reads, PolicyName="default")
    assert attached["PolicyName"] == "default", f"PutResourcePolicy answered {attached!r}"
    locked = _settle(
        lambda: _read(sm, arn), lambda r: r[:2] == ("error", DENIED),
        budget_s=90, what="the default-named deny refusing GetSecretValue",
    )
    assert EXPLICIT_DENY in locked[2], (
        f"the read must be refused by the resource policy's explicit deny; got {locked!r}"
    )
    after = _policy_names(sm, arn)
    assert after == ["default"], f"ListResourcePolicies after the default attach: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
