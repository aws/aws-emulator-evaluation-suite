"""delete-resource-policy-under-a-non-default-name-rejected-and-the-deny-holds."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-under-a-non-default-name-rejected-and-the-deny-holds"
GROUP = "resource-policy"
SERVICES = ["secretsmanager"]

STORED = "deny-survives-probe-value"
STRAY = "audit_copy"
GONE = "ResourceNotFoundException"
DENIED = "AccessDeniedException"
EXPLICIT_DENY = "with an explicit deny in a resource-based policy"


def _attempt(fn) -> tuple:
    """("ok", response) or ("error", code, message) for one call."""
    try:
        return ("ok", fn())
    except ClientError as exc:
        return ("error", exc.response["Error"]["Code"], exc.response["Error"]["Message"])


def _rejection(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raise AssertionError if it is accepted."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {accepted!r}")


def _value(sm, arn: str) -> tuple:
    got = _attempt(lambda: sm.get_secret_value(SecretId=arn))
    return ("ok", got[1]["SecretString"]) if got[0] == "ok" else got


def _until(read, ok, *, budget_s: float, waiting_for: str) -> tuple:
    """First ``read()`` for which ``ok`` holds, reading every 2 s; raise when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f} s waiting for {waiting_for}; saw {seen!r}")
        time.sleep(2)


def _listed(sm, arn: str) -> list[str]:
    out: list[str] = []
    for page in sm.get_paginator("list_resource_policies").paginate(SecretId=arn):
        out.extend(item["PolicyName"] for item in page["ResourcePolicies"])
    return out


def _purge(sm, arn: str) -> None:
    """Delete without a recovery window, then poll DescribeSecret until it answers not found."""
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != GONE:
            raise
    for _ in range(30):
        try:
            sm.describe_secret(SecretId=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == GONE:
                return
            raise
        time.sleep(2)
    raise AssertionError("DescribeSecret still found the secret 60 s after the forced delete")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteResourcePolicy under a name other than default is refused and the attached default deny
    keeps refusing GetSecretValue; that name reads as not found, and deleting default reopens reads.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteResourcePolicy.html
    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetResourcePolicy.html
    """
    sm = ctx.client("secretsmanager")

    secret = sm.create_secret(
        Name=ctx.unique_name("sim2real-behav-dnamed-"),
        SecretString=STORED,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = secret["ARN"]
    ctx.on_cleanup(lambda a=arn: _purge(sm, a))

    # Only the value read is denied, to every principal of this account; deletes stay allowed.
    lock = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "BlockValueRead",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "secretsmanager:GetSecretValue",
            "Resource": "*",
        }],
    }
    put = sm.put_resource_policy(SecretId=arn, ResourcePolicy=json.dumps(lock))
    assert put["PolicyName"] == "default", f"an unnamed attach must land as default; got {put!r}"

    blocked = _until(
        lambda: _value(sm, arn), lambda r: r[:2] == ("error", DENIED),
        budget_s=90, waiting_for="the attached deny to refuse GetSecretValue",
    )
    assert EXPLICIT_DENY in blocked[2], (
        f"the read must be refused by the resource policy's explicit deny; got {blocked!r}"
    )

    removed = _rejection(lambda: sm.delete_resource_policy(SecretId=arn, PolicyName=STRAY))
    expected = (
        "InvalidParameterException",
        "Resource policy name is not valid for DeleteResourcePolicy.",
    )
    assert removed == expected, f"deleting under {STRAY!r}: expected {expected!r}, got {removed!r}"

    held = _value(sm, arn)
    assert held[:2] == ("error", DENIED) and EXPLICIT_DENY in held[2], (
        f"after the refused delete the deny must still refuse the read; got {held!r}"
    )
    names = _listed(sm, arn)
    assert names == ["default"], f"ListResourcePolicies after the refused delete: {names!r}"
    doc = json.loads(sm.get_resource_policy(SecretId=arn, PolicyName="default")["ResourcePolicy"])
    sids = [s.get("Sid") for s in doc["Statement"]]
    assert sids == ["BlockValueRead"], f"the default policy read back statements {sids!r}"

    stray = _rejection(lambda: sm.get_resource_policy(SecretId=arn, PolicyName=STRAY))
    absent = (GONE, f"Secrets Manager can't find the specified policy for PolicyName: {STRAY}")
    assert stray == absent, f"reading {STRAY!r}: expected {absent!r}, got {stray!r}"

    # Restore: deleting the default policy by its name reopens the read.
    dropped = sm.delete_resource_policy(SecretId=arn, PolicyName="default")
    assert dropped["PolicyName"] == "default", f"DeleteResourcePolicy answered {dropped!r}"
    reopened = _until(
        lambda: _value(sm, arn), lambda r: r[0] == "ok",
        budget_s=90, waiting_for="GetSecretValue to succeed once the default policy is deleted",
    )
    assert reopened == ("ok", STORED), f"after deleting default the value must read; got {reopened!r}"
    empty = _listed(sm, arn)
    assert empty == [], f"ListResourcePolicies after deleting default: {empty!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
