"""list-outposts-with-s3-principal-tag-condition-mismatch-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-outposts-with-s3-principal-tag-condition-mismatch-rejected"
GROUP = "authorization"
SERVICES = ["iam", "s3outposts", "sts"]

TRUST_ACTIONS = ["sts:AssumeRole", "sts:TagSession"]
TAG_KEY = "s3o-team"

def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _end(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60.0)))


def _while_denied(ctx, codes, call):
    """Call ``call`` until IAM changes reach it: retried on ``codes``, ten attempts at most."""
    end = _end(ctx, 150.0)
    pause = 1.0
    for _ in range(9):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    return call()


def _role(ctx, iam, partition, prefix, statements):
    """A role this account's principals may assume, carrying ``statements`` inline."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": TRUST_ACTIONS,
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected form: {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="s3o-access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="s3o-access"),
        "NoSuchEntity"))
    return name, arn


def _outposts_client(ctx, sts, arn, session, **assume):
    creds = _while_denied(ctx, {"AccessDenied"}, lambda: sts.assume_role(
        RoleArn=arn, RoleSessionName=session, DurationSeconds=900, **assume))["Credentials"]
    return ctx.client("s3outposts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Allow on s3-outposts:ListOutpostsWithS3 conditioned on a principal tag admits a session
    tagged with the required value and refuses one tagged otherwise as not authorized.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    gated = {"Effect": "Allow", "Action": "s3-outposts:ListOutpostsWithS3", "Resource": "*",
             "Condition": {"StringEquals": {f"aws:PrincipalTag/{TAG_KEY}": "storage"}}}
    name, arn = _role(ctx, iam, partition, "sim2real-xsvc-s3o-tagged-", [gated])

    member = _outposts_client(ctx, sts, arn, "storage-member",
                              Tags=[{"Key": TAG_KEY, "Value": "storage"}])
    listed = _while_denied(ctx, {"AccessDeniedException"}, lambda: member.list_outposts_with_s3())
    assert isinstance(listed.get("Outposts"), list), (
        f"ListOutpostsWithS3 for the matching session tag carries no Outposts list: {listed!r}"
    )

    outsider = _outposts_client(ctx, sts, arn, "compute-member",
                                Tags=[{"Key": TAG_KEY, "Value": "compute"}])
    got = _refusal(lambda: outsider.list_outposts_with_s3())
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{name}/compute-member"
    assert got == ("AccessDeniedException",
                   f"User: {session_arn} is not authorized to perform this operation"), (
        f"ListOutpostsWithS3 for a session tagged 'compute' answered {got!r}"
    )

    again = member.list_outposts_with_s3()
    assert isinstance(again.get("Outposts"), list), (
        f"the matching session was refused after the other session's denial: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
