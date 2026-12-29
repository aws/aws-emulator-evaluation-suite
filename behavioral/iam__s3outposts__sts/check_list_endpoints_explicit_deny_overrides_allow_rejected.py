"""list-endpoints-explicit-deny-overrides-allow-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-endpoints-explicit-deny-overrides-allow-rejected"
GROUP = "authorization"
SERVICES = ["iam", "s3outposts", "sts"]

ACTION = "s3-outposts:ListEndpoints"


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
        "Action": "sts:AssumeRole",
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


def _outposts_client(ctx, sts, arn, session):
    creds = _while_denied(ctx, {"AccessDenied"}, lambda: sts.assume_role(
        RoleArn=arn, RoleSessionName=session, DurationSeconds=900))["Credentials"]
    return ctx.client("s3outposts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny on s3-outposts:ListEndpoints beside an Allow for it refuses the call as an explicit
    deny, while a twin role holding only the Allow lists endpoints.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    allow = {"Effect": "Allow", "Action": ACTION, "Resource": "*"}
    deny = {"Effect": "Deny", "Action": ACTION, "Resource": "*"}
    # A second allowed action proves, in the denied role's own session, that its policy is in force.
    probe = {"Effect": "Allow", "Action": "s3-outposts:ListOutpostsWithS3", "Resource": "*"}
    _, open_arn = _role(ctx, iam, partition, "sim2real-xsvc-s3o-allow-", [allow])
    shut_name, shut_arn = _role(ctx, iam, partition, "sim2real-xsvc-s3o-deny-",
                                [allow, probe, deny])

    open_s3o = _outposts_client(ctx, sts, open_arn, "lister")
    listed = _while_denied(ctx, {"AccessDeniedException"}, lambda: open_s3o.list_endpoints())
    assert isinstance(listed.get("Endpoints"), list), (
        f"ListEndpoints under the Allow alone carries no Endpoints list: {listed!r}"
    )

    shut_s3o = _outposts_client(ctx, sts, shut_arn, "lister")
    landed = _while_denied(ctx, {"AccessDeniedException"}, lambda: shut_s3o.list_outposts_with_s3())
    assert isinstance(landed.get("Outposts"), list), (
        f"ListOutpostsWithS3, allowed beside the Deny, has no Outposts list: {landed!r}"
    )
    got = _refusal(lambda: shut_s3o.list_endpoints())
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{shut_name}/lister"
    scope = f"arn:{partition}:s3-outposts:{ctx.region}:{ctx.account}:outpost/*/endpoint/*"
    assert got == ("AccessDeniedException",
                   f"User: {session_arn} is not authorized to perform: {ACTION} on resource: "
                   f"{scope} with an explicit deny in an identity-based policy"), (
        f"ListEndpoints under an Allow and a Deny answered {got!r}"
    )

    held = iam.get_role_policy(RoleName=shut_name, PolicyName="s3o-access")["PolicyDocument"]
    effects = sorted(s["Effect"] for s in held["Statement"])
    assert effects == ["Allow", "Allow", "Deny"], f"the denied role's policy holds {effects!r}"

    again = open_s3o.list_endpoints()
    assert isinstance(again.get("Endpoints"), list), (
        f"the Allow-only role was refused after its twin was denied: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
