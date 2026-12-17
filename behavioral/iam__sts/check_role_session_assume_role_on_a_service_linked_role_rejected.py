"""role-session-assume-role-on-a-service-linked-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-session-assume-role-on-a-service-linked-role-rejected"
GROUP = "credential-issuance"
SERVICES = ["iam", "sts"]

# A service whose service-linked role accepts a CustomSuffix; IAM makes it the role's only trusted principal.
_SERVICE = "autoscaling.amazonaws.com"
_PREFIX = "AWSServiceRoleForAutoScaling_"
_SLR_PATH = f"/aws-service-role/{_SERVICE}/"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is an assertion failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused and returned {out!r}")


def _assume_denial(message: str, session_arn: str, role_arn: str) -> str:
    """The AssumeRole denial text; only the console link and the authorization id AWS mints per
    request are read back from ``message``."""
    tail = re.search(r" Go to (\S+) for complete details, or call the GetRequestAuthorizationDetails "
                     r"API with the following authorization id: (\S+)$", message)
    link, auth = (tail.group(1), tail.group(2)) if tail else ("<missing>", "<missing>")
    return (
        f"User: {session_arn} is not authorized to perform: sts:AssumeRole on resource: {role_arn}. "
        f"Go to {link} for complete details, or call the GetRequestAuthorizationDetails API with the "
        f"following authorization id: {auth}"
    )


def _retry_while(ctx, fn, code: str, attempts: int = 9):
    """``fn()`` retried with backoff while it raises ``code``, for a role or policy still propagating."""
    pause = 1.0
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            remaining = ctx.time_left()
            short = remaining is not None and remaining < pause + 45
            if exc.response["Error"]["Code"] != code or n == attempts - 1 or short:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("retry loop exited without a result")


def _delete_linked_role(iam, name: str) -> None:
    """Delete a service-linked role and wait until IAM no longer returns it."""
    try:
        iam.delete_service_linked_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    deadline = time.monotonic() + 50
    while True:
        try:
            iam.get_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"service-linked role {name} still exists 50 s after its deletion")
        time.sleep(2)


def _delete_role(iam, name: str) -> None:
    """Delete a role the check created, with its inline policies."""
    try:
        for page in iam.get_paginator("list_role_policies").paginate(RoleName=name):
            for policy in page["PolicyNames"]:
                iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role session whose identity policy allows sts:AssumeRole on a service-linked role is refused
    with AccessDenied, because the linked role trusts only its service; the same session assumes a
    role that trusts the account.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    caller_arn = sts.get_caller_identity()["Arn"]
    found = re.fullmatch(rf"arn:(aws[a-z-]*):(?:iam|sts)::{ctx.account}:\S+", caller_arn)
    assert found, f"the caller ARN has length {len(caller_arn)} and is not an IAM or STS ARN of this account"
    partition = found.group(1)

    suffix = ctx.unique_name("s2r-")[-24:]
    linked = f"{_PREFIX}{suffix}"
    slr = iam.create_service_linked_role(AWSServiceName=_SERVICE, CustomSuffix=suffix)["Role"]
    ctx.on_cleanup(lambda name=linked: _delete_linked_role(iam, name))
    slr_arn = slr["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role{re.escape(_SLR_PATH)}{re.escape(linked)}",
                        slr_arn), f"the linked role ARN has length {len(slr_arn)} and another form"
    trust = iam.get_role(RoleName=linked)["Role"]["AssumeRolePolicyDocument"]
    principals = [s.get("Principal") for s in trust["Statement"]]
    assert principals == [{"Service": _SERVICE}], f"the linked role trusts {principals!r}"

    account_trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]})

    def _role(prefix: str) -> tuple[str, str]:
        name = ctx.unique_name(prefix)
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=account_trust,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(lambda role=name: _delete_role(iam, role))
        assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
            f"the role ARN has length {len(arn)} and does not name the role created"
        )
        return name, arn

    target, target_arn = _role("sim2real-xsvc-trg-")
    caller, caller_role_arn = _role("sim2real-xsvc-clr-")
    iam.put_role_policy(RoleName=caller, PolicyName="assume-both", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": [slr_arn, target_arn]}],
    }))

    session = ctx.unique_name("sim2real-ses-")
    hop = _retry_while(ctx, lambda: sts.assume_role(
        RoleArn=caller_role_arn, RoleSessionName=session, DurationSeconds=900), "AccessDenied")
    hop_arn = hop["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/{re.escape(caller)}/{re.escape(session)}", hop_arn,
    ), f"the caller session ARN has length {len(hop_arn)} and names another role or session"
    hop_sts = ctx.client("sts", creds={
        "aws_access_key_id": hop["Credentials"]["AccessKeyId"],
        "aws_secret_access_key": hop["Credentials"]["SecretAccessKey"],
        "aws_session_token": hop["Credentials"]["SessionToken"],
    })

    # Positive control: the same session, under the same policy, assumes a role that trusts the account.
    chained = _retry_while(ctx, lambda: hop_sts.assume_role(
        RoleArn=target_arn, RoleSessionName="chained", DurationSeconds=900), "AccessDenied")
    assert re.fullmatch(rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/{re.escape(target)}/chained",
                        chained["AssumedRoleUser"]["Arn"]), "the chained session names another role"

    code, message = _refusal(lambda: hop_sts.assume_role(
        RoleArn=slr_arn, RoleSessionName="chained", DurationSeconds=900))
    assert (code, message) == ("AccessDenied", _assume_denial(message, hop_arn, slr_arn)), (
        f"assuming the service-linked role from a role session gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
