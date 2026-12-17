"""role-session-assumed-with-scoped-credentials-drops-their-scope-down-layer."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-session-assumed-with-scoped-credentials-drops-their-scope-down-layer"
GROUP = "credential-issuance"
SERVICES = ["iam", "sts"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is an assertion failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused and returned {out!r}")


def _settled_refusal(ctx, fn) -> tuple[str, str]:
    """``_refusal(fn)``, asked again with backoff while IAM does not yet accept the new credentials."""
    pause = 1.0
    for _ in range(8):
        code, message = _refusal(fn)
        remaining = ctx.time_left()
        if code != "InvalidClientTokenId" or (remaining is not None and remaining < pause + 45):
            return code, message
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return code, message


def _session_layer_denial(message: str, session_arn: str, role: str) -> str:
    """The GetRole denial a scope-down layer causes; only the console link and the authorization
    id AWS mints per request are read back from ``message``."""
    tail = re.search(r" Go to (\S+) for complete details, or call the GetRequestAuthorizationDetails "
                     r"API with the following authorization id: (\S+)$", message)
    link, auth = (tail.group(1), tail.group(2)) if tail else ("<missing>", "<missing>")
    return (
        f"User: {session_arn} is not authorized to perform: iam:GetRole on resource: role {role} "
        f"because no session policy allows the iam:GetRole action. Go to {link} for complete "
        f"details, or call the GetRequestAuthorizationDetails API with the following authorization "
        f"id: {auth}"
    )


def _until_ok(ctx, fn, codes: tuple[str, ...], attempts: int = 9):
    """``fn()`` retried with backoff while it raises one of ``codes``, for a role or key still propagating."""
    pause = 1.0
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            remaining = ctx.time_left()
            short = remaining is not None and remaining < pause + 45
            if exc.response["Error"]["Code"] not in codes or n == attempts - 1 or short:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("retry loop exited without a result")


def _with(ctx, creds: dict, service: str):
    return ctx.client(service, creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Scoped credentials whose layer allows only sts:AssumeRole cannot read a role, yet the role
    session they assume can, because a scope-down layer is not carried into a new role session.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    caller_arn = sts.get_caller_identity()["Arn"]
    caller = re.fullmatch(rf"arn:(aws[a-z-]*):(?:iam|sts)::{ctx.account}:\S+", caller_arn)
    assert caller, f"the caller ARN has length {len(caller_arn)} and is not an IAM or STS ARN of this account"
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{caller.group(1)}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]})

    def _make_role(prefix: str) -> tuple[str, str]:
        name = ctx.unique_name(prefix)
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
            f"the role ARN has length {len(arn)} and does not name the role created"
        )

        def _drop(role=name):
            try:
                for page in iam.get_paginator("list_role_policies").paginate(RoleName=role):
                    for policy in page["PolicyNames"]:
                        iam.delete_role_policy(RoleName=role, PolicyName=policy)
                iam.delete_role(RoleName=role)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

        ctx.on_cleanup(_drop)
        return name, arn

    worker, worker_arn = _make_role("sim2real-xsvc-wrk-")
    helper, helper_arn = _make_role("sim2real-xsvc-hlp-")
    read_both = {"Effect": "Allow", "Action": "iam:GetRole", "Resource": [worker_arn, helper_arn]}
    iam.put_role_policy(RoleName=worker, PolicyName="worker", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            read_both,
            {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": helper_arn},
        ]}))
    iam.put_role_policy(RoleName=helper, PolicyName="helper", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [read_both]}))

    session = _until_ok(ctx, lambda: sts.assume_role(
        RoleArn=worker_arn, RoleSessionName="worker", DurationSeconds=1800), ("AccessDenied",))
    session_arn = session["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/{re.escape(worker)}/worker",
                        session_arn), f"the worker session ARN has length {len(session_arn)} and names another role"
    session_iam = _with(ctx, session["Credentials"], "iam")
    # Positive control: the role session itself reads the role, once its inline policy applies.
    own = _until_ok(ctx, lambda: session_iam.get_role(RoleName=worker),
                    ("AccessDenied", "InvalidClientTokenId"))
    assert own["Role"]["Arn"] == worker_arn, "GetRole with the role session returned another role"

    layer = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": helper_arn},
    ]})
    scoped = _with(ctx, session["Credentials"], "sts").get_scoped_credentials(Policy=layer)
    assert scoped["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {scoped['ScopedPoliciesCount']!r}"
    scoped_creds = scoped["Credentials"]
    _until_ok(ctx, _with(ctx, scoped_creds, "sts").get_caller_identity, ("InvalidClientTokenId",))

    code, message = _settled_refusal(ctx, lambda: _with(ctx, scoped_creds, "iam").get_role(RoleName=worker))
    assert (code, message) == ("AccessDenied", _session_layer_denial(message, session_arn, worker)), (
        f"GetRole with credentials whose layer allows only sts:AssumeRole gave {code!r}: {message!r}"
    )

    hop = _with(ctx, scoped_creds, "sts").assume_role(
        RoleArn=helper_arn, RoleSessionName="from-scoped", DurationSeconds=900)
    hop_arn = hop["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/{re.escape(helper)}/from-scoped",
                        hop_arn), f"the assumed session ARN has length {len(hop_arn)} and names another role"
    hop_sts = _with(ctx, hop["Credentials"], "sts")
    who = _until_ok(ctx, hop_sts.get_caller_identity, ("InvalidClientTokenId",))
    assert who["Arn"] == hop_arn, "the new role session authenticates as another principal"

    # The layer that refused GetRole above does not follow the credentials into the new session.
    hop_iam = _with(ctx, hop["Credentials"], "iam")
    for name, arn in ((worker, worker_arn), (helper, helper_arn)):
        read = _until_ok(ctx, lambda n=name: hop_iam.get_role(RoleName=n), ("InvalidClientTokenId",))
        assert read["Role"]["Arn"] == arn, (
            f"GetRole of {name} with the session assumed from scoped credentials returned another role"
        )

    # The scoped credentials stay narrowed after the hop.
    code, message = _refusal(lambda: _with(ctx, scoped_creds, "iam").get_role(RoleName=helper))
    assert (code, message) == ("AccessDenied", _session_layer_denial(message, session_arn, helper)), (
        f"GetRole of the helper role with the scoped credentials gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
