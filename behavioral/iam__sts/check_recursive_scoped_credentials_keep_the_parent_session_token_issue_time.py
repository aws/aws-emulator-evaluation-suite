"""recursive-scoped-credentials-keep-the-parent-session-token-issue-time."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recursive-scoped-credentials-keep-the-parent-session-token-issue-time"
GROUP = "credential-issuance"
SERVICES = ["iam", "sts"]

_ROLE_SESSION_S = 3600
_FIRST_LAYER_S = 1500
_SECOND_LAYER_S = 1200
# The cutoff sits this far after the early session was issued, and the late calls wait this far past it.
_CUTOFF_AFTER_ISSUE_S = 20
_MARGIN_PAST_CUTOFF_S = 10
_GATED_POLICY = "issued-before-cutoff"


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


def _identity_denial(message: str, session_arn: str, role: str) -> str:
    """The implicit-deny text for iam:GetRole on ``role``; only the console link and the
    authorization id AWS mints per request are read back from ``message``."""
    tail = re.search(r" Go to (\S+) for complete details, or call the GetRequestAuthorizationDetails "
                     r"API with the following authorization id: (\S+)$", message)
    link, auth = (tail.group(1), tail.group(2)) if tail else ("<missing>", "<missing>")
    return (
        f"User: {session_arn} is not authorized to perform: iam:GetRole on resource: role {role} "
        f"because no identity-based policy allows the iam:GetRole action. Go to {link} for complete "
        f"details, or call the GetRequestAuthorizationDetails API with the following authorization "
        f"id: {auth}"
    )


def _until_ok(ctx, fn, code: str, attempts: int = 9):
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


def _as(ctx, creds: dict, service: str):
    return ctx.client(service, creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _partition(ctx, sts) -> str:
    """The partition of the calling principal's ARN, for a trust principal named before any role exists."""
    arn = sts.get_caller_identity()["Arn"]
    found = re.fullmatch(rf"arn:(aws[a-z-]*):(?:iam|sts)::{ctx.account}:\S+", arn)
    assert found, f"the caller ARN has length {len(arn)} and is not an IAM or STS ARN of this account"
    return found.group(1)


def _assert_session_arn(ctx, arn: str, role: str, session: str) -> None:
    """An AssumeRole session ARN names this account, the role and the session name sent."""
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/{re.escape(role)}/{re.escape(session)}", arn,
    ), f"the session ARN has length {len(arn)} and does not name the role and session sent"


def _issued_at(creds: dict, duration_s: int) -> dt.datetime:
    """The instant STS issued ``creds``, read from the expiration it set ``duration_s`` later."""
    return creds["Expiration"] - dt.timedelta(seconds=duration_s)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Credentials from GetScopedCredentials, and from a second call made with those, keep the
    aws:TokenIssueTime of the role session they scope down, so a cutoff that admits that session
    admits both layers while it refuses a session issued after the cutoff and that session's layer.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role = ctx.unique_name("sim2real-xsvc-tit-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{_partition(ctx, sts)}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"the role ARN has length {len(role_arn)} and does not name the role created"
    )

    def _delete_role(name=role):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_delete_role)

    def _delete_inline(name=role, policy=_GATED_POLICY):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_delete_inline)

    def _gate(cutoff: str | None) -> None:
        """The role's one inline policy: scoping is always allowed, GetRole only before ``cutoff``."""
        statements = [{"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"}]
        if cutoff is not None:
            statements.append({
                "Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn,
                "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff}},
            })
        iam.put_role_policy(RoleName=role, PolicyName=_GATED_POLICY,
                            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))

    _gate(None)

    early_session = ctx.unique_name("sim2real-early-")
    early = _until_ok(ctx, lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=early_session, DurationSeconds=_ROLE_SESSION_S,
    ), "AccessDenied")
    early_creds = early["Credentials"]
    early_arn = early["AssumedRoleUser"]["Arn"]
    _assert_session_arn(ctx, early_arn, role, early_session)
    early_issued = _issued_at(early_creds, _ROLE_SESSION_S)
    cutoff = early_issued + dt.timedelta(seconds=_CUTOFF_AFTER_ISSUE_S)
    _gate(cutoff.strftime("%Y-%m-%dT%H:%M:%SZ"))

    # fixed-wait: the clock must pass the cutoff before the late session and the layers are issued.
    ready_at = time.monotonic() + _CUTOFF_AFTER_ISSUE_S + _MARGIN_PAST_CUTOFF_S
    while time.monotonic() < ready_at:
        time.sleep(2)

    scope = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["iam:GetRole", "sts:GetScopedCredentials"], "Resource": "*",
    }]})
    early_sts = _as(ctx, early_creds, "sts")
    first = early_sts.get_scoped_credentials(Policy=scope, DurationSeconds=_FIRST_LAYER_S)
    first_sts = _as(ctx, first["Credentials"], "sts")
    second = _until_ok(ctx, lambda: first_sts.get_scoped_credentials(
        Policy=scope, DurationSeconds=_SECOND_LAYER_S), "InvalidClientTokenId")

    for label, resp, dur, count in (("first layer", first, _FIRST_LAYER_S, 1),
                                    ("second layer", second, _SECOND_LAYER_S, 2)):
        called = _issued_at(resp["Credentials"], dur)
        assert called > cutoff, (
            f"the {label} was requested at {called.isoformat()}, not after the cutoff {cutoff.isoformat()}"
        )
        assert resp["ScopedPoliciesCount"] == count, (
            f"the {label} reports ScopedPoliciesCount {resp['ScopedPoliciesCount']!r}, expected {count}"
        )
        assert resp["SessionInfo"]["Arn"] == early_arn, (
            f"the {label} names a session ARN of length {len(resp['SessionInfo']['Arn'])}, "
            f"not the early session's"
        )

    late_session = ctx.unique_name("sim2real-late-")
    late = sts.assume_role(RoleArn=role_arn, RoleSessionName=late_session, DurationSeconds=_ROLE_SESSION_S)
    late_creds = late["Credentials"]
    late_arn = late["AssumedRoleUser"]["Arn"]
    _assert_session_arn(ctx, late_arn, role, late_session)
    late_issued = _issued_at(late_creds, _ROLE_SESSION_S)
    assert late_issued > cutoff, (
        f"the late session was issued at {late_issued.isoformat()}, not after the cutoff {cutoff.isoformat()}"
    )
    late_layer = _as(ctx, late_creds, "sts").get_scoped_credentials(Policy=scope)
    assert late_layer["ScopedPoliciesCount"] == 1, (
        f"the late session's layer reports ScopedPoliciesCount {late_layer['ScopedPoliciesCount']!r}"
    )

    # Positive control, and the barrier for the gated policy to apply: the early session reads the role.
    got = _until_ok(ctx, lambda: _as(ctx, early_creds, "iam").get_role(RoleName=role), "AccessDenied")
    assert got["Role"]["Arn"] == role_arn, "GetRole with the early session returned another role"

    for label, creds in (("first layer", first["Credentials"]), ("second layer", second["Credentials"])):
        read = _until_ok(ctx, lambda c=creds: _as(ctx, c, "iam").get_role(RoleName=role), "InvalidClientTokenId")
        assert read["Role"]["Arn"] == role_arn, (
            f"GetRole with the {label} returned another role, length {len(read['Role']['Arn'])}"
        )

    for label, creds in (("late session", late_creds), ("late session's layer", late_layer["Credentials"])):
        code, message = _settled_refusal(ctx, lambda c=creds: _as(ctx, c, "iam").get_role(RoleName=role))
        assert (code, message) == ("AccessDenied", _identity_denial(message, late_arn, role)), (
            f"GetRole with the {label}, issued after the cutoff, gave {code!r}: {message!r}"
        )

    # The early layers still read the role after the late refusals, so the gate holds per session.
    again = _as(ctx, second["Credentials"], "iam").get_role(RoleName=role)
    assert again["Role"]["RoleName"] == role, f"second layer now reads {again['Role']['RoleName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
