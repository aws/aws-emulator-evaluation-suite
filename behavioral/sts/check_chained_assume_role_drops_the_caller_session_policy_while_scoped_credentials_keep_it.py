"""chained-assume-role-drops-the-caller-session-policy-while-scoped-credentials-keep-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chained-assume-role-drops-the-caller-session-policy-while-scoped-credentials-keep-it"
GROUP = "session-policy-layering"
SERVICES = ["sts"]

_DENIAL = re.compile(
    r"(?P<head>.+?) Go to (?P<link>https://\S+) for complete details, or call the "
    r"GetRequestAuthorizationDetails API with the following authorization id: (?P<auth>[A-Za-z0-9]+)"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _until_admitted(ctx, fn, *codes: str):
    """Call ``fn`` again while it answers one of ``codes``, which a new role, policy or key gives
    until it applies."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            left = 300.0 if left is None else left
            if exc.response["Error"]["Code"] not in codes or attempt == 9 or left < pause + 30:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _session_denial(message: str, caller: str, action: str, role: str) -> str:
    """The AccessDenied text for an action no session policy allows, rebuilt from known values;
    only the console link and the per-request authorization id are carried over from ``message``."""
    parts = _DENIAL.fullmatch(message)
    assert parts, f"AccessDenied message of {len(message)} chars has no link and authorization id"
    head = (
        f"User: {caller} is not authorized to perform: iam:{action} on resource: role {role} "
        f"because no session policy allows the iam:{action} action."
    )
    return (
        f"{head} Go to {parts['link']} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {parts['auth']}"
    )


def _as(ctx, creds: dict, service: str):
    return ctx.client(
        service,
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


def _doc(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role session chained with AssumeRole carries only its own session policy, so it gains an
    action the caller's session policy withheld, while GetScopedCredentials with the same policy
    keeps the caller's session policy as a layer and so allows neither action."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    trust = _doc({
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    })
    marker = [{"Key": "sim2real", "Value": CHECK}]

    target_name = ctx.unique_name("sim2real-chain-target-")
    target_arn = iam.create_role(
        RoleName=target_name, AssumeRolePolicyDocument=trust, Tags=marker
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=target_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    reads = {"Effect": "Allow", "Action": ["iam:GetRole", "iam:ListRoleTags"], "Resource": target_arn}
    iam.put_role_policy(RoleName=target_name, PolicyName="reads", PolicyDocument=_doc(reads))
    ctx.on_cleanup(_teardown(
        lambda n=target_name: iam.delete_role_policy(RoleName=n, PolicyName="reads"), "NoSuchEntity"
    ))

    origin_name = ctx.unique_name("sim2real-chain-origin-")
    iam.create_role(RoleName=origin_name, AssumeRolePolicyDocument=trust, Tags=marker)
    ctx.on_cleanup(_teardown(lambda n=origin_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    origin_grants = _doc(
        reads,
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": target_arn},
        {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
    )
    iam.put_role_policy(RoleName=origin_name, PolicyName="grants", PolicyDocument=origin_grants)
    ctx.on_cleanup(_teardown(
        lambda n=origin_name: iam.delete_role_policy(RoleName=n, PolicyName="grants"), "NoSuchEntity"
    ))

    # The caller's session policy keeps GetRole and the two credential calls, and withholds ListRoleTags.
    caller_policy = _doc(
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": target_arn},
        {"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:GetScopedCredentials"], "Resource": "*"},
    )
    # The second policy keeps only ListRoleTags.
    second_policy = _doc({"Effect": "Allow", "Action": "iam:ListRoleTags", "Resource": target_arn})

    caller_session = ctx.unique_name("caller-")
    first = _until_admitted(ctx, lambda: sts.assume_role(
        RoleArn=f"arn:aws:iam::{ctx.account}:role/{origin_name}",
        RoleSessionName=caller_session, Policy=caller_policy,
    ), "AccessDenied")
    caller_arn = first["AssumedRoleUser"]["Arn"]
    assert caller_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{origin_name}/{caller_session}", (
        f"caller session ARN of length {len(caller_arn)} does not name the role and session"
    )
    caller_iam = _as(ctx, first["Credentials"], "iam")
    caller_sts = _as(ctx, first["Credentials"], "sts")

    # Positive control: the caller reads the role, so its role policy is in force.
    seen = _until_admitted(ctx, lambda: caller_iam.get_role(RoleName=target_name), "AccessDenied")
    assert seen["Role"]["Arn"] == target_arn, f"GetRole returned {seen['Role']['Arn']!r}"
    code, message = _refusal(lambda: caller_iam.list_role_tags(RoleName=target_name))
    assert (code, message) == (
        "AccessDenied", _session_denial(message, caller_arn, "ListRoleTags", target_name)
    ), f"caller ListRoleTags gave {code!r}: {message!r}"

    # AssumeRole from the caller: the new session's policies replace the caller's.
    chained_session = ctx.unique_name("chained-")
    second = _until_admitted(ctx, lambda: caller_sts.assume_role(
        RoleArn=target_arn, RoleSessionName=chained_session, Policy=second_policy,
    ), "AccessDenied")
    chained_arn = second["AssumedRoleUser"]["Arn"]
    assert chained_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{target_name}/{chained_session}", (
        f"chained session ARN of length {len(chained_arn)} does not name the target role and session"
    )
    chained_iam = _as(ctx, second["Credentials"], "iam")
    listed = _until_admitted(
        ctx, lambda: chained_iam.list_role_tags(RoleName=target_name), "InvalidClientTokenId", "AccessDenied"
    )["Tags"]
    assert listed == marker, f"chained session ListRoleTags returned {listed!r}, expected {marker!r}"
    code, message = _refusal(lambda: chained_iam.get_role(RoleName=target_name))
    assert (code, message) == (
        "AccessDenied", _session_denial(message, chained_arn, "GetRole", target_name)
    ), f"chained session GetRole gave {code!r}: {message!r}"

    # GetScopedCredentials from the caller with the same policy: a layer on top of the caller's.
    scoped = caller_sts.get_scoped_credentials(Policy=second_policy)
    assert scoped["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {scoped['ScopedPoliciesCount']!r}"
    assert scoped["SessionInfo"]["Arn"] == caller_arn, (
        f"scoped SessionInfo.Arn of length {len(scoped['SessionInfo']['Arn'])} is not the caller's"
    )
    scoped_iam = _as(ctx, scoped["Credentials"], "iam")
    scoped_sts = _as(ctx, scoped["Credentials"], "sts")
    who = _until_admitted(ctx, scoped_sts.get_caller_identity, "InvalidClientTokenId")
    assert who["Arn"] == caller_arn, f"scoped credentials act as an ARN of length {len(who['Arn'])}"
    code, message = _refusal(lambda: scoped_iam.list_role_tags(RoleName=target_name))
    assert (code, message) == (
        "AccessDenied", _session_denial(message, caller_arn, "ListRoleTags", target_name)
    ), f"scoped ListRoleTags gave {code!r}: {message!r}"
    code, message = _refusal(lambda: scoped_iam.get_role(RoleName=target_name))
    assert (code, message) == (
        "AccessDenied", _session_denial(message, caller_arn, "GetRole", target_name)
    ), f"scoped GetRole gave {code!r}: {message!r}"

    # Neither derived credential changed what the caller and the chained session may do.
    again = caller_iam.get_role(RoleName=target_name)["Role"]["Arn"]
    assert again == target_arn, f"caller GetRole afterwards returned {again!r}"
    relisted = chained_iam.list_role_tags(RoleName=target_name)["Tags"]
    assert relisted == marker, f"chained ListRoleTags afterwards returned {relisted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
