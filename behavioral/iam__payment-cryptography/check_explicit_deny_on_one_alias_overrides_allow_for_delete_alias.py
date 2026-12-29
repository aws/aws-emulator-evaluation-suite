"""explicit-deny-on-one-alias-overrides-allow-for-delete-alias."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-deny-on-one-alias-overrides-allow-for-delete-alias"
GROUP = "authorization"
SERVICES = ["iam", "payment-cryptography"]

_DELETE = "payment-cryptography:DeleteAlias"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; raises when ``fn`` succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _assumed(ctx, sts, role_arn: str, session: str):
    """payment-cryptography client for one session of ``role_arn``."""
    delay = 2.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            # The trust policy of a just-created role answers AccessDenied until it is visible.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 8.0)
    return ctx.client("payment-cryptography", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _create_when_permitted(pc, alias_name: str) -> dict:
    """CreateAlias as the role; AccessDeniedException is retried while the inline policy propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return pc.create_alias(AliasName=alias_name)["Alias"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 8.0)
    raise AssertionError("unreachable")


def _lookup(pc, alias_name: str) -> str:
    """"present" when ``alias_name`` reads back, otherwise the GetAlias error code."""
    try:
        found = pc.get_alias(AliasName=alias_name)["Alias"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present" if found.get("AliasName") == alias_name else f"other alias {found!r}"


def _until(ctx, read, want, label: str) -> None:
    """Re-read until ``read()`` equals ``want`` or the bounded deadline passes."""
    left = ctx.time_left()
    end = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    got = read()
    while got != want and time.monotonic() < end:
        time.sleep(2.0)
        got = read()
    assert got == want, f"{label}: got {got!r}, expected {want!r}"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny of DeleteAlias on one alias wins over an Allow covering it: the delete is
    refused and the alias survives, while the same role deletes a sibling alias the Deny does not name.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    owner = ctx.client("payment-cryptography")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-pcdeny-")
    stem = ctx.unique_name("sim2real-pcdeny-")
    guarded = f"alias/{stem}-guarded"
    sibling = f"alias/{stem}-sibling"

    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    arn_prefix = f"arn:{partition}:payment-cryptography:{ctx.region}:{ctx.account}:alias"
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["payment-cryptography:CreateAlias", "payment-cryptography:GetAlias", _DELETE],
                "Resource": f"{arn_prefix}/{stem}-*",
            },
            {"Effect": "Deny", "Action": _DELETE, "Resource": f"{arn_prefix}/{stem}-guarded"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="deny-one", PolicyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="deny-one"), "NoSuchEntity"
    ))

    for name in (guarded, sibling):
        ctx.on_cleanup(_teardown(lambda a=name: owner.delete_alias(AliasName=a),
                                 "ResourceNotFoundException"))

    session = "deny-one-alias"
    pc = _assumed(ctx, sts, role["Arn"], session)

    first = _create_when_permitted(pc, guarded)
    assert first.get("AliasName") == guarded, f"CreateAlias for the guarded alias returned {first!r}"
    second = pc.create_alias(AliasName=sibling)["Alias"]
    assert second.get("AliasName") == sibling, f"CreateAlias for the sibling alias returned {second!r}"
    for name in (guarded, sibling):
        _until(ctx, lambda a=name: _lookup(owner, a), "present", f"{name} after the role created it")

    code, msg = _refused(lambda: pc.delete_alias(AliasName=guarded))
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{session}"
    want = (
        f"User: {caller} is not authorized to perform: {_DELETE} on resource: {guarded} "
        f"with an explicit deny in an identity-based policy"
    )
    assert code == "AccessDeniedException", f"DeleteAlias of the guarded alias was refused with {code!r}"
    assert msg == want, f"refusal message was {msg!r}, expected {want!r}"

    kept = owner.get_alias(AliasName=guarded)["Alias"]
    assert kept.get("AliasName") == guarded, f"the guarded alias reads back as {kept!r} after the refusal"
    seen = _lookup(pc, guarded)
    assert seen == "present", f"the Deny names only DeleteAlias, yet the role's GetAlias gave {seen!r}"

    pc.delete_alias(AliasName=sibling)
    _until(ctx, lambda: _lookup(owner, sibling), "ResourceNotFoundException",
           "the sibling alias the role deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
