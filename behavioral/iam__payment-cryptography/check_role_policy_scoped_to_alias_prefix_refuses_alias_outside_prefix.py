"""role-policy-scoped-to-alias-prefix-refuses-alias-outside-prefix."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-policy-scoped-to-alias-prefix-refuses-alias-outside-prefix"
GROUP = "authorization"
SERVICES = ["iam", "payment-cryptography"]

_CREATE = "payment-cryptography:CreateAlias"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _role_client(ctx, sts, role_arn: str, session: str):
    """A payment-cryptography client signed by a session of ``role_arn``."""
    pause = 2.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            # A new role's trust policy is refused as AccessDenied until it propagates.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 8.0)
    return ctx.client("payment-cryptography", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _first_allowed_create(pc, alias_name: str) -> dict:
    """CreateAlias as the role, retried on AccessDeniedException while its policy propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            return pc.create_alias(AliasName=alias_name)["Alias"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 8.0)
    raise AssertionError("unreachable")


def _alias_code(admin, alias_name: str) -> str:
    """"present" when GetAlias returns ``alias_name``, else the error code it raised."""
    try:
        found = admin.get_alias(AliasName=alias_name)["Alias"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present" if found.get("AliasName") == alias_name else f"other alias {found!r}"


def _settle(ctx, read, want, what: str):
    """``read()`` until it returns ``want``, bounded by the run's time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    got = read()
    while got != want and time.monotonic() < deadline:
        time.sleep(2.0)
        got = read()
    assert got == want, f"{what}: read {got!r}, expected {want!r}"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role whose inline policy allows CreateAlias only on one alias-name prefix creates an alias
    under that prefix and is refused AccessDeniedException for an alias outside it, which stays absent.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    admin = ctx.client("payment-cryptography")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-pcscope-")
    base = ctx.unique_name("sim2real-pcscope-")
    inside = f"alias/{base}-in-a"
    outside = f"alias/{base}-out-a"

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    alias_arn_base = f"arn:{partition}:payment-cryptography:{ctx.region}:{ctx.account}:alias"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [_CREATE, "payment-cryptography:GetAlias", "payment-cryptography:DeleteAlias"],
            "Resource": f"{alias_arn_base}/{base}-in-*",
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="alias-prefix", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="alias-prefix"),
        "NoSuchEntity",
    ))

    # Registered before either create, so an alias the target wrongly accepts is still deleted.
    for name in (inside, outside):
        ctx.on_cleanup(_teardown(lambda a=name: admin.delete_alias(AliasName=a),
                                 "ResourceNotFoundException"))

    session = "scoped-alias"
    pc = _role_client(ctx, sts, role["Arn"], session)

    made = _first_allowed_create(pc, inside)
    assert made.get("AliasName") == inside, f"CreateAlias inside the prefix returned {made!r}"
    _settle(ctx, lambda: _alias_code(admin, inside), "present", "the alias the role created")
    seen = admin.get_alias(AliasName=inside)["Alias"]
    assert seen.get("AliasName") == inside and "KeyArn" not in seen, (
        f"the alias created by the role reads back as {seen!r}, expected {inside!r} with no key"
    )

    code, msg = _refusal(lambda: pc.create_alias(AliasName=outside))
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{session}"
    want = (
        # The refusal names the alias by its name, not by the ARN the policy matches.
        f"User: {caller} is not authorized to perform: {_CREATE} on resource: {outside} "
        f"because no identity-based policy allows the {_CREATE} action"
    )
    assert code == "AccessDeniedException", f"CreateAlias outside the prefix was refused with {code!r}"
    assert msg == want, f"refusal message was {msg!r}, expected {want!r}"

    code, msg = _refusal(lambda: admin.get_alias(AliasName=outside))
    assert code == "ResourceNotFoundException", (
        f"the refused alias reads back with {code!r}; it must not exist"
    )

    pc.delete_alias(AliasName=inside)
    _settle(ctx, lambda: _alias_code(admin, inside), "ResourceNotFoundException",
            "the alias the role deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
