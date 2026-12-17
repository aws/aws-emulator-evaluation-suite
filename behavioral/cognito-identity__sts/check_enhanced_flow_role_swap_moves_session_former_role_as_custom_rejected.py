"""enhanced-flow-role-swap-moves-session-former-role-as-custom-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enhanced-flow-role-swap-moves-session-former-role-as-custom-rejected"
GROUP = "role-selection"
SERVICES = ["cognito-identity", "sts"]

_FED = "cognito-identity.amazonaws.com"
_LABEL = "cognito-identity__sts"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _region_id(ctx, value: str, what: str) -> str:
    """``value``, asserted to be the Region-prefixed UUID Cognito gives pools and identities."""
    assert re.fullmatch(re.escape(ctx.region) + ":" + _UUID, value), (
        f"{what} is not a Region-prefixed UUID: {value!r}"
    )
    return value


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises, naming its result."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _eventually(fn, waiting_on: tuple[str, ...]):
    """``fn()``, retried up to 10 times with backoff while a new role's trust propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in waiting_on or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """In the enhanced flow the pool picks the role: the same guest request signs as whichever
    role SetIdentityPoolRoles attached, and a guest naming the other trusting role as
    CustomRoleArn is refused with InvalidParameterException, before and after the swap.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_swap").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        IdentityPoolTags={"sim2real": _LABEL},
    )["IdentityPoolId"]
    _region_id(ctx, pool_id, "CreateIdentityPool's pool id")
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FED},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_FED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FED}:amr": "unauthenticated"},
            },
        }],
    })
    roles = {}
    for slot in ("first", "second"):
        name = ctx.unique_name(f"sim2real-xsvc-swap-{slot}-")
        roles[slot] = (name, iam.create_role(
            RoleName=name, AssumeRolePolicyDocument=trust,
            Tags=[{"Key": "sim2real", "Value": _LABEL}],
        )["Role"]["Arn"])
        ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    identity_id = _region_id(ctx, ci.get_id(IdentityPoolId=pool_id)["IdentityId"],
                             "GetId's identity id")

    def signs_as() -> str:
        got = _eventually(lambda: ci.get_credentials_for_identity(IdentityId=identity_id),
                          ("InvalidIdentityPoolConfigurationException",))
        creds = got["Credentials"]
        return ctx.client("sts", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretKey"],
            "aws_session_token": creds["SessionToken"],
        }).get_caller_identity()["Arn"]

    def custom(arn: str) -> tuple[str, str]:
        return _refused(lambda: ci.get_credentials_for_identity(
            IdentityId=identity_id, CustomRoleArn=arn))

    for attached, other in (("first", "second"), ("second", "first")):
        name, arn = roles[attached]
        ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"unauthenticated": arn})
        # The pool's new role assignment may take a moment to reach credential vending.
        caller = signs_as()
        for _ in range(10):
            if f":assumed-role/{name}/" in caller:
                break
            time.sleep(2)
            caller = signs_as()
        assert f":assumed-role/{name}/" in caller, (
            f"with the {attached} role attached the guest session signs as {caller!r}"
        )
        refused = custom(roles[other][1])
        assert refused == (
            "InvalidParameterException",
            "Only SAML providers and providers with RoleMappings support custom role ARN.",
        ), (
            f"naming the unattached {other} role as CustomRoleArn answered {refused!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
