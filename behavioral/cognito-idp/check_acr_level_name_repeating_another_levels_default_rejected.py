"""acr-level-name-repeating-another-levels-default-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acr-level-name-repeating-another-levels-default-rejected"
GROUP = "acr-levels"
SERVICES = ["cognito-idp"]

_POOL_GONE = "ResourceNotFoundException"
_TAKEN = "urn:cognito:loa:1"
_FREE = "urn:example:assurance:otp"


def _undo(call, *gone: str):
    """Cleanup that runs ``call`` and raises unless the error says the resource is already gone."""

    def run_it() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _pools_named(idp, name: str) -> list[str]:
    """Ids of every user pool in the Region whose name is exactly ``name``."""
    ids = []
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        ids += [p["Id"] for p in page["UserPools"] if p["Name"] == name]
    return ids


def _refusal(ctx, idp, **request) -> tuple[str, str]:
    """(code, message) of a CreateUserPool expected to be refused; a created pool is deleted."""
    try:
        made = idp.create_user_pool(**request)
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    pool = made["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), _POOL_GONE))
    raise AssertionError(f"CreateUserPool accepted the request and returned a pool: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUserPool refuses a Level2 ACR name equal to the default name Level1 keeps, creating no
    pool, while a Level2 name no other level holds is accepted and reported back.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CreateUserPool.html
    """
    idp = ctx.client("cognito-idp")
    refused_name = ctx.unique_name("sim2real-behav-acrdup-")
    code, message = _refusal(
        ctx, idp, PoolName=refused_name, UserPoolTier="ESSENTIALS",
        AcrConfiguration={"Level2": {"AcrValue": _TAKEN}}, UserPoolTags={"sim2real": CHECK},
    )
    assert code == "InvalidParameterException", f"duplicate ACR name refused with {code!r}"
    assert message == "AcrConfiguration values must be unique across all levels.", f"duplicate ACR name refusal message was {message!r}"
    stray = _pools_named(idp, refused_name)
    assert stray == [], f"the refused request still left {len(stray)} pool(s) under its name"

    kept = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-acruniq-"), UserPoolTier="ESSENTIALS",
        AcrConfiguration={"Level2": {"AcrValue": _FREE}}, UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool = kept["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), _POOL_GONE))
    levels = idp.describe_user_pool(UserPoolId=pool)["UserPool"].get("AcrConfiguration", {})
    assert levels.get("Level2") == {"AcrValue": _FREE}, f"Level2 read back as {levels.get('Level2')!r}"
    assert levels.get("Level1") == {"AcrValue": _TAKEN}, f"Level1 read back as {levels.get('Level1')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
