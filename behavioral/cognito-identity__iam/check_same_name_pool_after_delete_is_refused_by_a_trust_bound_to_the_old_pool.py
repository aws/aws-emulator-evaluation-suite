"""same-name-pool-after-delete-is-refused-by-a-trust-bound-to-the-old-pool."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "same-name-pool-after-delete-is-refused-by-a-trust-bound-to-the-old-pool"
GROUP = "pool-deletion"
SERVICES = ["cognito-identity", "iam"]

_TOKEN_KEY = "cognito-identity.amazonaws.com"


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


def _refusal_of(fn) -> tuple[str, str]:
    """``(code, message)`` raised by ``fn``; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected, but the call returned {result!r}")


def _trust_for(pool_id: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": pool_id},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"},
            },
        }],
    })


def _credentials_once_trusted(ci, identity_id: str, token: str) -> dict:
    """GetCredentialsForIdentity, waiting out IAM propagation of a trust policy just written."""
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(IdentityId=identity_id, Logins={_TOKEN_KEY: token})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidIdentityPoolConfigurationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Deleting an identity pool cannot be undone: a pool created again under the same name and
    developer provider gets a new id, keeps none of the old identities, and a role trusting the
    old id refuses it until the trust names the new one.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/identity-pools.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    pool_name = ctx.unique_name("sim2real_xsvc_again_")
    provider = f"login.{ctx.unique_name('sim2real.again.')}"
    pool_form = rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}"

    def make_pool() -> str:
        made = ci.create_identity_pool(
            IdentityPoolName=pool_name,
            AllowUnauthenticatedIdentities=False,
            DeveloperProviderName=provider,
            IdentityPoolTags={"sim2real": CHECK},
        )["IdentityPoolId"]
        ctx.on_cleanup(
            _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=made), "ResourceNotFoundException")
        )
        assert re.fullmatch(pool_form, made), f"CreateIdentityPool returned an id of unexpected form: {made!r}"
        return made

    original = make_pool()
    role_name = ctx.unique_name("sim2real-xsvc-again-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_trust_for(original),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form: {role_arn!r}"
    )
    ci.set_identity_pool_roles(IdentityPoolId=original, Roles={"authenticated": role_arn})

    user = ctx.unique_name("member-")
    first = ci.get_open_id_token_for_developer_identity(IdentityPoolId=original, Logins={provider: user})
    first_id = first["IdentityId"]
    assert re.fullmatch(pool_form, first_id), f"the identity id has an unexpected form: {first_id!r}"
    # Positive control: the role's trust admits the pool it names.
    vended = _credentials_once_trusted(ci, first_id, first["Token"])
    assert vended["IdentityId"] == first_id, f"credentials answered identity {vended['IdentityId']!r}"

    ci.delete_identity_pool(IdentityPoolId=original)
    gone = _refusal_of(lambda: ci.describe_identity_pool(IdentityPoolId=original))
    assert gone == ("ResourceNotFoundException", f"IdentityPool '{original}' not found."), (
        f"DescribeIdentityPool of the deleted pool was answered {gone!r}"
    )

    again = make_pool()
    assert again != original, "a pool created again under the same name reused the deleted pool's id"
    described = ci.describe_identity_pool(IdentityPoolId=again)
    assert (described["IdentityPoolName"], described["DeveloperProviderName"]) == (pool_name, provider), (
        f"the new pool describes as {described['IdentityPoolName']!r} / {described['DeveloperProviderName']!r}"
    )
    ci.set_identity_pool_roles(IdentityPoolId=again, Roles={"authenticated": role_arn})

    second = ci.get_open_id_token_for_developer_identity(IdentityPoolId=again, Logins={provider: user})
    second_id = second["IdentityId"]
    assert re.fullmatch(pool_form, second_id), f"the identity id has an unexpected form: {second_id!r}"
    assert second_id != first_id, "the same developer user regained its deleted identity id"
    old_lookup = _refusal_of(lambda: ci.describe_identity(IdentityId=first_id))
    assert old_lookup == ("ResourceNotFoundException", f"IdentityPool '{original}' not found."), (
        f"DescribeIdentity of the deleted pool's identity was answered {old_lookup!r}"
    )

    # The role still trusts only the deleted pool's id, so the same-name pool is not admitted.
    refused = _refusal_of(
        lambda: ci.get_credentials_for_identity(IdentityId=second_id, Logins={_TOKEN_KEY: second["Token"]})
    )
    assert refused == (
        "InvalidIdentityPoolConfigurationException",
        "Invalid identity pool configuration. Check assigned IAM roles for this pool.",
    ), f"GetCredentialsForIdentity in the recreated pool was answered {refused!r}"

    # Naming the new id in the trust admits the identity that was refused.
    iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=_trust_for(again))
    restored = _credentials_once_trusted(ci, second_id, second["Token"])
    assert restored["IdentityId"] == second_id, f"credentials answered identity {restored['IdentityId']!r}"
    assert restored["Credentials"]["AccessKeyId"], "the restored credentials carry no AccessKeyId"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
