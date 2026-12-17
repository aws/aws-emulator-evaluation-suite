"""cognito-trust-without-an-aud-condition-rejected-by-iam."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cognito-trust-without-an-aud-condition-rejected-by-iam"
GROUP = "trust-audience"
SERVICES = ["cognito-identity", "iam"]

_PRINCIPAL = "cognito-identity.amazonaws.com"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _trust(condition: dict) -> str:
    statement = {
        "Effect": "Allow",
        "Principal": {"Federated": _PRINCIPAL},
        "Action": "sts:AssumeRoleWithWebIdentity",
    }
    if condition:
        statement["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _vend(ci, identity_id: str) -> dict:
    """GetCredentialsForIdentity, retried while a role just created reaches STS."""
    pause = 1.0
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(IdentityId=identity_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidIdentityPoolConfigurationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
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
    """IAM refuses a trust that lets the identity pool principal assume a role with no aud
    condition, on create and on update, while the same trust scoped by the pool's aud is saved
    and vends that pool's guests.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    guests = {f"{_PRINCIPAL}:amr": "unauthenticated"}

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_noaud_"),
        AllowUnauthenticatedIdentities=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", pool_id), (
        f"CreateIdentityPool returned an id of unexpected form: {pool_id!r}"
    )

    unscoped_name = ctx.unique_name("sim2real-xsvc-noaud-")
    # Registered first: a target that wrongly accepts the trust still has the role deleted.
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=unscoped_name), "NoSuchEntity"))
    refused = _refusal(lambda: iam.create_role(
        RoleName=unscoped_name,
        AssumeRolePolicyDocument=_trust({"ForAnyValue:StringLike": guests}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    unscoped = (
        "MalformedPolicyDocument",
        f"Trust policy with trusted principal {_PRINCIPAL} must evaluate, using StringEquals, StringLike "
        f"or StringEqualsIgnoreCase, {_PRINCIPAL}:aud which is not scoped to all.",
    )
    assert refused == unscoped, f"CreateRole with a trust lacking aud was answered {refused!r}"
    absent = _refusal(lambda: iam.get_role(RoleName=unscoped_name))
    assert absent == ("NoSuchEntity", f"The role with name {unscoped_name} cannot be found."), (
        f"GetRole of the refused role was answered {absent!r}"
    )

    # The legal neighbour: the same trust scoped by the pool's aud is saved and vends its guests.
    scoped_trust = {"StringEquals": {f"{_PRINCIPAL}:aud": pool_id}, "ForAnyValue:StringLike": guests}
    role_name = ctx.unique_name("sim2real-xsvc-aud-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_trust(scoped_trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form: {role_arn!r}"
    )
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"unauthenticated": role_arn})
    identity_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    vended = _vend(ci, identity_id)
    assert vended["IdentityId"] == identity_id, f"credentials were vended to {vended['IdentityId']!r}"

    # Dropping aud from that saved trust is refused too, and the role keeps its scoped trust.
    stripped = _refusal(lambda: iam.update_assume_role_policy(
        RoleName=role_name, PolicyDocument=_trust({"ForAnyValue:StringLike": guests})
    ))
    assert stripped == unscoped, f"UpdateAssumeRolePolicy dropping aud was answered {stripped!r}"
    kept = iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert kept.get("Condition", {}).get("StringEquals") == {f"{_PRINCIPAL}:aud": pool_id}, (
        f"the role's trust condition after the refused update is {kept.get('Condition')!r}"
    )
    again = _vend(ci, identity_id)
    assert again["IdentityId"] == identity_id, f"credentials after the refused update went to {again['IdentityId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
