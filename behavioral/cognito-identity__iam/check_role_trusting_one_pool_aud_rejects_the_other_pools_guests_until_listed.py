"""role-trusting-one-pool-aud-rejects-the-other-pools-guests-until-listed."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-trusting-one-pool-aud-rejects-the-other-pools-guests-until-listed"
GROUP = "trust-audience"
SERVICES = ["cognito-identity", "iam"]

_PRINCIPAL = "cognito-identity.amazonaws.com"
_MISCONFIGURED = "Invalid identity pool configuration. Check assigned IAM roles for this pool."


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


def _claims(token: str) -> dict:
    """The payload claims of an identity pool's OpenID token."""
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _guest_trust(audiences: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _PRINCIPAL},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_PRINCIPAL}:aud": audiences},
                "ForAnyValue:StringLike": {f"{_PRINCIPAL}:amr": "unauthenticated"},
            },
        }],
    })


def _vend(ci, identity_id: str) -> dict:
    """GetCredentialsForIdentity, retried while a trust policy just written reaches STS."""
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
    """An identity pool's token carries the pool id as its aud claim, so a role whose trust names
    one pool's aud vends that pool's guests and refuses another pool's guests until the trust
    lists the second pool's id as well.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    id_form = rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}"

    pools = []
    for label in ("home", "other"):
        pool_id = ci.create_identity_pool(
            IdentityPoolName=ctx.unique_name(f"sim2real_xsvc_aud_{label}_"),
            AllowUnauthenticatedIdentities=True,
            AllowClassicFlow=True,
            IdentityPoolTags={"sim2real": CHECK},
        )["IdentityPoolId"]
        ctx.on_cleanup(_teardown(
            lambda pid=pool_id: ci.delete_identity_pool(IdentityPoolId=pid), "ResourceNotFoundException"
        ))
        assert re.fullmatch(id_form, pool_id), f"CreateIdentityPool returned an id of unexpected form: {pool_id!r}"
        pools.append(pool_id)
    home, other = pools

    # Each pool's guest token names that pool in aud and the guest's identity in sub.
    guests = {}
    for pool_id in pools:
        identity_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
        assert re.fullmatch(id_form, identity_id), f"GetId returned an id of unexpected form: {identity_id!r}"
        minted = ci.get_open_id_token(IdentityId=identity_id)
        claims = _claims(minted["Token"])
        assert claims.get("aud") == pool_id, f"the token's aud claim is {claims.get('aud')!r}, not its pool's id"
        assert claims.get("sub") == identity_id, f"the token's sub claim is {claims.get('sub')!r}, not its identity"
        assert "unauthenticated" in claims.get("amr", []), f"a guest token's amr claim is {claims.get('amr')!r}"
        guests[pool_id] = identity_id

    role_name = ctx.unique_name("sim2real-xsvc-aud-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_guest_trust([home]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form: {role_arn!r}"
    )
    for pool_id in pools:
        ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"unauthenticated": role_arn})

    # Positive control: the pool the trust names is vended the role's session.
    vended = _vend(ci, guests[home])
    assert vended["IdentityId"] == guests[home], f"credentials were vended to {vended['IdentityId']!r}"
    assert vended["Credentials"].get("SessionToken"), "the vended credentials carry no session token"

    # The same role, assigned to the other pool, rejects that pool's guest: aud does not match.
    refused = _refusal(lambda: ci.get_credentials_for_identity(IdentityId=guests[other]))
    assert refused == ("InvalidIdentityPoolConfigurationException", _MISCONFIGURED), (
        f"credentials for the other pool's guest were answered {refused!r}"
    )

    # Listing the other pool's id as a second aud admits its guest.
    iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=_guest_trust([home, other]))
    admitted = _vend(ci, guests[other])
    assert admitted["IdentityId"] == guests[other], f"credentials were vended to {admitted['IdentityId']!r}"
    trust = iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]
    audiences = trust["Statement"][0]["Condition"]["StringEquals"][f"{_PRINCIPAL}:aud"]
    assert sorted(audiences) == sorted([home, other]), f"the role's trust lists aud values {audiences!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
