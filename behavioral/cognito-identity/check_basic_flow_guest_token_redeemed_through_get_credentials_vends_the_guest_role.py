"""basic-flow-guest-token-redeemed-through-get-credentials-vends-the-guest-role."""
from __future__ import annotations

import base64
import json
import re
import time
from datetime import datetime, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-guest-token-redeemed-through-get-credentials-vends-the-guest-role"
GROUP = "enhanced-flow"
SERVICES = ["cognito-identity"]

# Until IAM has propagated a freshly created role, the pool reports its roles as unusable.
_ROLES_NOT_READY = "InvalidIdentityPoolConfigurationException"


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _jwt_claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _make_role(ctx, iam, pool_id: str, amr: str) -> tuple[str, str]:
    """A role web identities of ``pool_id`` carrying ``amr`` may assume; returns (name, arn)."""
    name = ctx.unique_name(f"sim2real-cid-{amr[:5]}")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": pool_id},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": amr},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _credentials(ci, identity_id: str, logins: dict) -> dict:
    """GetCredentialsForIdentity, retried with backoff only while the new roles propagate."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _ROLES_NOT_READY or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A guest's GetOpenIdToken token, keyed by its issuer host, redeems through GetCredentialsForIdentity
    for that same guest identity and signs calls as the pool's unauthenticated role.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_guest_redeem").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(
        lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException"
    ))
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", pool_id), (
        f"CreateIdentityPool returned IdentityPoolId {pool_id!r}, expected '<region>:<uuid>'"
    )

    guest_role, guest_role_arn = _make_role(ctx, iam, pool_id, "unauthenticated")
    member_role, member_role_arn = _make_role(ctx, iam, pool_id, "authenticated")
    ci.set_identity_pool_roles(
        IdentityPoolId=pool_id,
        Roles={"authenticated": member_role_arn, "unauthenticated": guest_role_arn},
    )

    guest_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", guest_id), (
        f"GetId returned IdentityId {guest_id!r}, expected '<region>:<uuid>' in {ctx.region!r}"
    )

    minted = ci.get_open_id_token(IdentityId=guest_id)
    assert minted["IdentityId"] == guest_id, (
        f"GetOpenIdToken answered for IdentityId {minted['IdentityId']!r}, not the guest it was asked for"
    )
    assert re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", minted["Token"]), (
        "GetOpenIdToken returned a Token that is not a three-part JWT"
    )
    claims = _jwt_claims(minted["Token"])
    assert claims.get("sub") == guest_id, "the guest token's sub claim names another identity"
    assert claims.get("aud") == pool_id, "the guest token's aud claim names another identity pool"
    assert claims.get("amr") == ["unauthenticated"], (
        f"the guest token's amr claim is {claims.get('amr')!r}, expected ['unauthenticated']"
    )
    issuer = claims.get("iss", "")
    login_key = issuer.split("://", 1)[-1]
    assert login_key and login_key != issuer, f"the token's iss claim {issuer!r} is not an https URL"

    vended = _credentials(ci, guest_id, {login_key: minted["Token"]})
    assert vended["IdentityId"] == guest_id, (
        f"the guest token vended for IdentityId {vended['IdentityId']!r}, not the guest that holds it"
    )
    creds = vended["Credentials"]
    for field in ("AccessKeyId", "SecretKey", "SessionToken"):
        assert isinstance(creds.get(field), str) and creds[field], (
            f"the vended Credentials carry no non-empty {field}"
        )
    assert creds["Expiration"] > datetime.now(timezone.utc), (
        f"the vended credentials expire at {creds['Expiration']!r}, already in the past"
    )

    session = ctx.client(
        "sts",
        config=Config(retries={"max_attempts": 1}),
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    caller = session.get_caller_identity()
    assert caller["Account"] == ctx.account, "the vended session belongs to another account"
    resource = caller["Arn"].split(":", 5)[5].split("/")
    assert resource[0] == "assumed-role" and len(resource) == 3, (
        f"the vended session's ARN resource is {resource[0]!r} with {len(resource)} parts, "
        "expected an assumed-role session"
    )
    assert resource[1] == guest_role, (
        "the guest token's session assumed "
        f"{'the authenticated role' if resource[1] == member_role else 'an unknown role'}, "
        "expected the pool's unauthenticated role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
