"""guest-token-presented-for-another-guest-identity-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guest-token-presented-for-another-guest-identity-rejected"
GROUP = "enhanced-flow"
SERVICES = ["cognito-identity"]

# A new role is not yet usable by the pool while IAM propagates it.
_ROLES_NOT_READY = "InvalidIdentityPoolConfigurationException"


def _teardown(undo, *not_found):
    """Run ``undo``; a failure other than the resource's own not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"the call was expected to be refused but succeeded with keys {sorted(answer)!r}"
    )


def _issuer_key(token: str) -> str:
    """The Logins key for a pool-issued token: its iss claim without the URL scheme."""
    payload = token.split(".")[1]
    issuer = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["iss"]
    return issuer.split("://", 1)[-1]


def _guest_role(ctx, iam, pool_id: str) -> str:
    """A role only unauthenticated identities of ``pool_id`` may assume; returns its ARN."""
    name = ctx.unique_name("sim2real-cid-guest")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": pool_id},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "unauthenticated"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _vend(ci, identity_id: str, logins: dict) -> dict:
    """GetCredentialsForIdentity, retried with backoff while the pool's role propagates."""
    pause = 2.0
    attempt = 0
    while True:
        try:
            return ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != _ROLES_NOT_READY or attempt >= 10:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _pool_identity_ids(ci, pool_id: str, want: set) -> set:
    """Every IdentityId the pool lists, polled for up to 30 s until ``want`` is among them."""
    deadline = time.monotonic() + 30
    while True:
        seen, token = set(), None
        while True:
            kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
            if token:
                kwargs["NextToken"] = token
            page = ci.list_identities(**kwargs)
            seen.update(i["IdentityId"] for i in page.get("Identities", []))
            token = page.get("NextToken")
            if not token:
                break
        if want <= seen or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A guest's own GetOpenIdToken token redeems only for that guest: presented for a second guest
    identity of the same pool it is refused, and neither identity gains a login.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_guest_swap").replace("-", "_"),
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
    ci.set_identity_pool_roles(
        IdentityPoolId=pool_id, Roles={"unauthenticated": _guest_role(ctx, iam, pool_id)}
    )

    first = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    second = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    for label, identity_id in (("first", first), ("second", second)):
        assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", identity_id), (
            f"GetId returned the {label} IdentityId {identity_id!r}, expected '<region>:<uuid>'"
        )
    assert first != second, "two guest GetId calls returned the same IdentityId"

    first_token = ci.get_open_id_token(IdentityId=first)["Token"]
    assert re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", first_token), (
        "GetOpenIdToken returned a Token that is not a three-part JWT"
    )
    key = _issuer_key(first_token)

    own = _vend(ci, first, {key: first_token})
    assert own["IdentityId"] == first, (
        "the first guest's own token vended for another IdentityId than the first guest"
    )

    got = _refusal(lambda: ci.get_credentials_for_identity(
        IdentityId=second, Logins={key: first_token}
    ))
    assert got == ("NotAuthorizedException", "Invalid login token. Not a Cognito token."), (
        f"presenting the first guest's token for the second guest answered {got!r}"
    )

    for label, identity_id in (("first", first), ("second", second)):
        logins = ci.describe_identity(IdentityId=identity_id).get("Logins", [])
        assert logins == [], f"the {label} guest holds logins {logins!r} after the refusal"
    listed = _pool_identity_ids(ci, pool_id, {first, second})
    assert listed == {first, second}, (
        f"the pool lists {len(listed)} identities after the refusal, expected exactly the 2 guests"
    )

    second_token = ci.get_open_id_token(IdentityId=second)["Token"]
    theirs = _vend(ci, second, {key: second_token})
    assert theirs["IdentityId"] == second, (
        "the second guest's own token vended for another IdentityId than the second guest"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
