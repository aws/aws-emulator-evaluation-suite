"""enhanced-session-principal-tag-gates-chained-assume-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enhanced-session-principal-tag-gates-chained-assume-role-rejected"
GROUP = "session-tags"
SERVICES = ["cognito-identity", "sts"]

_FED = "cognito-identity.amazonaws.com"
_LABEL = "cognito-identity__sts"
_TEAM = "falcon"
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


# IAM may append a per-request pointer to its authorization details; only that trailer is cut.
_DETAILS = re.compile(
    r"\. Go to https://\S+ for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: [0-9a-z]+$"
)


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises, naming its result."""
    try:
        got = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], _DETAILS.sub("", error.get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _eventually(fn, waiting_on: tuple[str, ...]):
    """``fn()``, retried up to 10 times with backoff while new IAM roles propagate."""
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


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _new_role(ctx, iam, name: str, trust: dict) -> str:
    # A trust naming a role just created is refused as malformed until that role propagates.
    arn = _eventually(lambda: iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    ), ("MalformedPolicyDocument",))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    return arn


def _session(ctx, creds: dict):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A developer login's PrincipalTags become the enhanced-flow session's aws:PrincipalTag:
    a chained AssumeRole is admitted by the role trusting that tag value, refused with
    AccessDenied by the role trusting another value, and refused for an untagged login.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/attributes-for-access-control.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    provider = f"auth.{ctx.unique_name('sim2real-xsvc-abac')}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_chain").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": _LABEL},
    )["IdentityPoolId"]
    _region_id(ctx, pool_id, "CreateIdentityPool's pool id")
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    first_hop = ctx.unique_name("sim2real-xsvc-hop1-")
    first_arn = _new_role(ctx, iam, first_hop, {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FED},
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
            "Condition": {
                "StringEquals": {f"{_FED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FED}:amr": "authenticated"},
            },
        }],
    })

    def gated_trust(value: str) -> dict:
        return {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": first_arn},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:PrincipalTag/team": value}},
            }],
        }

    match_arn = _new_role(ctx, iam, ctx.unique_name("sim2real-xsvc-hopok-"), gated_trust(_TEAM))
    other_arn = _new_role(ctx, iam, ctx.unique_name("sim2real-xsvc-hopno-"),
                          gated_trust("osprey"))
    iam.put_role_policy(RoleName=first_hop, PolicyName="chain", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Resource": [match_arn, other_arn]}],
    }))
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": first_arn})

    def vend(user: str, principal_tags: dict | None):
        request = {"IdentityPoolId": pool_id, "Logins": {provider: user}}
        if principal_tags is not None:
            request["PrincipalTags"] = principal_tags
        minted = ci.get_open_id_token_for_developer_identity(**request)
        _region_id(ctx, minted["IdentityId"], "the developer login's identity id")
        got = _eventually(lambda: ci.get_credentials_for_identity(
            IdentityId=minted["IdentityId"], Logins={_FED: minted["Token"]}),
            ("InvalidIdentityPoolConfigurationException", "AccessDenied"))
        assert got["IdentityId"] == minted["IdentityId"], (
            f"credentials were vended for {got['IdentityId']!r}, not the minted identity"
        )
        return _session(ctx, got["Credentials"])

    tagged = vend(ctx.unique_name("crew-"), {"team": _TEAM})
    tagged_arn = tagged.get_caller_identity()["Arn"]
    assert f":assumed-role/{first_hop}/" in tagged_arn, (
        f"the tagged login signs as {tagged_arn!r}, not the pool's authenticated role"
    )

    admitted = _eventually(lambda: tagged.assume_role(
        RoleArn=match_arn, RoleSessionName="chained"), ("AccessDenied",))
    assert admitted["AssumedRoleUser"]["Arn"].endswith(
        f":assumed-role/{match_arn.rsplit('/', 1)[1]}/chained"
    ), f"the chained session is {admitted['AssumedRoleUser']['Arn']!r}"

    denied = _refused(lambda: tagged.assume_role(RoleArn=other_arn, RoleSessionName="chained"))
    assert denied == (
        "AccessDenied",
        f"User: {tagged_arn} is not authorized to perform: sts:AssumeRole on resource: "
        f"{other_arn}",
    ), f"the role trusting another team value answered {denied!r}"

    untagged = vend(ctx.unique_name("crew-"), None)
    untagged_arn = untagged.get_caller_identity()["Arn"]
    assert f":assumed-role/{first_hop}/" in untagged_arn, (
        f"the untagged login signs as {untagged_arn!r}"
    )
    bare = _refused(lambda: untagged.assume_role(RoleArn=match_arn, RoleSessionName="chained"))
    assert bare == (
        "AccessDenied",
        f"User: {untagged_arn} is not authorized to perform: sts:AssumeRole on resource: "
        f"{match_arn}",
    ), f"an untagged session asking for the team-gated role answered {bare!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
