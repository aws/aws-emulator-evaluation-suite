"""role-mapping-rules-above-25-per-provider-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-mapping-rules-above-25-per-provider-rejected"
GROUP = "negative-classes"
SERVICES = ["cognito-identity", "cognito-idp"]

_LIMIT = 25


def _undo(call, gone_code: str):
    """A cleanup that runs ``call`` and treats only ``gone_code`` as already deleted."""

    def cleanup() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return cleanup


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the role mappings were accepted: {outcome!r}")


def _rules(count: int, role_arn: str, tag: str) -> list:
    return [{"Claim": "custom:team", "MatchType": "Equals", "Value": f"{tag}-{i:02d}",
             "RoleARN": role_arn} for i in range(count)]


def _mapping(rules: list) -> dict:
    return {"Type": "Rules", "AmbiguousRoleResolution": "Deny",
            "RulesConfiguration": {"Rules": rules}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity pool takes 25 role-mapping rules for each of two user pool clients, refuses a
    26th rule for one of them, and keeps the stored 25 + 25 rules unchanged after the refusal.
    """
    idp = ctx.client("cognito-idp")
    identity = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-xsvc-rbac-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cognito-idp.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-rbac-"), UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    clients = [idp.create_user_pool_client(UserPoolId=pool_id, ClientName=f"app-{n}")
               ["UserPoolClient"]["ClientId"] for n in ("a", "b")]

    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
    identity_pool_id = identity.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_rbac_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": c} for c in clients],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_undo(lambda: identity.delete_identity_pool(IdentityPoolId=identity_pool_id),
                         "ResourceNotFoundException"))

    keys = [f"{provider}:{c}" for c in clients]
    at_limit = {keys[0]: _mapping(_rules(_LIMIT, role_arn, "a")),
                keys[1]: _mapping(_rules(_LIMIT, role_arn, "b"))}
    identity.set_identity_pool_roles(IdentityPoolId=identity_pool_id,
                                     Roles={"authenticated": role_arn}, RoleMappings=at_limit)

    def stored_values() -> dict:
        mappings = identity.get_identity_pool_roles(IdentityPoolId=identity_pool_id)["RoleMappings"]
        return {k: [r["Value"] for r in m["RulesConfiguration"]["Rules"]]
                for k, m in mappings.items()}

    expected = {keys[0]: [f"a-{i:02d}" for i in range(_LIMIT)],
                keys[1]: [f"b-{i:02d}" for i in range(_LIMIT)]}
    stored = stored_values()
    assert stored == expected, f"25 rules per provider stored as {stored!r}"

    over = dict(at_limit)
    over[keys[1]] = _mapping(_rules(_LIMIT + 1, role_arn, "c"))
    got = _refusal(lambda: identity.set_identity_pool_roles(
        IdentityPoolId=identity_pool_id, Roles={"authenticated": role_arn}, RoleMappings=over))
    want = ("InvalidParameterException", f"The number of rules in the request exceeded {_LIMIT}.")
    assert got == want, f"26 rules for one provider answered {got!r}, want {want!r}"

    after = stored_values()
    assert after == expected, f"the refused 26-rule mapping changed the stored rules: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
