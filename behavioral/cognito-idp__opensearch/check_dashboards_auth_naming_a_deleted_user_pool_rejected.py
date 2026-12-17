"""dashboards-auth-naming-a-deleted-user-pool-rejected."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dashboards-auth-naming-a-deleted-user-pool-rejected"
GROUP = "dashboards-auth"
SERVICES = ["cognito-idp", "opensearch"]

_TAG_VALUE = "dashboards-auth-deleted-pool"
# A just-created domain takes a few minutes to finish deleting; the bound is never asserted.
_GONE_BUDGET_S = 900.0
# Either answer means OpenSearch cannot use the just-created role yet.
_ROLE_NOT_YET = frozenset({
    "Amazon OpenSearch Service must be allowed to use the passed role",
    "The passed role has not propagated yet. Please try again later",
})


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a call that must be refused; a success raises with what it returned."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _named_out(refusal: tuple[str, str], name: str) -> tuple[str, str]:
    """The refusal with the run's own domain name replaced by a placeholder."""
    return refusal[0], refusal[1].replace(name, "<domain>")


def _until_gone(osc, name: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribeDomain until it refuses with anything but a throttle; returns that refusal."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            osc.describe_domain(DomainName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException":
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name!r} still described {budget_s}s after DeleteDomain")
        time.sleep(pause)
        # Deletion takes minutes, so the reads spread out rather than crowd the API.
        pause = min(pause * 1.5, 15.0)


def _delete_and_wait(osc, name: str) -> None:
    """Failure-path teardown: delete the domain and wait until it is gone before its role goes."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_gone(osc, name, _GONE_BUDGET_S)


def _past_role_propagation(fn):
    """Run ``fn``, retrying only while OpenSearch cannot yet use the just-created role."""
    for attempt in range(6):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Message"] not in _ROLE_NOT_YET or attempt == 5:
                raise
            # CreateDomain is rate-limited, so the retries are spaced well apart.
            time.sleep(min(5 * 2 ** attempt, 40))
    raise AssertionError("unreachable")


def _drop_prefix_domain(idp, prefix: str, pool_id: str) -> None:
    """Delete a pool's prefix domain; Cognito answers a domain already gone with this refusal."""
    try:
        idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) != ("InvalidParameterException",
                                             "No such domain or user pool exists."):
            raise


def _hosted_pool(ctx, idp, label: str) -> tuple[str, str, str]:
    """``(pool id, prefix domain, client id)`` of a new pool with its hosted domain and a client."""
    pool_id = idp.create_user_pool(PoolName=ctx.unique_name(f"sim2real-xsvc-{label}-"),
                                   UserPoolTags={"sim2real": _TAG_VALUE})["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    prefix = ctx.unique_name(f"sim2real-{label}-")
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(lambda: _drop_prefix_domain(idp, prefix, pool_id))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="dashboards-seed")["UserPoolClient"]["ClientId"]
    return pool_id, prefix, client_id


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a user pool is deleted, Dashboards sign-in naming it is refused as a pool that does not
    exist and creates no domain, even though the identity pool still lists it; the same request
    naming a live pool from that identity pool is accepted."""
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    osc = ctx.client("opensearch")

    doomed, doomed_prefix, doomed_client = _hosted_pool(ctx, idp, "osgone")
    live, _, live_client = _hosted_pool(ctx, idp, "oslive")
    partition = idp.describe_user_pool(UserPoolId=live)["UserPool"]["Arn"].split(":")[1]

    host = urlparse(ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com")).netloc
    base = ctx.unique_name("sim2real-xsvc-osgone-")
    ident_id = ci.create_identity_pool(
        IdentityPoolName=base.replace("-", "_"), AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[
            {"ProviderName": f"{host}/{doomed}", "ClientId": doomed_client},
            {"ProviderName": f"{host}/{live}", "ClientId": live_client}],
        IdentityPoolTags={"sim2real": _TAG_VALUE},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=ident_id),
                             "ResourceNotFoundException"))

    role = base
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "es.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    pools = f"arn:{partition}:cognito-idp:{ctx.region}:{ctx.account}:userpool/*"
    idents = f"arn:{partition}:cognito-identity:{ctx.region}:{ctx.account}:identitypool/{ident_id}"
    iam.put_role_policy(RoleName=role, PolicyName="dashboards-cognito", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": pools,
             "Action": ["cognito-idp:DescribeUserPool", "cognito-idp:CreateUserPoolClient",
                        "cognito-idp:DeleteUserPoolClient", "cognito-idp:UpdateUserPoolClient",
                        "cognito-idp:DescribeUserPoolClient", "cognito-idp:AdminInitiateAuth",
                        "cognito-idp:AdminUserGlobalSignOut", "cognito-idp:ListUserPoolClients"]},
            {"Effect": "Allow", "Resource": idents,
             "Action": ["cognito-identity:DescribeIdentityPool",
                        "cognito-identity:UpdateIdentityPool",
                        "cognito-identity:GetIdentityPoolRoles"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role,
                                                            PolicyName="dashboards-cognito"),
                             "NoSuchEntity"))

    idp.delete_user_pool_domain(Domain=doomed_prefix, UserPoolId=doomed)
    idp.delete_user_pool(UserPoolId=doomed)
    dead = _refusal(lambda: idp.describe_user_pool(UserPoolId=doomed))
    # Each pool refusal quotes the run's own pool id between its fixed head and tail.
    assert dead[0] == "ResourceNotFoundException" and dead[1].startswith("User pool ") and (
        dead[1].endswith(" does not exist.")), (
        f"the deleted pool still describes: {dead!r}")
    listed = ci.describe_identity_pool(IdentityPoolId=ident_id)["CognitoIdentityProviders"]
    assert f"{host}/{doomed}" in {p["ProviderName"] for p in listed}, (
        "the identity pool no longer lists the deleted pool as a provider")

    name = ctx.unique_name("sim2real-osg-")

    def create(pool_id: str):
        return osc.create_domain(
            DomainName=name, EngineVersion="OpenSearch_2.11",
            ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1},
            EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
            NodeToNodeEncryptionOptions={"Enabled": True},
            EncryptionAtRestOptions={"Enabled": True},
            DomainEndpointOptions={"EnforceHTTPS": True},
            CognitoOptions={"Enabled": True, "UserPoolId": pool_id, "IdentityPoolId": ident_id,
                            "RoleArn": role_arn},
            TagList=[{"Key": "sim2real", "Value": _TAG_VALUE}],
        )["DomainStatus"]

    # Registered before any create, so a wrongly accepted domain is still deleted and waited out.
    ctx.on_cleanup(lambda: _delete_and_wait(osc, name))
    refused = _refusal(lambda: _past_role_propagation(lambda: create(doomed)))
    assert refused[0] == "ValidationException" and refused[1].startswith("User pool ") and (
        refused[1].endswith(" does not exist.")), (
        f"Dashboards auth naming the deleted pool answered {refused!r}")
    absent = _refusal(lambda: osc.describe_domain(DomainName=name))
    assert _named_out(absent, name) == ("ResourceNotFoundException", "Domain not found: <domain>"), (
        f"after the refused create DescribeDomain answered {absent!r}")

    kept = _past_role_propagation(lambda: create(live))
    assert kept["CognitoOptions"]["UserPoolId"] == live, (
        "the accepted domain names a different user pool than the live one")
    osc.delete_domain(DomainName=name)
    gone = _until_gone(osc, name, _GONE_BUDGET_S)
    assert _named_out(gone, name) == ("ResourceNotFoundException", "Domain not found: <domain>"), (
        f"after DeleteDomain DescribeDomain answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
