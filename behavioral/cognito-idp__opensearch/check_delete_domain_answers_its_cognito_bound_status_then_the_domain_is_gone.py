"""delete-domain-answers-its-cognito-bound-status-then-the-domain-is-gone."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-domain-answers-its-cognito-bound-status-then-the-domain-is-gone"
GROUP = "dashboards-auth"
SERVICES = ["cognito-idp", "opensearch"]

_TAG_VALUE = "delete-domain-cognito-status"
# A just-created domain takes a few minutes to finish deleting; the bound is never asserted.
_GONE_BUDGET_S = 900.0
# The two answers OpenSearch gives while a just-created role has not propagated; nothing else is
# retried.
_ROLE_PENDING = frozenset({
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


def _role_policy(partition: str, region: str, account: str, pool_id: str, ident_id: str) -> str:
    """What OpenSearch needs to wire Dashboards sign-in into this pool and identity pool only."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["cognito-idp:DescribeUserPool", "cognito-idp:CreateUserPoolClient",
                    "cognito-idp:DeleteUserPoolClient", "cognito-idp:UpdateUserPoolClient",
                    "cognito-idp:DescribeUserPoolClient", "cognito-idp:AdminInitiateAuth",
                    "cognito-idp:AdminUserGlobalSignOut", "cognito-idp:ListUserPoolClients"],
         "Resource": f"arn:{partition}:cognito-idp:{region}:{account}:userpool/{pool_id}"},
        {"Effect": "Allow",
         "Action": ["cognito-identity:DescribeIdentityPool", "cognito-identity:UpdateIdentityPool",
                    "cognito-identity:GetIdentityPoolRoles"],
         "Resource": f"arn:{partition}:cognito-identity:{region}:{account}:identitypool/{ident_id}"},
    ]})


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteDomain answers with the domain's status, marked Deleted and still naming the user pool,
    identity pool and role its Dashboards sign-in was bound to; the domain then stops describing
    and a second DeleteDomain is refused, while the user pool it named is untouched."""
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    osc = ctx.client("opensearch")

    tag = {"sim2real": _TAG_VALUE}
    base = ctx.unique_name("sim2real-xsvc-osdel-")
    pool = idp.create_user_pool(PoolName=base, UserPoolTags=tag)["UserPool"]
    pool_id = pool["Id"]
    partition = pool["Arn"].split(":")[1]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    prefix = ctx.unique_name("sim2real-osdel-")
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="dashboards-seed")["UserPoolClient"]["ClientId"]

    issuer_host = urlparse(ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com")).netloc
    ident_id = ci.create_identity_pool(
        IdentityPoolName=base.replace("-", "_"), AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": f"{issuer_host}/{pool_id}",
                                   "ClientId": client_id}],
        IdentityPoolTags=tag,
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
    iam.put_role_policy(RoleName=role, PolicyName="dashboards-cognito",
                        PolicyDocument=_role_policy(partition, ctx.region, ctx.account, pool_id,
                                                    ident_id))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role,
                                                            PolicyName="dashboards-cognito"),
                             "NoSuchEntity"))

    cognito = {"Enabled": True, "UserPoolId": pool_id, "IdentityPoolId": ident_id,
               "RoleArn": role_arn}
    name = ctx.unique_name("sim2real-osd-")
    created = None
    for attempt in range(8):
        try:
            created = osc.create_domain(
                DomainName=name, EngineVersion="OpenSearch_2.11",
                ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1},
                EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
                NodeToNodeEncryptionOptions={"Enabled": True},
                EncryptionAtRestOptions={"Enabled": True},
                DomainEndpointOptions={"EnforceHTTPS": True},
                CognitoOptions=cognito,
                TagList=[{"Key": "sim2real", "Value": _TAG_VALUE}],
            )["DomainStatus"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] == "ValidationException" and err["Message"] in _ROLE_PENDING
            if not pending or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _delete_and_wait(osc, name))
    assert created["Deleted"] is False, f"a new domain reports Deleted={created['Deleted']!r}"
    assert created["DomainId"] == f"{ctx.account}/{name}", (
        "CreateDomain's DomainId is not <account>/<domain name>")
    assert created["ARN"] == f"arn:{partition}:es:{ctx.region}:{ctx.account}:domain/{name}", (
        "CreateDomain's ARN is not arn:<partition>:es:<region>:<account>:domain/<domain name>")

    gone = osc.delete_domain(DomainName=name)["DomainStatus"]
    assert gone["DomainName"] == name, f"DeleteDomain answered for {gone['DomainName']!r}"
    assert gone["DomainId"] == created["DomainId"], (
        "DeleteDomain's status carries a different DomainId than CreateDomain returned")
    assert gone["ARN"] == created["ARN"], "DeleteDomain's status carries a different ARN"
    assert gone["Deleted"] is True, f"DeleteDomain's status reports Deleted={gone['Deleted']!r}"
    assert gone["CognitoOptions"] == cognito, (
        f"DeleteDomain's status names Cognito options {gone['CognitoOptions']!r}, expected {cognito!r}")

    described = _until_gone(osc, name, _GONE_BUDGET_S)
    assert _named_out(described, name) == ("ResourceNotFoundException",
                                           "Domain not found: <domain>"), (
        f"after deletion DescribeDomain answered {described!r}")
    again = _refusal(lambda: osc.delete_domain(DomainName=name))
    assert _named_out(again, name) == ("ResourceNotFoundException", "Domain not found: <domain>"), (
        f"a second DeleteDomain answered {again!r}")

    still = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert still["Id"] == pool_id and still.get("Domain") == prefix, (
        f"the user pool the domain named reads back as id-match={still['Id'] == pool_id}, "
        f"domain {still.get('Domain')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
