"""cognito-options-for-a-user-pool-without-a-hosted-domain-rejected."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "cognito-options-for-a-user-pool-without-a-hosted-domain-rejected"
GROUP = "cognito-auth-validation"
SERVICES = ["cognito-identity", "cognito-idp", "iam", "opensearch"]


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Dashboards Cognito auth naming a user pool without a hosted-UI domain is refused with
    ValidationException and creates no domain; once the pool has one, the identical request is
    accepted, round-trips CognitoOptions, and reports CustomEndpointEnabled false.
    """
    tok = ctx.unique_name("sim2real-cn-")
    est = _cognito_estate(ctx, tok, hosted_domain=False)
    req = _base_request(tok)
    req["CognitoOptions"] = _cognito_options(est)
    code, message = _create_domain(ctx, req)
    expected = "Domain needs to be specified for user pool"
    assert (code, message) == ("ValidationException", expected), (
        f"expected ValidationException {expected!r}, got {code!r}: {message!r}"
    )
    absent = _absent(ctx, tok)
    assert absent == ("ResourceNotFoundException", f"Domain not found: {tok}"), (
        f"the refused create must leave no domain, DescribeDomain gave {absent!r}"
    )

    _add_hosted_domain(ctx, est["pool"], f"{tok}-auth")
    code, status = _create_domain(ctx, req)
    assert code == "OK", f"with a hosted domain the request should be accepted, got {code!r}: {status!r}"
    ds = ctx.client("opensearch").describe_domain(DomainName=tok)["DomainStatus"]
    assert ds["CognitoOptions"] == _cognito_options(est), (
        f"CognitoOptions read {ds['CognitoOptions']!r}, the request sent {_cognito_options(est)!r}"
    )
    epo = ds["DomainEndpointOptions"]
    assert epo.get("CustomEndpointEnabled") is False and "CustomEndpoint" not in epo, (
        f"a domain created without a custom endpoint reports it disabled and absent, got {epo!r}"
    )
    assert _delete_domain_and_wait(ctx, tok) == "ResourceNotFoundException", (
        f"domain {tok} should be gone within {_DOMAIN_DELETE_DEADLINE_S}s of DeleteDomain"
    )


_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException")
#: Ceiling for a just-created domain's DeleteDomain to finish (measured ~260 s); never asserted.
_DOMAIN_DELETE_DEADLINE_S = 900


def _base_request(domain: str) -> dict:
    """The domain request: OpenSearch 2.11, one t3.small node, gp3, no VPC placement."""
    return {"DomainName": domain, "EngineVersion": "OpenSearch_2.11",
            "ClusterConfig": {"InstanceType": "t3.small.search", "InstanceCount": 1},
            "EBSOptions": {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
            "NodeToNodeEncryptionOptions": {"Enabled": True},
            "EncryptionAtRestOptions": {"Enabled": True},
            "TagList": [{"Key": "sim2real", "Value": "api-and-observability"}]}


def _create_domain(ctx, request: dict):
    """CreateDomain with a bounded retry on throttling and on the documented propagation refusal of
    a role created moments ago. Returns ("OK", DomainStatus) or (code, message). An accepted create
    registers the domain's delete AT ONCE, before anything is asserted about it."""
    from botocore.exceptions import ClientError

    osc = ctx.client("opensearch")
    deadline = time.monotonic() + 180
    while True:
        try:
            status = osc.create_domain(**request)["DomainStatus"]
        except ClientError as exc:
            err = exc.response["Error"]
            code, message = err["Code"], err.get("Message", "")
            retry = code in _THROTTLE_CODES or (
                code == "ValidationException" and "allowed to use the passed role" in message)
            if retry and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return code, message
        name = request["DomainName"]
        ctx.on_cleanup(lambda: _delete_domain_quiet(ctx, name))
        return "OK", status


def _delete_domain_quiet(ctx, domain: str) -> None:
    """The failure-path net: one DeleteDomain call, never raising."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("opensearch").delete_domain(DomainName=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"opensearch domain {domain}: {exc}") from exc


def _delete_domain_and_wait(ctx, domain: str) -> str:
    """In-body teardown of an accepted domain: delete it and poll DescribeDomain to
    ResourceNotFoundException. Returns that code so the caller asserts it."""
    from botocore.exceptions import ClientError

    osc = ctx.client("opensearch")
    osc.delete_domain(DomainName=domain)
    deadline = time.monotonic() + _DOMAIN_DELETE_DEADLINE_S
    while True:
        try:
            osc.describe_domain(DomainName=domain)
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        if time.monotonic() >= deadline:
            return "still-present"
        time.sleep(2)


def _absent(ctx, domain: str) -> tuple[str, str]:
    """The (code, message) DescribeDomain raises for a domain that must not exist; a success fails
    the check."""
    from botocore.exceptions import ClientError

    try:
        result = ctx.client("opensearch").describe_domain(DomainName=domain)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _cognito_estate(ctx, tok: str, *, hosted_domain: bool = True) -> dict:
    """A user pool (optionally with a hosted-UI domain), an app client, an identity pool over it,
    and the role OpenSearch assumes (trusting es.amazonaws.com, with
    AmazonOpenSearchServiceCognitoAccess). Each delete is registered at once."""
    import json

    idp, ci, iam = ctx.client("cognito-idp"), ctx.client("cognito-identity"), ctx.client("iam")
    pool = idp.create_user_pool(PoolName=tok, UserPoolTags={"sim2real": "api-and-observability"})
    pool_id = pool["UserPool"]["Id"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    if hosted_domain:
        _add_hosted_domain(ctx, pool_id, f"{tok}-auth")
    client_id = idp.create_user_pool_client(UserPoolId=pool_id, ClientName=tok)["UserPoolClient"]["ClientId"]
    ident = ci.create_identity_pool(
        IdentityPoolName=tok.replace("-", "_"), AllowUnauthenticatedIdentities=False,
        # The provider name is the user pool's issuer host + id, the Cognito endpoint the
        # customer configures.
        CognitoIdentityProviders=[{"ClientId": client_id, "ProviderName": ctx.service_url(
            f"https://cognito-idp.{ctx.region}.amazonaws.com").split("://", 1)[1] + f"/{pool_id}"}],
        IdentityPoolTags={"sim2real": "api-and-observability"})["IdentityPoolId"]
    ctx.on_cleanup(lambda: ci.delete_identity_pool(IdentityPoolId=ident))
    role = iam.create_role(RoleName=tok, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "es.amazonaws.com"},
                                                "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=tok))
    policy = "arn:aws:iam::aws:policy/AmazonOpenSearchServiceCognitoAccess"
    iam.attach_role_policy(RoleName=tok, PolicyArn=policy)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=tok, PolicyArn=policy))
    return {"pool": pool_id, "identity_pool": ident, "role": role}


def _add_hosted_domain(ctx, pool_id: str, domain: str) -> None:
    idp = ctx.client("cognito-idp")
    idp.create_user_pool_domain(Domain=domain, UserPoolId=pool_id)
    ctx.on_cleanup(lambda: idp.delete_user_pool_domain(Domain=domain, UserPoolId=pool_id))


def _cognito_options(est: dict, **override) -> dict:
    opts = {"Enabled": True, "UserPoolId": est["pool"], "IdentityPoolId": est["identity_pool"],
            "RoleArn": est["role"]}
    opts.update(override)
    return {k: v for k, v in opts.items() if v is not None}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
