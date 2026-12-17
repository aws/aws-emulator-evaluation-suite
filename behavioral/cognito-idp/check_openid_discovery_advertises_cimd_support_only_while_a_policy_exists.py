"""openid-discovery-advertises-cimd-support-only-while-a-policy-exists."""
from __future__ import annotations

import json
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openid-discovery-advertises-cimd-support-only-while-a-policy-exists"
GROUP = "client-id-metadata"
SERVICES = ["cognito-idp"]

_FLAG = "client_id_metadata_document_supported"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _discovery(ctx, pool_id: str) -> dict:
    base = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com")
    url = f"{base}/{pool_id}/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=20) as resp:  # noqa: S310 - https service endpoint
        return json.loads(resp.read())


def _discovery_until(ctx, pool_id: str, present: bool) -> dict:
    """Poll the discovery document until the CIMD indicator is ``present`` (or gone)."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(15.0, min(120.0, left - 40.0))
    deadline = time.monotonic() + budget
    while True:
        doc = _discovery(ctx, pool_id)
        if (doc.get(_FLAG) is True) == present:
            return doc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s the discovery document's {_FLAG} is {doc.get(_FLAG)!r}, "
                f"expected it {'true' if present else 'absent'}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A pool's OIDC discovery document advertises CIMD support only while a CIMD policy exists:
    absent before one is created, present through an update, gone once the policy is deleted.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-client-id-metadata.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cimd-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="cimd-basis-client",
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid"],
        CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]

    before = _discovery(ctx, pool_id)
    assert before["issuer"].endswith(f"/{pool_id}"), "the discovery issuer does not end in the pool id"
    assert _FLAG not in before, f"a pool with no CIMD policy advertises {_FLAG}={before[_FLAG]!r}"

    policy = idp.create_cimd_policy(
        UserPoolId=pool_id, ClientId=client_id, PolicyName="tenants",
        URLPatterns=["https://*.example.com/cimd/metadata.json"],
    )["CIMDPolicy"]
    policy_id = policy["CIMDPolicyId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_cimd_policy(UserPoolId=pool_id, CIMDPolicyId=policy_id),
        "ResourceNotFoundException",
    ))
    _discovery_until(ctx, pool_id, present=True)

    updated = idp.update_cimd_policy(
        UserPoolId=pool_id, CIMDPolicyId=policy_id, ClientId=client_id,
        PolicyName="tenants-v2", CacheDuration=172800,
        URLPatterns=["https://*.example.com/v2/metadata.json"],
    )["CIMDPolicy"]
    seen = (updated["PolicyName"], updated["CacheDuration"], updated["URLPatterns"])
    assert seen == ("tenants-v2", 172800, ["https://*.example.com/v2/metadata.json"]), (
        f"UpdateCIMDPolicy answered {seen!r}"
    )
    read = idp.describe_cimd_policy(UserPoolId=pool_id, CIMDPolicyId=policy_id)["CIMDPolicy"]
    read_back = (read["PolicyName"], read.get("CacheDuration"), read["URLPatterns"])
    assert read_back == seen, f"DescribeCIMDPolicy read back {read_back!r}"
    urls = idp.list_client_metadata_urls(UserPoolId=pool_id, CIMDPolicyId=policy_id)
    assert urls["ClientMetadataURLs"] == [], (
        f"a wildcard-only policy no client presented lists {len(urls['ClientMetadataURLs'])} URL(s)"
    )
    assert _discovery(ctx, pool_id).get(_FLAG) is True, f"the update withdrew {_FLAG}"

    idp.delete_cimd_policy(UserPoolId=pool_id, CIMDPolicyId=policy_id)
    _discovery_until(ctx, pool_id, present=False)
    code, message = _refused(
        lambda: idp.describe_cimd_policy(UserPoolId=pool_id, CIMDPolicyId=policy_id)
    )
    template = message.replace(policy_id, "<policy-id>").replace(pool_id, "<pool-id>")
    assert (code, template) == (
        "ResourceNotFoundException",
        "CIMD policy <policy-id> does not exist in user pool <pool-id>.",
    ), f"describing the deleted policy gave {code!r} with message template {template!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
