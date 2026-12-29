"""requests-signed-for-a-region-other-than-us-east-2-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "requests-signed-for-a-region-other-than-us-east-2-rejected"
GROUP = "auth"
SERVICES = ["route53globalresolver"]

# The service's resources are worked with only through US East (Ohio).
_HOME_REGION = "us-east-2"
_OTHER_REGION = "us-west-2"
_HOST = "https://route53globalresolver.us-east-2.api.aws"
_SCOPE_MESSAGE = "Credential should be scoped to a valid region. "


def _refusal(call):
    """(HTTP status, code, message) of the refused ``call``; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _signed_for(ctx, region):
    """A client for the service's control-plane host whose requests are signed for ``region``."""
    return ctx.client(
        "route53globalresolver",
        region=region,
        endpoint_url=ctx.service_url(_HOST),
        config=Config(retries={"max_attempts": 2, "mode": "standard"}),
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Requests signed for a Region other than US East (Ohio) are refused at authentication,
    while the identical requests signed for us-east-2 are served or reach the resource lookup.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53globalresolver_GetAccessToken.html
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53globalresolver_GetFirewallDomainList.html
    """
    token_id = ctx.unique_name("sim2real-tok-")
    list_id = ctx.unique_name("sim2real-fdl-")
    home = _signed_for(ctx, _HOME_REGION)
    other = _signed_for(ctx, _OTHER_REGION)

    # Signed for the home Region: a listing is served, and lookups of absent ids reach the store.
    listed = home.list_global_resolvers(maxResults=5)
    assert isinstance(listed.get("globalResolvers"), list), (
        f"a us-east-2 signed ListGlobalResolvers must return its list: {listed!r}"
    )
    status, code, message = _refusal(lambda: home.get_access_token(accessTokenId=token_id))
    assert (status, code) == (404, "ResourceNotFoundException"), (
        f"a us-east-2 signed GetAccessToken must reach the token lookup: {status!r} {code!r}"
    )
    assert message == f"[GR-ERR00309] No AccessToken found with the ID: {token_id}", (
        f"unexpected GetAccessToken message {message!r}"
    )
    status, code, message = _refusal(lambda: home.get_firewall_domain_list(firewallDomainListId=list_id))
    assert (status, code) == (404, "ResourceNotFoundException"), (
        f"a us-east-2 signed GetFirewallDomainList must reach the list lookup: {status!r} {code!r}"
    )
    assert message == f"[GR-ERR00309] No FirewallDomainList found with the ID: {list_id}", (
        f"unexpected GetFirewallDomainList message {message!r}"
    )

    # The identical requests signed for another Region never reach the service's handlers.
    refused = {
        "ListGlobalResolvers": _refusal(lambda: other.list_global_resolvers(maxResults=5)),
        "GetAccessToken": _refusal(lambda: other.get_access_token(accessTokenId=token_id)),
        "GetFirewallDomainList": _refusal(
            lambda: other.get_firewall_domain_list(firewallDomainListId=list_id)
        ),
    }
    for operation, answer in refused.items():
        assert answer == (403, "InvalidSignatureException", _SCOPE_MESSAGE), (
            f"{operation} signed for {_OTHER_REGION} must be refused for its credential scope, "
            f"got {answer!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
