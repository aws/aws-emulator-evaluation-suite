"""core-network-endpoint-non-routable-address-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "core-network-endpoint-non-routable-address-rejected"
GROUP = "validation"
SERVICES = ["route53globalresolver"]


def _refusal(call):
    """(HTTP status, code, message) of the refused ``call``; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A core network endpoint refuses a loopback or IPv6 documentation address as not routable,
    before resolving its core network, while private IPv4 and unique-local IPv6 addresses pass.
    """
    client = ctx.client(
        "route53globalresolver",
        region="us-east-2",
        endpoint_url=ctx.service_url("https://route53globalresolver.us-east-2.api.aws"),
        config=Config(retries={"max_attempts": 4, "mode": "standard"}),
    )
    resolver_id = ctx.unique_name("sim2real-gr-")
    core_network_arn = (
        f"arn:aws:networkmanager::{ctx.account}:core-network/core-network-0{resolver_id[-12:]}0000"
    )

    def create(family, address):
        entry = {family: address, "dnsLabel": "hub", "regionScope": "ALL"}
        return _refusal(lambda: client.create_core_network_endpoint(
            globalResolverId=resolver_id, coreNetworkArn=core_network_arn,
            ipAddresses=[entry], name=resolver_id))

    # Addresses inside a private network are routable there: validation passes them and the
    # request goes on to look up the core network, which does not exist.
    network_absent = (
        400, "ValidationException",
        f"[GR-ERR11000] Core network not found for ARN: {core_network_arn}.",
    )
    for family, address in (("ipv4Address", "10.0.0.53"), ("ipv6Address", "fd00::53")):
        got = create(family, address)
        assert got == network_absent, f"{address}: expected the core network miss, got {got!r}"

    for family, address in (("ipv4Address", "127.0.0.1"), ("ipv6Address", "2001:db8::53")):
        got = create(family, address)
        assert got == (
            400, "ValidationException",
            f"[GR-ERR11013] The provided IP address '{address}' is not routable.",
        ), f"{address} must be refused as not routable, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
