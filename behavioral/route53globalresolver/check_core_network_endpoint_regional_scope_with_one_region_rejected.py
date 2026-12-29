"""core-network-endpoint-regional-scope-with-one-region-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "core-network-endpoint-regional-scope-with-one-region-rejected"
GROUP = "validation"
SERVICES = ["route53globalresolver"]

_NO_REGIONS = (
    "[GR-ERR11012] regionScope must specify either allRegions or a non-empty regions list."
)


def _refusal(call):
    """(HTTP status, code, message) of the refused ``call``; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _regional(regions, **extra):
    """A REGIONAL IP address entry; ``regions`` None leaves the member out.

    An UPDATE entry names its address and changes only the scope, so it carries no dnsLabel."""
    entry = {"ipv4Address": "192.0.2.53", "regionScope": "REGIONAL", **extra}
    if regions is not None:
        entry["regions"] = regions
    return entry


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A REGIONAL core network endpoint address needs at least two regions: one region, an empty
    list or none is refused by validation before any lookup, and two regions pass it.
    """
    client = ctx.client(
        "route53globalresolver",
        region="us-east-2",
        endpoint_url=ctx.service_url("https://route53globalresolver.us-east-2.api.aws"),
        config=Config(retries={"max_attempts": 4, "mode": "standard"}),
    )
    endpoint_id = ctx.unique_name("sim2real-cne-")
    resolver_id = ctx.unique_name("sim2real-gr-")
    core_network_arn = (
        f"arn:aws:networkmanager::{ctx.account}:core-network/core-network-0{resolver_id[-12:]}0000"
    )
    one = ["us-west-2"]
    two = ["us-west-2", "us-east-1"]
    one_region = (
        400, "ValidationException",
        "[GR-ERR11009] The regionScope must contain at least 2 regions. Found: 1.",
    )

    def update(entry):
        return _refusal(lambda: client.update_core_network_endpoint(
            coreNetworkEndpointId=endpoint_id, updateIpAddresses=[entry]))

    def create(entry):
        return _refusal(lambda: client.create_core_network_endpoint(
            globalResolverId=resolver_id, coreNetworkArn=core_network_arn,
            ipAddresses=[entry], name=endpoint_id))

    # At the limit: two regions pass validation and reach each operation's lookup.
    got = update(_regional(two, operation="UPDATE"))
    assert got == (
        404, "ResourceNotFoundException",
        f"[GR-ERR00309] No CoreNetworkEndpoint found with the ID: {endpoint_id}",
    ), f"update with two regions: expected the endpoint lookup miss, got {got!r}"
    got = create(_regional(two, dnsLabel="branch"))
    assert got == (
        400, "ValidationException",
        f"[GR-ERR11000] Core network not found for ARN: {core_network_arn}.",
    ), f"create with two regions: expected the core network lookup miss, got {got!r}"

    # One past it: a single region.
    got = update(_regional(one, operation="UPDATE"))
    assert got == one_region, f"update with one region must be refused, got {got!r}"
    got = create(_regional(one, dnsLabel="branch"))
    assert got == one_region, f"create with one region must be refused, got {got!r}"

    # REGIONAL with no regions at all is a different refusal from too few.
    for label, regions in (("an empty list", []), ("no regions member", None)):
        got = update(_regional(regions, operation="UPDATE"))
        assert got == (400, "ValidationException", _NO_REGIONS), (
            f"update with {label} must be refused, got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
