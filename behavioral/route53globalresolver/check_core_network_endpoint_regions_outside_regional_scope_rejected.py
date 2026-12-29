"""core-network-endpoint-regions-outside-regional-scope-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "core-network-endpoint-regions-outside-regional-scope-rejected"
GROUP = "validation"
SERVICES = ["route53globalresolver"]

_BOTH_SCOPES = (
    "[GR-ERR11008] Cannot specify both allRegions and an explicit regions list in regionScope."
)
_TWO_REGIONS = ["us-east-2", "us-west-2"]


def _refusal(call):
    """(HTTP status, code, message) of the refused ``call``; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _client(ctx):
    """The control plane answers only in us-east-2, on its api.aws host."""
    return ctx.client(
        "route53globalresolver",
        region="us-east-2",
        endpoint_url=ctx.service_url("https://route53globalresolver.us-east-2.api.aws"),
        config=Config(retries={"max_attempts": 4, "mode": "standard"}),
    )


def _address(scope, regions, **extra):
    """One IP address entry for ``scope``; ``regions`` None leaves the member out."""
    entry = {"ipv4Address": "192.0.2.10", "dnsLabel": "edge", "regionScope": scope, **extra}
    if regions is not None:
        entry["regions"] = regions
    return entry


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A core network endpoint address takes a regions list only with regionScope REGIONAL: ALL
    with regions is refused before any lookup, on update and create, while its neighbours pass.
    """
    client = _client(ctx)
    endpoint_id = ctx.unique_name("sim2real-cne-")
    resolver_id = ctx.unique_name("sim2real-gr-")
    core_network_arn = (
        f"arn:aws:networkmanager::{ctx.account}:core-network/core-network-0{endpoint_id[-12:]}abcd"
    )
    endpoint_absent = (
        404, "ResourceNotFoundException",
        f"[GR-ERR00309] No CoreNetworkEndpoint found with the ID: {endpoint_id}",
    )

    def update(entry):
        return _refusal(lambda: client.update_core_network_endpoint(
            coreNetworkEndpointId=endpoint_id, updateIpAddresses=[entry]))

    def create(entry):
        return _refusal(lambda: client.create_core_network_endpoint(
            globalResolverId=resolver_id, coreNetworkArn=core_network_arn,
            ipAddresses=[entry], name=endpoint_id))

    # Legal neighbours pass validation and reach the endpoint lookup: ALL alone, ALL with an
    # empty list, and REGIONAL with the same regions the refused entry carries.
    for label, entry in (
        ("ALL without regions", _address("ALL", None, operation="ADD")),
        ("ALL with an empty list", _address("ALL", [], operation="ADD")),
        ("REGIONAL with two regions", _address("REGIONAL", _TWO_REGIONS, operation="ADD")),
    ):
        got = update(entry)
        assert got == endpoint_absent, f"update, {label}: expected the lookup miss, got {got!r}"

    got = update(_address("ALL", _TWO_REGIONS, operation="ADD"))
    assert got == (400, "ValidationException", _BOTH_SCOPES), (
        f"update with ALL and a regions list must be refused by validation, got {got!r}"
    )

    # On create the same entry is refused ahead of the core network lookup its neighbour reaches.
    network_absent = (
        400, "ValidationException",
        f"[GR-ERR11000] Core network not found for ARN: {core_network_arn}.",
    )
    got = create(_address("ALL", None))
    assert got == network_absent, f"create, ALL alone: expected the core network miss, got {got!r}"
    got = create(_address("ALL", _TWO_REGIONS))
    assert got == (400, "ValidationException", _BOTH_SCOPES), (
        f"create with ALL and a regions list must be refused by validation, got {got!r}"
    )

    # Nothing was made under the id the refused update named.
    got = _refusal(lambda: client.get_core_network_endpoint(coreNetworkEndpointId=endpoint_id))
    assert got == endpoint_absent, f"the endpoint must still be absent, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
