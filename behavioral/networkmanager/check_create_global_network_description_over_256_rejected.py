"""create-global-network-description-over-256-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-global-network-description-over-256-rejected"
GROUP = "global-network"
SERVICES = ["networkmanager"]

_LIMIT = 256


def _until(read, done, *, budget_s: float = 300.0, step_s: float = 2.0):
    """Repeat ``read`` until ``done`` accepts its answer; raise naming the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no settled answer within {budget_s}s; last answer {value!r}")
        time.sleep(step_s)


def _drop_network(nm, gn_id) -> None:
    """Delete the global network and wait until DescribeGlobalNetworks no longer returns it."""
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        lambda found: found == [], budget_s=600.0,
    )


def _all_networks(nm) -> list:
    found = []
    kwargs = {}
    while True:
        page = nm.describe_global_networks(**kwargs)
        found.extend(page.get("GlobalNetworks", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _tag_map(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGlobalNetwork keeps a 256-character description and its tags, readable through
    DescribeGlobalNetworks and the tagging API, and refuses a 257-character one with
    ValidationException, creating nothing.
    """
    nm = ctx.client("networkmanager")
    label = ctx.unique_name("sim2real-gndesc-")
    at_limit = (label + "-" + "Q" * _LIMIT)[:_LIMIT]
    over = at_limit + "Z"
    sent_tags = {"sim2real": CHECK, "purpose": "description-bound"}

    network = nm.create_global_network(
        Description=at_limit, Tags=[{"Key": k, "Value": v} for k, v in sent_tags.items()]
    )["GlobalNetwork"]
    gn_id = network["GlobalNetworkId"]
    ctx.on_cleanup(lambda g=gn_id: _drop_network(nm, g))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:networkmanager::{ctx.account}:global-network/{gn_id}", network["GlobalNetworkArn"]
    ), f"global network ARN has the wrong form (length {len(network['GlobalNetworkArn'])})"
    described = _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0],
        lambda g: g["State"] == "AVAILABLE",
    )
    assert described["Description"] == at_limit, (
        f"the {_LIMIT}-character description read back with {len(described['Description'])} characters"
    )
    assert _tag_map(described["Tags"]) == sent_tags, f"DescribeGlobalNetworks tags {described['Tags']!r}"
    assert described["GlobalNetworkArn"] == network["GlobalNetworkArn"], "the network ARN changed after create"
    tagged = nm.list_tags_for_resource(ResourceArn=network["GlobalNetworkArn"])["TagList"]
    assert _tag_map(tagged) == sent_tags, f"ListTagsForResource returned {tagged!r}"

    try:
        accepted = nm.create_global_network(
            Description=over, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )["GlobalNetwork"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda g=accepted["GlobalNetworkId"]: _drop_network(nm, g))
        raise AssertionError(f"a {len(over)}-character description was accepted")
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'description' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}",
    )
    assert got == expected, (
        f"a {len(over)}-character description answered {got!r}"
    )

    stray = [g for g in _all_networks(nm) if g.get("Description") == over]
    assert stray == [], f"{len(stray)} global network(s) exist with the refused description"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
