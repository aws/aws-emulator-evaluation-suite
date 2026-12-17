"""create-network-insights-access-scope-same-token-same-request-returns-the-first-scope."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-network-insights-access-scope-same-token-same-request-returns-the-first-scope"
GROUP = "idempotency"
SERVICES = ["ec2"]

_MATCH = [{
    "Source": {"PacketHeaderStatement": {"Protocols": ["tcp"], "DestinationPorts": ["443"]}},
    "Destination": {"ResourceStatement": {"ResourceTypes": ["AWS::EC2::InternetGateway"]}},
}]
_EXCLUDE = [{"Source": {"ResourceStatement": {"ResourceTypes": ["AWS::EC2::VPCPeeringConnection"]}}}]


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


def _labelled(ec2, label: str) -> list[str]:
    """Ids of every listed scope whose Name tag is ``label``, over all pages."""
    found: list[str] = []
    for page in ec2.get_paginator("describe_network_insights_access_scopes").paginate():
        for scope in page["NetworkInsightsAccessScopes"]:
            if {"Key": "Name", "Value": label} in scope.get("Tags", []):
                found.append(scope["NetworkInsightsAccessScopeId"])
    return found


def _content(ec2, scope_id: str) -> dict:
    """The scope's match and exclude paths as GetNetworkInsightsAccessScopeContent returns them."""
    got = ec2.get_network_insights_access_scope_content(NetworkInsightsAccessScopeId=scope_id)
    body = got["NetworkInsightsAccessScopeContent"]
    assert body["NetworkInsightsAccessScopeId"] == scope_id, (
        f"content was keyed to another scope ({len(body['NetworkInsightsAccessScopeId'])} chars)"
    )
    return {"MatchPaths": body.get("MatchPaths"), "ExcludePaths": body.get("ExcludePaths")}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateNetworkInsightsAccessScope with the same ClientToken and request returns the first
    scope and content again, and no second scope appears in DescribeNetworkInsightsAccessScopes.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-nis-idem-")
    request = {
        "ClientToken": label,
        "MatchPaths": _MATCH,
        "ExcludePaths": _EXCLUDE,
        "TagSpecifications": [{
            "ResourceType": "network-insights-access-scope",
            "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}],
        }],
    }

    first = ec2.create_network_insights_access_scope(**request)
    scope_id = first["NetworkInsightsAccessScope"]["NetworkInsightsAccessScopeId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=scope_id),
        "InvalidNetworkInsightsAccessScopeId.NotFound",
    ))
    assert re.fullmatch(r"nis-[0-9a-f]{8,17}", scope_id), f"scope id has an unexpected shape: {scope_id!r}"
    first_arn = first["NetworkInsightsAccessScope"]["NetworkInsightsAccessScopeArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:ec2:{re.escape(ctx.region)}:{ctx.account}:network-insights-access-scope/{scope_id}", first_arn
    ), f"scope ARN does not name the region, account and scope: {len(first_arn)} chars"

    second = ec2.create_network_insights_access_scope(**request)
    again = second["NetworkInsightsAccessScope"]
    if again["NetworkInsightsAccessScopeId"] != scope_id:
        extra = again["NetworkInsightsAccessScopeId"]
        ctx.on_cleanup(_teardown(
            lambda: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=extra),
            "InvalidNetworkInsightsAccessScopeId.NotFound",
        ))
        raise AssertionError("the repeated request with the same ClientToken created a second scope")
    assert again["NetworkInsightsAccessScopeArn"] == first_arn, "the repeated request returned another ARN"
    assert again["CreatedDate"] == first["NetworkInsightsAccessScope"]["CreatedDate"], (
        f"the repeated request reported CreatedDate {again['CreatedDate']!r}, "
        f"the first {first['NetworkInsightsAccessScope']['CreatedDate']!r}"
    )
    first_paths = first["NetworkInsightsAccessScopeContent"].get("MatchPaths")
    second_paths = second["NetworkInsightsAccessScopeContent"].get("MatchPaths")
    assert second_paths == first_paths, f"the repeated request returned MatchPaths {second_paths!r}, first {first_paths!r}"
    first_excl = first["NetworkInsightsAccessScopeContent"].get("ExcludePaths")
    second_excl = second["NetworkInsightsAccessScopeContent"].get("ExcludePaths")
    assert second_excl == first_excl, f"the repeated request returned ExcludePaths {second_excl!r}, first {first_excl!r}"

    stored = _content(ec2, scope_id)
    assert stored["MatchPaths"] == first_paths, f"stored MatchPaths {stored['MatchPaths']!r}, created {first_paths!r}"
    protocols = stored["MatchPaths"][0]["Source"]["PacketHeaderStatement"]["Protocols"]
    assert protocols == ["tcp"], f"stored match path protocols are {protocols!r}, expected ['tcp']"
    assert stored["ExcludePaths"] == first_excl, f"stored ExcludePaths {stored['ExcludePaths']!r}, created {first_excl!r}"
    exclude_types = stored["ExcludePaths"][0]["Source"]["ResourceStatement"]["ResourceTypes"]
    assert exclude_types == ["AWS::EC2::VPCPeeringConnection"], f"stored exclude path types are {exclude_types!r}"

    deadline = time.monotonic() + 60.0
    while True:
        listed = _labelled(ec2, label)
        if listed:
            break
        assert time.monotonic() < deadline, "the scope never appeared in DescribeNetworkInsightsAccessScopes"
        time.sleep(2)
    assert listed == [scope_id], f"{len(listed)} listed scopes carry this request's Name tag, expected exactly one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
