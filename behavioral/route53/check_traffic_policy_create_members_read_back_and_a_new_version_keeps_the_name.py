"""traffic-policy-create-members-read-back-and-a-new-version-keeps-the-name."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "traffic-policy-create-members-read-back-and-a-new-version-keeps-the-name"
GROUP = "traffic-policy"
SERVICES = ["route53"]

_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cname_policy(target: str) -> str:
    return json.dumps(
        {
            "AWSPolicyFormatVersion": "2015-10-01",
            "RecordType": "CNAME",
            "Endpoints": {"origin": {"Type": "value", "Value": target}},
            "StartEndpoint": "origin",
        },
        separators=(",", ":"),
    )


def _summary(r53, policy_id: str) -> dict:
    """This policy's ListTrafficPolicies entry, found across every page."""
    kwargs = {"MaxItems": "100"}
    for _ in range(50):
        page = r53.list_traffic_policies(**kwargs)
        for item in page["TrafficPolicySummaries"]:
            if item["Id"] == policy_id:
                return item
        if not page["IsTruncated"]:
            break
        kwargs["TrafficPolicyIdMarker"] = page["TrafficPolicyIdMarker"]
    raise AssertionError(f"policy {policy_id!r} is missing from ListTrafficPolicies")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTrafficPolicy returns the Name, Comment and Document the create set, with Type taken from the
    document; a new version carries the policy's Name and its own Comment, and leaves version 1 as it was.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_CreateTrafficPolicy.html
    """
    r53 = ctx.client("route53")
    name = ctx.unique_name("sim2real-behav-tpm")
    first_doc = _cname_policy("origin-one.example.com")
    first_note = "first routing definition"

    created = r53.create_traffic_policy(Name=name, Document=first_doc, Comment=first_note)["TrafficPolicy"]
    policy_id = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda p=policy_id: r53.delete_traffic_policy(Id=p, Version=1), "NoSuchTrafficPolicy")
    )
    assert _ID.match(policy_id), f"traffic policy id has an unexpected shape: {policy_id!r}"
    assert created["Version"] == 1, f"a new policy starts at version {created['Version']!r}, expected 1"

    got = r53.get_traffic_policy(Id=policy_id, Version=1)["TrafficPolicy"]
    read = {k: got.get(k) for k in ("Id", "Version", "Name", "Comment", "Document", "Type")}
    want = {
        "Id": policy_id, "Version": 1, "Name": name, "Comment": first_note,
        "Document": first_doc, "Type": "CNAME",
    }
    assert read == want, f"GetTrafficPolicy version 1: expected {want!r}, got {read!r}"

    second_doc = _cname_policy("origin-two.example.com")
    second_note = "second routing definition"
    added = r53.create_traffic_policy_version(Id=policy_id, Document=second_doc, Comment=second_note)
    ctx.on_cleanup(
        _teardown(lambda p=policy_id: r53.delete_traffic_policy(Id=p, Version=2), "NoSuchTrafficPolicy")
    )
    assert added["TrafficPolicy"]["Version"] == 2, f"the next version is {added['TrafficPolicy']['Version']!r}"

    got2 = r53.get_traffic_policy(Id=policy_id, Version=2)["TrafficPolicy"]
    read2 = {k: got2.get(k) for k in ("Name", "Comment", "Document", "Type")}
    want2 = {"Name": name, "Comment": second_note, "Document": second_doc, "Type": "CNAME"}
    assert read2 == want2, f"GetTrafficPolicy version 2: expected {want2!r}, got {read2!r}"

    again = r53.get_traffic_policy(Id=policy_id, Version=1)["TrafficPolicy"]
    reread = {k: again.get(k) for k in ("Id", "Version", "Name", "Comment", "Document", "Type")}
    assert reread == want, f"version 1 after version 2 was added: expected {want!r}, got {reread!r}"

    listed = _summary(r53, policy_id)
    seen = {k: listed.get(k) for k in ("Name", "Type", "LatestVersion", "TrafficPolicyCount")}
    expected = {"Name": name, "Type": "CNAME", "LatestVersion": 2, "TrafficPolicyCount": 2}
    assert seen == expected, f"ListTrafficPolicies entry: expected {expected!r}, got {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
