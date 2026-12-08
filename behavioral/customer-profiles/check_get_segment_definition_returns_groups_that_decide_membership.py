"""get-segment-definition-returns-groups-that-decide-membership."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-segment-definition-returns-groups-that-decide-membership"
GROUP = "segments"
SERVICES = ["customer-profiles"]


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


def _outcome(fn) -> tuple:
    """``("ok", response)`` when ``fn`` succeeds, else the ``(code, message)`` it was refused with."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _poll(read, done, ctx, what: str):
    """``read()`` until ``done`` holds for it, within a budget drawn from the check's time left."""
    deadline = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 60))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _definition_names(cp, domain: str) -> set:
    names, token = set(), None
    for _ in range(20):
        kwargs = {"DomainName": domain}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_segment_definitions(**kwargs)
        names.update(i["SegmentDefinitionName"] for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError("ListSegmentDefinitions kept returning a NextToken after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetSegmentDefinition returns the display name, ARN and profile-attribute groups it was made
    with; those groups place the matching profile in the segment and leave the other out, and
    after DeleteSegmentDefinition the get, the list and a membership query all find no segment.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-seg-dom-")
    segment = ctx.unique_name("sim2real-seg-def-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )
    inside = cp.create_profile(DomainName=domain, FirstName="Jane", LastName="Doe")["ProfileId"]
    outside = cp.create_profile(DomainName=domain, FirstName="Mary", LastName="Major")["ProfileId"]
    for pid in (inside, outside):
        assert re.fullmatch(r"[0-9a-f]{32}", pid), f"CreateProfile minted id of shape {len(pid)} chars"

    groups = {
        "Groups": [
            {
                "Dimensions": [
                    {"ProfileAttributes": {
                        "FirstName": {"DimensionType": "INCLUSIVE", "Values": ["Jane"]}
                    }}
                ],
                "Type": "ALL",
            }
        ],
        "Include": "ALL",
    }
    created = cp.create_segment_definition(
        DomainName=domain,
        SegmentDefinitionName=segment,
        DisplayName="first name Jane",
        Description="profiles whose first name is Jane",
        SegmentGroups=groups,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_segment_definition(DomainName=domain, SegmentDefinitionName=segment),
        "ResourceNotFoundException",
    ))
    arn = created["SegmentDefinitionArn"]
    partition = arn.split(":", 2)[1]
    assert re.fullmatch(r"aws(-[a-z]+)*", partition) and arn == (
        f"arn:{partition}:profile:{ctx.region}:{ctx.account}:domains/{domain}"
        f"/segment-definitions/{segment}"
    ), f"CreateSegmentDefinition minted an ARN of unexpected shape ({len(arn)} chars)"

    got = cp.get_segment_definition(DomainName=domain, SegmentDefinitionName=segment)
    assert got["SegmentDefinitionName"] == segment, f"get returned {got['SegmentDefinitionName']!r}"
    assert got["SegmentDefinitionArn"] == arn, "get returned an ARN other than the one create minted"
    assert got["DisplayName"] == "first name Jane", f"get returned {got.get('DisplayName')!r}"
    assert got["Description"] == "profiles whose first name is Jane", (
        f"get returned description {got.get('Description')!r}"
    )
    assert got["Tags"] == {"sim2real": CHECK}, f"get returned tags {got.get('Tags')!r}"
    read_group = got["SegmentGroups"]["Groups"][0]
    first_name = read_group["Dimensions"][0]["ProfileAttributes"]["FirstName"]
    assert first_name == {"DimensionType": "INCLUSIVE", "Values": ["Jane"]}, (
        f"get returned the FirstName dimension as {first_name!r}"
    )
    assert (read_group["Type"], got["SegmentGroups"]["Include"]) == ("ALL", "ALL"), (
        f"get returned group type {read_group['Type']!r}, include {got['SegmentGroups']['Include']!r}"
    )
    assert segment in _definition_names(cp, domain), "ListSegmentDefinitions omits the definition"

    want = {inside: "PRESENT", outside: "ABSENT"}
    seen = {}
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 90))
    while True:
        answer = cp.get_segment_membership(
            DomainName=domain, SegmentDefinitionName=segment, ProfileIds=[inside, outside]
        )
        seen = {p["ProfileId"]: p["QueryResult"] for p in answer.get("Profiles", [])}
        if seen == want:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"membership never matched the groups: inside={seen.get(inside)!r}, "
                f"outside={seen.get(outside)!r}, failures={answer.get('Failures')!r}"
            )
        time.sleep(2)
    assert answer["SegmentDefinitionName"] == segment, (
        f"membership answered for {answer.get('SegmentDefinitionName')!r}"
    )

    cp.delete_segment_definition(DomainName=domain, SegmentDefinitionName=segment)
    missing = ("ResourceNotFoundException", f"Segment definition {segment} is not found")
    after = _poll(lambda: _outcome(lambda: cp.get_segment_definition(
        DomainName=domain, SegmentDefinitionName=segment)), lambda r: r[0] != "ok", ctx,
        "GetSegmentDefinition to stop finding the deleted definition")
    assert after == missing, f"after delete, get answered {after!r}"
    names = _poll(lambda: _definition_names(cp, domain), lambda n: segment not in n, ctx,
                  "ListSegmentDefinitions to drop the deleted definition")
    assert segment not in names, "ListSegmentDefinitions still lists the deleted definition"
    membership = _outcome(lambda: cp.get_segment_membership(
        DomainName=domain, SegmentDefinitionName=segment, ProfileIds=[inside, outside]))
    assert membership == ("ResourceNotFoundException", "Segment Definition not found."), (
        f"membership of the deleted segment answered {membership!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
