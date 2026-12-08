"""segment-membership-separates-matching-from-non-matching-profiles."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'segment-membership-separates-matching-from-non-matching-profiles'
GROUP = 'segments'
SERVICES = ['customer-profiles']

_PROFILE_ID = re.compile(r"^[a-f0-9]{32}$")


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


def _membership(cp, domain, segment, ids):
    """``({profile id: QueryResult}, [failure], response)`` for one GetSegmentMembership call."""
    got = cp.get_segment_membership(DomainName=domain, SegmentDefinitionName=segment, ProfileIds=ids)
    results = {p["ProfileId"]: p["QueryResult"] for p in got["Profiles"]}
    return results, got.get("Failures", []), got


def _until(ctx, cp, domain, segment, ids, want):
    """Poll membership until the results equal ``want``; raise naming the last answer."""
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 60))
    while True:
        results, failures, got = _membership(cp, domain, segment, ids)
        if results == want:
            return failures, got
        if time.monotonic() > deadline:
            raise AssertionError(f"membership never became {want!r}; last answer {results!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FirstName segment reports the matching profile PRESENT, another ABSENT and an unknown id as
    a per-profile 404 failure; renaming the other profile to the match makes it PRESENT too.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cpseg-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    token = "Jane"
    member = cp.create_profile(DomainName=domain, FirstName=token, LastName="Doe")["ProfileId"]
    assert _PROFILE_ID.match(member), f"CreateProfile returned ProfileId {member!r}, not 32 hex chars"
    other = cp.create_profile(DomainName=domain, FirstName="John",
                              LastName="Doe")["ProfileId"]
    assert _PROFILE_ID.match(other), f"CreateProfile returned ProfileId {other!r}, not 32 hex chars"

    segment = ctx.unique_name("sim2real-seg-")
    cp.create_segment_definition(
        DomainName=domain, SegmentDefinitionName=segment, DisplayName="first name segment",
        SegmentGroups={"Groups": [{"Dimensions": [{"ProfileAttributes": {"FirstName": {
            "DimensionType": "INCLUSIVE", "Values": [token]}}}], "Type": "ALL"}], "Include": "ALL"},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_segment_definition(DomainName=domain, SegmentDefinitionName=segment),
        "ResourceNotFoundException"))

    unknown = uuid.uuid4().hex
    failures, got = _until(ctx, cp, domain, segment, [member, other, unknown],
                           {member: "PRESENT", other: "ABSENT"})
    assert got["SegmentDefinitionName"] == segment, (
        f"membership named segment {got['SegmentDefinitionName']!r}, expected the one queried")
    names = {p["ProfileId"]: p.get("Profile", {}).get("FirstName") for p in got["Profiles"]}
    assert names == {member: token, other: "John"}, (
        f"the returned profiles carried first names {names!r}, expected each profile's own")
    shaped = [(f["ProfileId"], f["Status"], f["Message"]) for f in failures]
    assert shaped == [(unknown, 404, "Profile was not found in domain")], (
        f"the never-created profile id gave failures {shaped!r}, expected one 404 for it alone")

    cp.update_profile(DomainName=domain, ProfileId=other, FirstName=token)
    failures, _ = _until(ctx, cp, domain, segment, [member, other],
                         {member: "PRESENT", other: "PRESENT"})
    assert failures == [], f"querying two live profiles reported failures {failures!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
