"""reusable-delegation-set-get-and-list-return-what-the-create-set."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reusable-delegation-set-get-and-list-return-what-the-create-set"
GROUP = "delegation-sets"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bare(set_id: str) -> str:
    return set_id.rsplit("/", 1)[-1]


def _listed_sets(r53) -> dict:
    """Every reusable delegation set the account lists, by bare id, following Marker."""
    found, args = {}, {}
    for _ in range(50):
        page = r53.list_reusable_delegation_sets(**args)
        for ds in page["DelegationSets"]:
            found[_bare(ds["Id"])] = ds
        if not page["IsTruncated"]:
            return found
        args["Marker"] = page["NextMarker"]
    raise AssertionError("delegation set listing did not end in 50 pages")


def _members(ds) -> tuple:
    return _bare(ds["Id"]), ds.get("CallerReference"), sorted(ds["NameServers"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetReusableDelegationSet and the list return the Id, CallerReference and name servers that
    CreateReusableDelegationSet answered, both for a new set and for one made from a zone's servers.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_CreateReusableDelegationSet.html
    """
    r53 = ctx.client("route53")

    fresh_ref = ctx.unique_name("rds-fresh-")
    fresh = r53.create_reusable_delegation_set(CallerReference=fresh_ref)["DelegationSet"]
    fresh_id = _bare(fresh["Id"])
    ctx.on_cleanup(_teardown(lambda d=fresh_id: r53.delete_reusable_delegation_set(Id=d),
                             "NoSuchDelegationSet"))
    assert re.fullmatch(r"[A-Z0-9]{1,32}", fresh_id), f"delegation set id shape: {fresh['Id']!r}"
    assert fresh["CallerReference"] == fresh_ref, f"create echoed {fresh['CallerReference']!r}"
    assert len(fresh["NameServers"]) == 4, f"a delegation set holds 4 servers: {fresh['NameServers']!r}"

    got = r53.get_reusable_delegation_set(Id=fresh_id)["DelegationSet"]
    assert _members(got) == _members(fresh), (
        f"Get returned {_members(got)!r}, the create answered {_members(fresh)!r}"
    )

    # A set made from an existing zone reuses that zone's four name servers.
    apex = ctx.unique_name("rds-zone").lower().replace("_", "-") + ".example.test."
    zone = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    zone_servers = sorted(zone["DelegationSet"]["NameServers"])
    assert len(zone_servers) == 4, f"the new zone has name servers {zone_servers!r}"

    zone_ref = ctx.unique_name("rds-fromzone-")
    from_zone = r53.create_reusable_delegation_set(
        CallerReference=zone_ref, HostedZoneId=zone_id
    )["DelegationSet"]
    from_zone_id = _bare(from_zone["Id"])

    def _retire_zone_then_set(z=zone_id, d=from_zone_id) -> None:
        # the set stays in use until the zone that holds it is gone
        _teardown(lambda: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone")()
        _teardown(lambda: r53.delete_reusable_delegation_set(Id=d), "NoSuchDelegationSet")()

    ctx.on_cleanup(_retire_zone_then_set)
    assert re.fullmatch(r"[A-Z0-9]{1,32}", from_zone_id), f"id shape: {from_zone['Id']!r}"
    assert from_zone_id != fresh_id, "the zone's set must be a different delegation set"
    assert from_zone["CallerReference"] == zone_ref, f"create echoed {from_zone['CallerReference']!r}"
    assert sorted(from_zone["NameServers"]) == zone_servers, (
        f"the set made from the zone has {sorted(from_zone['NameServers'])!r}, "
        f"the zone uses {zone_servers!r}"
    )

    got_zone_set = r53.get_reusable_delegation_set(Id=from_zone_id)["DelegationSet"]
    assert _members(got_zone_set) == _members(from_zone), (
        f"Get returned {_members(got_zone_set)!r}, the create answered {_members(from_zone)!r}"
    )

    listed = _listed_sets(r53)
    for made in (fresh, from_zone):
        bare = _bare(made["Id"])
        assert bare in listed, f"ListReusableDelegationSets omits a created set among {len(listed)}"
        assert _members(listed[bare]) == _members(made), (
            f"the list entry is {_members(listed[bare])!r}, the create answered {_members(made)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
