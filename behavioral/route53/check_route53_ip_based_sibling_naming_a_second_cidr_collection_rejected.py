"""route53-ip-based-sibling-naming-a-second-cidr-collection-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-ip-based-sibling-naming-a-second-cidr-collection-rejected"
GROUP = "resource-record-sets"
SERVICES = ["route53"]


def _gone_ok(undo, *absent_codes):
    """Cleanup that treats only the listed not-found codes as already deleted."""
    def _do():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return _do


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an acceptance is itself a failure."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the change batch was accepted where a refusal was due: {accepted!r}")


def _until(read, accept, label, limit_s=240.0):
    stop = time.monotonic() + limit_s
    pause = 0.5
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached within {limit_s}s, last {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _new_collection(ctx, r53, locations):
    """A CIDR collection with ``{location: block}``; its emptying and delete registered."""
    cid = r53.create_cidr_collection(Name=ctx.unique_name("sim2real-r53cc-"),
                                     CallerReference=ctx.unique_name("cidr-"))["Collection"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_collection(r53, cid),
                            "NoSuchCidrCollectionException"))
    r53.change_cidr_collection(Id=cid, Changes=[
        {"LocationName": loc, "Action": "PUT", "CidrList": [block]}
        for loc, block in locations.items()])
    return cid


def _drop_collection(r53, cid):
    """Delete every block the collection holds, then the collection."""
    held = {}
    for page in r53.get_paginator("list_cidr_blocks").paginate(CollectionId=cid):
        for b in page["CidrBlocks"]:
            held.setdefault(b["LocationName"], []).append(b["CidrBlock"])
    if held:
        r53.change_cidr_collection(Id=cid, Changes=[
            {"LocationName": loc, "Action": "DELETE_IF_EXISTS", "CidrList": blocks}
            for loc, blocks in held.items()])
    r53.delete_cidr_collection(Id=cid)


def _remove_zone(r53, zid):
    extra = [s for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zid)
             for s in page["ResourceRecordSets"] if s["Type"] not in ("SOA", "NS")]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={
            "Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in extra]})
    r53.delete_hosted_zone(Id=zid)


def _routed(name, cid, location, value):
    return {"Name": name, "Type": "A", "TTL": 45, "SetIdentifier": f"via-{location}",
            "CidrRoutingConfig": {"CollectionId": cid, "LocationName": location},
            "ResourceRecords": [{"Value": value}]}


def _routing_at(r53, zid, name):
    """{SetIdentifier: CollectionId} for the A records at ``name``."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(
            HostedZoneId=zid, StartRecordName=name, StartRecordType="A"):
        for s in page["ResourceRecordSets"]:
            if s["Name"] == name and s["Type"] == "A":
                out[s["SetIdentifier"]] = s["CidrRoutingConfig"]["CollectionId"]
    return out


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IP-based records sharing a name and type must all reference one CIDR collection: a sibling
    naming a second collection is refused and not written, and the same sibling on the first one
    is accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-ipbased.html
    """
    r53 = ctx.client("route53")
    first = _new_collection(ctx, r53, {"north": "192.0.2.0/24", "south": "198.51.100.0/24"})
    second = _new_collection(ctx, r53, {"south": "203.0.113.0/24"})
    apex = f"{ctx.unique_name('sim2real-r53cc-')}.example.test."
    zid = r53.create_hosted_zone(Name=apex, CallerReference=ctx.unique_name("zone-"),
                                 HostedZoneConfig={"PrivateZone": False,
                                                   "Comment": "sim2real cidr collections"}
                                 )["HostedZone"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_zone(r53, zid), "NoSuchHostedZone"))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zid.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    name = f"split.{apex}"

    def _add(record):
        return r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={
            "Changes": [{"Action": "CREATE", "ResourceRecordSet": record}]})

    made = _add(_routed(name, first, "north", "203.0.113.31"))["ChangeInfo"]["Id"]
    _until(lambda: r53.get_change(Id=made)["ChangeInfo"]["Status"], lambda s: s == "INSYNC",
           f"change {made} INSYNC")
    assert _routing_at(r53, zid, name) == {"via-north": first}, "the first record is listed"

    got = _refusal(lambda: _add(_routed(name, second, "south", "203.0.113.32")))
    # The message names the SetIdentifier of the record already at the name.
    expected = ("InvalidChangeBatch",
                f"[RRSet with DNS name {name}, type A, SetIdentifier via-north, and routing to "
                f"CidrCollectionId={second} CidrLocationId=south cannot be created because a "
                f"CIDR RRSets with a different collection id ({first}) already exist]")
    assert got == expected, f"sibling on a second collection: want {expected!r}, got {got!r}"
    assert _routing_at(r53, zid, name) == {"via-north": first}, (
        f"the refused sibling must not be written: {_routing_at(r53, zid, name)!r}")

    _add(_routed(name, first, "south", "203.0.113.32"))
    _until(lambda: _routing_at(r53, zid, name),
           lambda got: got == {"via-north": first, "via-south": first},
           "the same sibling on the first collection accepted and listed")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
