"""route53-thirty-first-geoproximity-record-at-one-name-and-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-thirty-first-geoproximity-record-at-one-name-and-type-rejected"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

_LIMIT = 30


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


def _site(n):
    """Geoproximity record ``n`` (1-based): its own coordinates and documentation-range answer."""
    lon = -170 + 10 * n
    return {"SetIdentifier": f"site-{n:02d}",
            "GeoProximityLocation": {"Coordinates": {"Latitude": "15.00",
                                                     "Longitude": f"{lon}.00"}},
            "ResourceRecords": [{"Value": f"198.51.100.{n}"}]}


def _create(r53, zid, name, numbers):
    return r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={"Changes": [
        {"Action": "CREATE",
         "ResourceRecordSet": {"Name": name, "Type": "A", "TTL": 60, **_site(n)}}
        for n in numbers]})


def _sets_at(r53, zid, name):
    """The SetIdentifiers of the A records at ``name``, read through every page."""
    found = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(
            HostedZoneId=zid, StartRecordName=name, StartRecordType="A"):
        found.extend(s["SetIdentifier"] for s in page["ResourceRecordSets"]
                     if s["Name"] == name and s["Type"] == "A")
    return sorted(found)


def _remove_zone(r53, zid):
    extra = [s for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zid)
             for s in page["ResourceRecordSets"] if s["Type"] not in ("SOA", "NS")]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={
            "Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in extra]})
    r53.delete_hosted_zone(Id=zid)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """At most 30 geoproximity records may share a name and type: 31 in one batch or a 31st later
    is refused and nothing is written, 30 are accepted, and freeing a slot admits the 31st.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DNSLimitations.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-r53geo-')}.example.test."
    made = r53.create_hosted_zone(Name=apex, CallerReference=ctx.unique_name("zone-"),
                                  HostedZoneConfig={"PrivateZone": False,
                                                    "Comment": "sim2real geoproximity limit"})
    zid = made["HostedZone"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_zone(r53, zid), "NoSuchHostedZone"))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zid.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    name = f"near.{apex}"
    every = range(1, _LIMIT + 2)

    over = _refusal(lambda: _create(r53, zid, name, every))
    expected = ("InvalidChangeBatch",
                f"[Exceeded limit on number of geo-proximity RRSets for {name}, type A in this "
                f"zone.]")
    assert over == expected, f"31 records in one batch: want {expected!r}, got {over!r}"
    assert _sets_at(r53, zid, name) == [], "a refused batch must write none of its records"

    change = _create(r53, zid, name, range(1, _LIMIT + 1))["ChangeInfo"]["Id"]
    _until(lambda: r53.get_change(Id=change)["ChangeInfo"]["Status"], lambda s: s == "INSYNC",
           f"change {change} INSYNC")
    at_limit = [f"site-{n:02d}" for n in range(1, _LIMIT + 1)]
    assert _sets_at(r53, zid, name) == at_limit, "the 30 accepted records must all be listed"

    late = _refusal(lambda: _create(r53, zid, name, [_LIMIT + 1]))
    assert late == expected, f"a 31st record added on its own must be refused alike: {late!r}"
    assert _sets_at(r53, zid, name) == at_limit, "the refused 31st must not be listed"

    r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={"Changes": [
        {"Action": "DELETE",
         "ResourceRecordSet": {"Name": name, "Type": "A", "TTL": 60, **_site(_LIMIT)}}]})
    _create(r53, zid, name, [_LIMIT + 1])
    swapped = [f"site-{n:02d}" for n in range(1, _LIMIT)] + [f"site-{_LIMIT + 1}"]
    _until(lambda: _sets_at(r53, zid, name), lambda got: got == swapped,
           "with a slot freed the same 31st record accepted and listed in place of the 30th")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
