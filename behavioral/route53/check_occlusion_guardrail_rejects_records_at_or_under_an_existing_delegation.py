"""occlusion-guardrail-rejects-records-at-or-under-an-existing-delegation."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "occlusion-guardrail-rejects-records-at-or-under-an-existing-delegation"
GROUP = "change-guardrails"
SERVICES = ["route53"]

ZONE_ID = re.compile(r"^Z[A-Z0-9]{1,31}$")
GUARDRAIL = "NS_OCCLUSION_CHECK"


def _refused(fn):
    """(code, message) of the ClientError ``fn()`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _guarded(undo, *missing):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return run_undo


def _submit(r53, zone_id, changes):
    """Send one change batch, waiting out only PriorRequestNotComplete (bounded)."""
    for attempt in range(6):
        try:
            return r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PriorRequestNotComplete" or attempt == 5:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 16.0))
    raise AssertionError("unreachable")


def _sets(r53, zone_id):
    """Every record set in the zone keyed by (name without the final dot, type)."""
    out, kwargs = {}, {"HostedZoneId": zone_id}
    for _ in range(20):
        page = r53.list_resource_record_sets(**kwargs)
        for rrs in page["ResourceRecordSets"]:
            out[(rrs["Name"].rstrip("."), rrs["Type"])] = rrs
        if not page.get("IsTruncated"):
            return out
        kwargs.update(StartRecordName=page["NextRecordName"], StartRecordType=page["NextRecordType"])
    raise AssertionError("record listing did not end within 20 pages")


def _drop_zone(r53, zone_id, apex):
    """Delete every record the check added (NS delegations included), then the zone."""
    for (name, rtype), rrs in _sets(r53, zone_id).items():
        if rtype == "SOA" or (rtype == "NS" and name == apex):
            continue
        _submit(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": rrs}])
    r53.delete_hosted_zone(Id=zone_id)


def _rrset(name, rtype, *values):
    return {"Name": name, "Type": rtype, "TTL": 300, "ResourceRecords": [{"Value": v} for v in values]}


def _occluded(name, rtype, cut):
    """The guardrail's refusal for ``name``/``rtype`` hidden by the delegation at ``cut``."""
    return (f"[RRSet with DNS name {name}., type {rtype}. {GUARDRAIL}: The {rtype} record '{name}.' "
            f"cannot be created because it would be occluded by the NS delegation at '{cut}.'. "
            "Records below an NS delegation are served by the delegated nameservers, not this hosted "
            "zone. Create the records in the child zone or remove the parent NS in the same batch "
            "if safe.]")


def _create(rrs):
    return {"Action": "CREATE", "ResourceRecordSet": rrs}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the occlusion guardrail on, a record at or under a subdomain the zone already delegates is
    refused with InvalidChangeBatch and the batch applies nothing; glue for the delegation's own name
    server and a sibling name are accepted, and the refused record is accepted once the NS is gone.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-r53occ-").lower().replace("_", "-") + ".example.test"
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-r53occ-ref-"),
        ChangeGuardrails=[{"Name": GUARDRAIL, "Status": "ENABLED"}])
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_guarded(lambda: _drop_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    assert ZONE_ID.match(zone_id), f"zone id has an unexpected shape ({len(zone_id)} chars)"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    rails = {g["Name"]: g["Status"] for g in
             r53.get_hosted_zone(Id=zone_id)["HostedZone"]["Features"]["ChangeGuardrails"]}
    assert rails.get(GUARDRAIL) == "ENABLED", f"guardrails after create: {rails!r}"

    cut = f"branch.{apex}"
    inner_ns = f"ns1.{cut}"
    outer_ns = f"ns2.{ctx.unique_name('sim2real-r53occ-far-').lower().replace('_', '-')}.example.test"
    _submit(r53, zone_id, [_create(_rrset(cut, "NS", inner_ns + ".", outer_ns + "."))])

    under = _rrset(f"www.{cut}", "A", "192.0.2.10")
    at_cut = _rrset(cut, "TXT", '"held at the cut"')
    bystander = _rrset(f"api.{apex}", "A", "192.0.2.11")

    got = _refused(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [_create(under), _create(bystander)]}))
    want = ("InvalidChangeBatch", _occluded(f"www.{cut}", "A", cut))
    assert got == want, f"record under the delegation: {got!r}, expected {want!r}"

    got = _refused(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [_create(at_cut)]}))
    want = ("InvalidChangeBatch", _occluded(cut, "TXT", cut))
    assert got == want, f"record at the delegated name: {got!r}, expected {want!r}"

    listed = _sets(r53, zone_id)
    for name, rtype in ((f"www.{cut}", "A"), (cut, "TXT"), (f"api.{apex}", "A")):
        assert (name, rtype) not in listed, f"a refused batch still created {name} {rtype}"

    # Glue for an in-zone name server of the delegation, and a name beside it, are not occluded.
    _submit(r53, zone_id, [_create(_rrset(inner_ns, "A", "192.0.2.53"))])
    _submit(r53, zone_id, [_create(bystander)])

    # The guardrail does not check deletions; with the delegation gone the same record applies.
    delegation = _sets(r53, zone_id)[(cut, "NS")]
    _submit(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": delegation}])
    _submit(r53, zone_id, [_create(under), _create(at_cut)])

    listed = _sets(r53, zone_id)
    assert (cut, "NS") not in listed, "the deleted delegation is still listed"
    for name, rtype, value in ((inner_ns, "A", "192.0.2.53"), (f"api.{apex}", "A", "192.0.2.11"),
                               (f"www.{cut}", "A", "192.0.2.10"), (cut, "TXT", '"held at the cut"')):
        assert (name, rtype) in listed, f"{name} {rtype} is missing; zone lists {sorted(listed)!r}"
        stored = [r["Value"] for r in listed[(name, rtype)]["ResourceRecords"]]
        assert stored == [value], f"{name} {rtype} holds {stored!r}, expected {[value]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
