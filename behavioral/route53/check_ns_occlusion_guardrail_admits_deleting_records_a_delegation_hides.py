"""ns-occlusion-guardrail-admits-deleting-records-a-delegation-hides."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ns-occlusion-guardrail-admits-deleting-records-a-delegation-hides"
GROUP = "change-guardrails"
SERVICES = ["route53"]

_FOREIGN_SERVERS = ["ns1.example.net.", "ns2.example.net."]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the change was expected to be refused, but it was accepted: {answer!r}")


def _drop_zone(r53, zone_id: str, apex: str) -> None:
    """Delete every record except the apex SOA and NS in one batch, then the zone."""
    leftover = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] != apex or rrset["Type"] not in ("SOA", "NS"):
                leftover.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if leftover:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": leftover})
    r53.delete_hosted_zone(Id=zone_id)


def _address(name: str, value: str) -> dict:
    return {"Name": name, "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": value}]}


def _delegation(name: str) -> dict:
    return {
        "Name": name,
        "Type": "NS",
        "TTL": 300,
        "ResourceRecords": [{"Value": v} for v in _FOREIGN_SERVERS],
    }


def _apply(r53, zone_id: str, *changes: tuple[str, dict]) -> dict:
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": a, "ResourceRecordSet": rr} for a, rr in changes]},
    )


def _names_of(r53, zone_id: str, rtype: str) -> set:
    found = set()
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        found.update(r["Name"] for r in page["ResourceRecordSets"] if r["Type"] == rtype)
    return found


def _occlusion_status(r53, zone_id: str) -> str:
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    rails = zone.get("Features", {}).get("ChangeGuardrails", [])
    return {g["Name"]: g["Status"] for g in rails}.get("NS_OCCLUSION_CHECK", "<absent>")


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the name server occlusion guardrail on, a record hidden under a delegation can still be
    deleted, and so can the delegation, while adding a new record under that delegation is refused.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-occl-')}.example.net."
    branch = f"branch.{apex}"
    hidden = f"hidden.{branch}"
    newcomer = f"newcomer.{branch}"

    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "occlusion guardrail and deletions"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    assert _occlusion_status(r53, zone_id) == "DISABLED", (
        f"occlusion guardrail on a new zone: {_occlusion_status(r53, zone_id)!r}"
    )

    # With the guardrail off, both the delegation and a record beneath it may coexist.
    _apply(r53, zone_id, ("CREATE", _delegation(branch)), ("CREATE", _address(hidden, "192.0.2.10")))

    r53.update_hosted_zone_features(
        HostedZoneId=zone_id,
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}],
    )
    assert _occlusion_status(r53, zone_id) == "ENABLED", (
        f"occlusion guardrail after enabling it: {_occlusion_status(r53, zone_id)!r}"
    )

    code, msg = _refused(lambda: _apply(r53, zone_id, ("CREATE", _address(newcomer, "192.0.2.11"))))
    # The names are generated per run, so each is replaced by its role before the comparison.
    got = (code, msg.replace(newcomer, "<newcomer>").replace(branch, "<branch>"))
    assert got == (
        "InvalidChangeBatch",
        "[RRSet with DNS name <newcomer>, type A. NS_OCCLUSION_CHECK: The A record "
        "'<newcomer>' cannot be created because it would be occluded by the NS delegation "
        "at '<branch>'. Records below an NS delegation are served by the delegated "
        "nameservers, not this hosted zone. Create the records in the child zone or remove "
        "the parent NS in the same batch if safe.]"
    ), f"occlusion refusal with names as roles: {got!r}"
    assert newcomer not in _names_of(r53, zone_id, "A"), "the refused record was written anyway"

    _apply(r53, zone_id, ("DELETE", _address(hidden, "192.0.2.10")))
    a_names = _names_of(r53, zone_id, "A")
    assert hidden not in a_names, f"the hidden record survived its deletion: {sorted(a_names)!r}"
    assert branch in _names_of(r53, zone_id, "NS"), "the delegation vanished with the record"

    _apply(r53, zone_id, ("DELETE", _delegation(branch)))
    ns_names = _names_of(r53, zone_id, "NS")
    assert ns_names == {apex}, f"NS records after deleting the delegation: {sorted(ns_names)!r}"

    # With the delegation gone the guardrail no longer refuses the same record.
    _apply(r53, zone_id, ("CREATE", _address(newcomer, "192.0.2.11")))
    assert newcomer in _names_of(r53, zone_id, "A"), "the record was not written once nothing hid it"
    assert _occlusion_status(r53, zone_id) == "ENABLED", "the guardrail was switched off meanwhile"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
