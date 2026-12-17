"""rrset-protection-batch-with-one-failing-entry-rejected-and-applies-none."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protection-batch-with-one-failing-entry-rejected-and-applies-none"
GROUP = "record-protection"
SERVICES = ["route53"]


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


def _rejection(fn):
    """The parsed error response ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _entry_errors(resp) -> list:
    return sorted((e["RecordName"], e["RecordType"], e["Code"], e["Message"]) for e in resp["Errors"])


def _summary(resp) -> tuple:
    return resp["Error"]["Code"], resp["Error"]["Message"]


def _listed(r53, zone_id: str) -> list:
    out, kwargs = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_set_protections(**kwargs)
        out.extend((p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"])
        if not page.get("NextToken"):
            return sorted(out)
        kwargs["NextToken"] = page["NextToken"]


def _unprotect_all(r53, zone_id: str) -> None:
    keys = [{"RecordName": n, "RecordType": t} for n, t in _listed(r53, zone_id)]
    if keys:
        r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Protection batches are all-or-nothing: a create with one already-protected entry, or a delete with
    one unprotected entry, is refused naming only that entry, and none of the batch's other entries apply.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_CreateResourceRecordSetProtections.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-behav-rpb").lower().replace("_", "-") + ".example.test."

    zone = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    ctx.on_cleanup(_teardown(lambda z=zone_id: _unprotect_all(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone["HostedZone"]["Id"]), (
        f"hosted zone id has an unexpected shape: {zone['HostedZone']['Id']!r}"
    )
    assert zone["HostedZone"]["Name"] == apex, f"zone name {zone['HostedZone']['Name']!r} != {apex!r}"

    one_failed = "1 of the requested RRSet protection changes failed"
    exists = "A protection already exists for this record"
    missing = "No protection exists for this record"
    first = (f"one.{apex}", "MX")
    second = (f"two.{apex}", "MX")
    never = (f"three.{apex}", "MX")

    def keys(*pairs):
        return [{"RecordName": n, "RecordType": t} for n, t in pairs]

    r53.create_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys(first))
    assert _listed(r53, zone_id) == [first], _listed(r53, zone_id)

    # One entry already protected, one new: refused as a batch, naming only the existing entry.
    resp = _rejection(
        lambda: r53.create_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys(first, second))
    )
    assert _summary(resp) == ("InvalidResourceRecordSetProtectionBatch", one_failed), resp["Error"]
    assert _entry_errors(resp) == [(*first, "ProtectionAlreadyExists", exists)], f"entry errors: {resp.get('Errors')!r}"
    assert _listed(r53, zone_id) == [first], f"a refused batch created a protection: {_listed(r53, zone_id)!r}"

    # Every entry already protected: the dedicated conflict code.
    resp = _rejection(lambda: r53.create_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys(first)))
    assert _summary(resp) == ("ProtectionAlreadyExists", one_failed), resp["Error"]
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 409, resp["ResponseMetadata"]["HTTPStatusCode"]
    assert _entry_errors(resp) == [(*first, "ProtectionAlreadyExists", exists)], f"entry errors: {resp.get('Errors')!r}"

    # The new entry alone is accepted: the control for the first refusal.
    r53.create_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys(second))
    assert _listed(r53, zone_id) == [first, second], _listed(r53, zone_id)

    # Deleting a protected entry together with one never protected: refused, nothing removed.
    resp = _rejection(
        lambda: r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys(second, never))
    )
    assert _summary(resp) == ("InvalidResourceRecordSetProtectionBatch", one_failed), resp["Error"]
    assert _entry_errors(resp) == [(*never, "ProtectionNotFound", missing)], f"entry errors: {resp.get('Errors')!r}"
    assert _listed(r53, zone_id) == [first, second], f"a refused delete removed a protection: {_listed(r53, zone_id)!r}"

    r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys(second))
    assert _listed(r53, zone_id) == [first], _listed(r53, zone_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
