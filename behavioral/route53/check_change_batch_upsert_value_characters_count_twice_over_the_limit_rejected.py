"""change-batch-upsert-value-characters-count-twice-over-the-limit-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-upsert-value-characters-count-twice-over-the-limit-rejected"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

ZONE_ID = re.compile(r"^Z[A-Z0-9]{1,31}$")
CHAR_LIMIT = 32000
VALUE_LEN = 250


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


def _drop_zone(r53, zone_id):
    """Delete every record the check added, then the zone."""
    for (_, rtype), rrs in _sets(r53, zone_id).items():
        if rtype not in ("SOA", "NS"):
            _submit(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": rrs}])
    r53.delete_hosted_zone(Id=zone_id)


def _txt_values(total, tag):
    """TXT values of VALUE_LEN characters each (quotes included) whose lengths sum to ``total``."""
    count, extra = divmod(total, VALUE_LEN)
    lengths = [VALUE_LEN] * count
    for i in range(extra):
        lengths[i % count] += 1
    values = []
    for i, n in enumerate(lengths):
        body = f"{tag}{i:03d}-"
        values.append('"' + (body + "x" * n)[: n - 2] + '"')
    assert sum(len(v) for v in values) == total, f"built {sum(len(v) for v in values)} chars, not {total}"
    return values


def _txt(name, values):
    return {"Name": name, "Type": "TXT", "TTL": 300, "ResourceRecords": [{"Value": v} for v in values]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Value characters in a change batch are capped at 32000 and an UPSERT counts each one twice:
    16000 upserted or 32000 created apply, while 16001 upserted or 32001 created are refused.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DNSLimitations.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-r53chr-").lower().replace("_", "-") + ".example.test"
    made = r53.create_hosted_zone(Name=apex, CallerReference=ctx.unique_name("sim2real-r53chr-ref-"))
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_guarded(lambda: _drop_zone(r53, zone_id), "NoSuchHostedZone"))
    assert ZONE_ID.match(zone_id), f"zone id has an unexpected shape ({len(zone_id)} chars)"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    half, full = CHAR_LIMIT // 2, CHAR_LIMIT
    over_limit = f"[RDATA character limit of {CHAR_LIMIT} exceeded.]"
    at_half, past_half = f"upsert-at.{apex}", f"upsert-past.{apex}"
    at_full, past_full = f"create-at.{apex}", f"create-past.{apex}"
    values = {
        at_half: _txt_values(half, "ua"), past_half: _txt_values(half + 1, "up"),
        at_full: _txt_values(full, "ca"), past_full: _txt_values(full + 1, "cp"),
    }

    _submit(r53, zone_id, [{"Action": "UPSERT", "ResourceRecordSet": _txt(at_half, values[at_half])}])

    got = _refused(lambda: r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
        "Changes": [{"Action": "UPSERT", "ResourceRecordSet": _txt(past_half, values[past_half])}]}))
    assert got == ("InvalidChangeBatch", over_limit), f"UPSERT of {half + 1} characters: {got!r}"

    got = _refused(lambda: r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
        "Changes": [{"Action": "CREATE", "ResourceRecordSet": _txt(past_full, values[past_full])}]}))
    assert got == ("InvalidChangeBatch", over_limit), f"CREATE of {full + 1} characters: {got!r}"

    listed = _sets(r53, zone_id)
    assert (past_half, "TXT") not in listed, "the refused UPSERT still created its record set"
    assert (past_full, "TXT") not in listed, "the refused CREATE still created its record set"

    # The same 16001 characters that an UPSERT may not carry fit a CREATE, which counts them once.
    _submit(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": _txt(past_half, values[past_half])}])
    _submit(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": _txt(at_full, values[at_full])}])

    listed = _sets(r53, zone_id)
    for name in (at_half, past_half, at_full):
        assert (name, "TXT") in listed, f"record set {name!r} is missing from the zone"
        stored = sorted(r["Value"] for r in listed[(name, "TXT")]["ResourceRecords"])
        assert stored == sorted(values[name]), (
            f"{name!r} holds {len(stored)} values totalling {sum(map(len, stored))} characters, "
            f"expected {len(values[name])} totalling {sum(map(len, values[name]))}")
    assert (past_full, "TXT") not in listed, "a record set refused at 32001 characters appeared later"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
