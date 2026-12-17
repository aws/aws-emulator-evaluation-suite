"""failover-record-sent-at-api-version-2012-02-29-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failover-record-sent-at-api-version-2012-02-29-rejected"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

ZONE_ID = re.compile(r"^Z[A-Z0-9]{1,31}$")
CURRENT, EARLIER = "2013-04-01", "2012-02-29"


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
    """Every record set in the zone keyed by (name without the final dot, type, set identifier)."""
    out, kwargs = {}, {"HostedZoneId": zone_id}
    for _ in range(20):
        page = r53.list_resource_record_sets(**kwargs)
        for rrs in page["ResourceRecordSets"]:
            out[(rrs["Name"].rstrip("."), rrs["Type"], rrs.get("SetIdentifier"))] = rrs
        if not page.get("IsTruncated"):
            return out
        kwargs.update(StartRecordName=page["NextRecordName"], StartRecordType=page["NextRecordType"])
        if page.get("NextRecordIdentifier"):
            kwargs["StartRecordIdentifier"] = page["NextRecordIdentifier"]
    raise AssertionError("record listing did not end within 20 pages")


def _drop_zone(r53, zone_id):
    """Delete every record the check added, then the zone."""
    for (_, rtype, _), rrs in _sets(r53, zone_id).items():
        if rtype not in ("SOA", "NS"):
            _submit(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": rrs}])
    r53.delete_hosted_zone(Id=zone_id)


def _at_earlier(r53, sent, call):
    """Run ``call`` with its change batch sent at the earlier API version's path and XML namespace."""
    event = "before-sign.route53.ChangeResourceRecordSets"

    def rewrite(request, **_):
        request.url = request.url.replace(f"/{CURRENT}/", f"/{EARLIER}/", 1)
        body = request.data if isinstance(request.data, bytes) else request.data.encode()
        request.data = body.replace(f"/doc/{CURRENT}/".encode(), f"/doc/{EARLIER}/".encode())
        sent.append(request.data.decode())

    r53.meta.events.register(event, rewrite, unique_id=CHECK)
    try:
        return call()
    finally:
        r53.meta.events.unregister(event, unique_id=CHECK)


def _schema_refusal(body):
    """The earlier schema's refusal of the Failover element, at the 1-based column just past its start tag."""
    column = body.index("<Failover>") + len("<Failover>") + 1
    ns = f'"https://route53.amazonaws.com/doc/{EARLIER}/"'
    expected = ", ".join(f"{ns}:{e}" for e in ("Weight", "Region", "AliasTarget", "ResourceRecords"))
    return ("Invalid XML ; javax.xml.stream.XMLStreamException: org.xml.sax.SAXParseException; "
            f"lineNumber: 1; columnNumber: {column}; cvc-complex-type.2.4.a: Invalid content was "
            f"found starting with element 'Failover'. One of '{{{expected}}}' is expected.")


def _batch(rrs):
    return {"Changes": [{"Action": "CREATE", "ResourceRecordSet": rrs}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change batch sent at API version 2012-02-29 cannot create a failover record, which the
    current version accepts; a plain record sent at that earlier version is still applied.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-r53ver-").lower().replace("_", "-") + ".example.test"
    made = r53.create_hosted_zone(Name=apex, CallerReference=ctx.unique_name("sim2real-r53ver-ref-"))
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_guarded(lambda: _drop_zone(r53, zone_id), "NoSuchHostedZone"))
    assert ZONE_ID.match(zone_id), f"zone id has an unexpected shape ({len(zone_id)} chars)"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    sent = []

    plain = {"Name": f"plain.{apex}", "Type": "A", "TTL": 60,
             "ResourceRecords": [{"Value": "192.0.2.20"}]}
    failover = {"Name": f"svc.{apex}", "Type": "A", "TTL": 60, "SetIdentifier": "standby",
                "Failover": "SECONDARY", "ResourceRecords": [{"Value": "192.0.2.21"}]}

    _at_earlier(r53, sent, lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_batch(plain)))
    assert len(sent) == 1 and f"/doc/{EARLIER}/" in sent[0], "the plain batch was not sent at the earlier version"

    got = _at_earlier(r53, sent, lambda: _refused(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_batch(failover))))
    want = ("InvalidInput", _schema_refusal(sent[-1]))
    assert got == want, f"failover record at {EARLIER}: {got!r}, expected {want!r}"
    listed = _sets(r53, zone_id)
    assert (f"svc.{apex}", "A", "standby") not in listed, "the refused failover record was created"

    _submit(r53, zone_id, _batch(failover)["Changes"])

    listed = _sets(r53, zone_id)
    key = (f"plain.{apex}", "A", None)
    assert key in listed, f"the record sent at {EARLIER} is missing; zone lists {sorted(listed)!r}"
    assert [r["Value"] for r in listed[key]["ResourceRecords"]] == ["192.0.2.20"], listed[key]
    key = (f"svc.{apex}", "A", "standby")
    assert key in listed, f"the failover record sent at {CURRENT} is missing; zone lists {sorted(listed)!r}"
    assert listed[key].get("Failover") == "SECONDARY", f"failover record read back as {listed[key]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
