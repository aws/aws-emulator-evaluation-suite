"""rrset-protection-request-over-one-hundred-entries-rejected."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protection-request-over-one-hundred-entries-rejected"
GROUP = "record-protection"
SERVICES = ["route53"]

ZONE_ID = re.compile(r"^Z[A-Z0-9]{1,31}$")
CEILING = 100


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


def _protected(r53, zone_id):
    """Every (name, type) the zone protects, across all pages."""
    found, kwargs = set(), {"HostedZoneId": zone_id}
    for _ in range(10):
        page = r53.list_resource_record_set_protections(**kwargs)
        found |= {(p["RecordName"].rstrip("."), p["RecordType"])
                  for p in page["ResourceRecordSetProtections"]}
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("protection listing did not end within 10 pages")


def _drop_zone(r53, zone_id):
    """Remove whatever protections remain, then the zone itself."""
    left = sorted(_protected(r53, zone_id))
    for start in range(0, len(left), CEILING):
        r53.delete_resource_record_set_protections(
            HostedZoneId=zone_id,
            Protections=[{"RecordName": n, "RecordType": t} for n, t in left[start:start + CEILING]])
    r53.delete_hosted_zone(Id=zone_id)


def _refused_empty(r53, op, call, zone_id):
    """(code, message, body) of ``call`` sent as ``op`` with an empty Protections list, as sent."""
    sent = []

    def keep(request, **_):
        body = request.data if isinstance(request.data, bytes) else request.data.encode()
        sent.append(body.decode())

    event = f"before-sign.route53.{op}"
    r53.meta.events.register(event, keep, unique_id=CHECK)
    try:
        code, message = _refused(lambda: call(HostedZoneId=zone_id, Protections=[]))
    finally:
        r53.meta.events.unregister(event, unique_id=CHECK)
    assert len(sent) == 1, f"{op} sent {len(sent)} requests"
    return code, message, sent[0]


def _incomplete_list(body, entry):
    """The schema refusal of a Protections element that holds no ``entry``, at the 1-based column
    where that element starts."""
    assert "<Protections />" in body, f"the request carried no empty Protections element: {body!r}"
    column = body.index("<Protections />") + 1
    ns = '"https://route53.amazonaws.com/doc/2013-04-01/"'
    return ("Invalid XML ; javax.xml.stream.XMLStreamException: org.xml.sax.SAXParseException; "
            f"lineNumber: 1; columnNumber: {column}; cvc-complex-type.2.4.b: The content "
            f"of element 'Protections' is not complete. One of '{{{ns}:{entry}}}' is expected.")


def _entries(names):
    return [{"RecordName": n, "RecordType": "TXT"} for n in names]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Create and Delete ResourceRecordSetProtections each take at least 1 and at most 100 entries:
    100 apply in full, while none or 101 are refused with InvalidInput and change no protection.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DNSLimitations.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-r53cap-").lower().replace("_", "-") + ".example.test"
    made = r53.create_hosted_zone(Name=apex, CallerReference=ctx.unique_name("sim2real-r53cap-ref-"))
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_guarded(lambda: _drop_zone(r53, zone_id), "NoSuchHostedZone"))
    assert ZONE_ID.match(zone_id), f"zone id has an unexpected shape ({len(zone_id)} chars)"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    names = [f"guard{i:03d}.{apex}" for i in range(CEILING + 1)]
    full, over = set((n, "TXT") for n in names[:CEILING]), _entries(names)
    too_many = f"A request may contain at most {CEILING} protections; {len(over)} were provided."

    raw = ctx.client("route53", config=Config(parameter_validation=False))
    code, message, body = _refused_empty(
        raw, "CreateResourceRecordSetProtections", raw.create_resource_record_set_protections, zone_id)
    want = _incomplete_list(body, "ResourceRecordSetProtectionConfig")
    assert (code, message) == ("InvalidInput", want), f"empty create: {code!r} {message!r}"
    assert _protected(r53, zone_id) == set(), "a refused empty create left protections behind"

    got = _refused(lambda: r53.create_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=over))
    assert got == ("InvalidInput", too_many), f"create with 101 entries: {got!r}"
    assert _protected(r53, zone_id) == set(), "a refused 101-entry create left protections behind"

    r53.create_resource_record_set_protections(HostedZoneId=zone_id, Protections=over[:CEILING])
    listed = _protected(r53, zone_id)
    assert listed == full, (
        f"after a 100-entry create the zone lists {len(listed)} protections, "
        f"missing {sorted(full - listed)[:3]!r}, extra {sorted(listed - full)[:3]!r}")

    got = _refused(lambda: r53.delete_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=over))
    assert got == ("InvalidInput", too_many), f"delete with 101 entries: {got!r}"
    assert _protected(r53, zone_id) == full, "a refused 101-entry delete changed the protections"

    code, message, body = _refused_empty(
        raw, "DeleteResourceRecordSetProtections", raw.delete_resource_record_set_protections, zone_id)
    want = _incomplete_list(body, "ResourceRecordSetProtectionKey")
    assert (code, message) == ("InvalidInput", want), f"empty delete: {code!r} {message!r}"
    after = _protected(r53, zone_id)
    assert after == full, f"a refused empty delete changed the protections to {len(after)} entries"

    r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=over[:CEILING])
    remaining = _protected(r53, zone_id)
    assert remaining == set(), f"a 100-entry delete left {len(remaining)} protections"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
