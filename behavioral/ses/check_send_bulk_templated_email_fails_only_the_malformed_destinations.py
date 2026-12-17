"""send-bulk-templated-email-fails-only-the-malformed-destinations."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "send-bulk-templated-email-fails-only-the-malformed-destinations"
GROUP = "sending"
SERVICES = ["ses"]

_BASELINE = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
# SES MessageId: 16 hex digits, a lowercase UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}")


def _baseline_apex(route53, ses):
    """Apex of the account's tagged public zone, which SES must already report as verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            listed = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone["Id"].rsplit("/", 1)[-1]
            )["ResourceTagSet"]["Tags"]
            if _BASELINE in listed:
                apex = zone["Name"].rstrip(".")
                got = ses.get_identity_verification_attributes(Identities=[apex])
                state = got["VerificationAttributes"].get(apex, {}).get("VerificationStatus")
                assert state == "Success", f"{apex!r} reads {state!r} in SES, expected Success"
                return apex
    raise AssertionError("the account has no public hosted zone carrying the DNS baseline tag")


def _delivered(slot, label):
    """Assert ``slot`` is an accepted destination and return its MessageId."""
    assert slot.get("Status") == "Success", f"{label} should be Success, got {slot!r}"
    mid = slot.get("MessageId")
    assert isinstance(mid, str) and _MESSAGE_ID.fullmatch(mid), f"{label} carries MessageId {mid!r}"
    assert "Error" not in slot, f"{label} is Success yet carries an Error: {slot!r}"
    return mid


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """SendBulkTemplatedEmail answers one Status per destination in request order: a malformed
    address or unparseable replacement data fails only its own slot with InvalidParameterValue
    while the valid destinations beside it are sent, each with its own MessageId.
    """
    ses = ctx.client("ses")
    source = f"{ctx.unique_name('sim2real-bulk-')}@{_baseline_apex(ctx.client('route53'), ses)}"
    template = ctx.unique_name("sim2real-bulk-tpl-")
    ses.create_template(Template={
        "TemplateName": template,
        "SubjectPart": "Ticket {{ticket}}",
        "TextPart": "Ticket {{ticket}} was updated.",
    })
    ctx.on_cleanup(lambda: ses.delete_template(TemplateName=template))

    control = ses.send_bulk_templated_email(
        Source=source,
        Template=template,
        DefaultTemplateData='{"ticket": "T-0"}',
        Destinations=[
            {"Destination": {"ToAddresses": ["success@simulator.amazonses.com"]},
             "ReplacementTemplateData": '{"ticket": "T-1"}'},
            {"Destination": {"ToAddresses": ["success@simulator.amazonses.com"]}},
        ],
    )["Status"]
    assert len(control) == 2, f"two valid destinations produced {len(control)} statuses: {control!r}"
    ids = {_delivered(slot, f"valid destination {i}") for i, slot in enumerate(control)}
    assert len(ids) == 2, f"two accepted destinations share a MessageId: {control!r}"

    mixed = ses.send_bulk_templated_email(
        Source=source,
        Template=template,
        DefaultTemplateData='{"ticket": "T-0"}',
        Destinations=[
            {"Destination": {"ToAddresses": ["jane.doe"]}},
            {"Destination": {"ToAddresses": ["success@simulator.amazonses.com"]},
             "ReplacementTemplateData": '{"ticket": "T-2"}'},
            {"Destination": {"ToAddresses": ["success@simulator.amazonses.com"]},
             "ReplacementTemplateData": "ticket=T-3"},
        ],
    )["Status"]
    assert len(mixed) == 3, f"three destinations produced {len(mixed)} statuses: {mixed!r}"
    assert mixed[0] == {"Status": "InvalidParameterValue", "Error": "Missing final '@domain'"}, (
        f"the destination without an @domain should fail alone, got {mixed[0]!r}"
    )
    kept = _delivered(mixed[1], "the valid middle destination")
    assert kept not in ids, f"the middle destination reused an earlier MessageId {kept!r}"
    assert mixed[2] == {"Status": "InvalidParameterValue", "Error": "The template data is invalid"}, (
        f"the destination with unparseable replacement data should fail alone, got {mixed[2]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
