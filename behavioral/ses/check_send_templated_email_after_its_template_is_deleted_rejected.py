"""send-templated-email-after-its-template-is-deleted-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-templated-email-after-its-template-is-deleted-rejected"
GROUP = "sending"
SERVICES = ["ses"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"
# SES MessageId: 16 hex digits, a lowercase UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}")


def _verified_domain(route53, ses):
    """Apex of the public zone carrying the baseline tag; SES must report it verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_TAG in found["ResourceTagSet"]["Tags"]:
                apex = zone["Name"].rstrip(".")
                attrs = ses.get_identity_verification_attributes(Identities=[apex])
                status = attrs["VerificationAttributes"].get(apex, {}).get("VerificationStatus")
                assert status == "Success", f"sending domain {apex!r} reads {status!r}, not Success"
                return apex
    raise AssertionError("no public hosted zone carries the DNS baseline tag; no domain to send from")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an acceptance fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {result!r}")


def _message_id(resp):
    """The MessageId of an accepted send, asserted to have the SES MessageId form."""
    mid = resp.get("MessageId")
    assert isinstance(mid, str) and _MESSAGE_ID.fullmatch(mid), f"an accepted send returned MessageId {mid!r}"
    return mid


def _template(name, marker):
    return {
        "TemplateName": name,
        "SubjectPart": "Order {{order}} " + marker,
        "TextPart": "Your order {{order}} has shipped.",
        "HtmlPart": "<p>Your order {{order}} has shipped.</p>",
    }


def _template_gone(ses, name):
    """Poll GetTemplate until it answers TemplateDoesNotExist; raise if it never does."""
    deadline = time.monotonic() + 60
    while True:
        try:
            ses.get_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "TemplateDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"template {name!r} is still readable 60 s after DeleteTemplate")
        time.sleep(2)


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
    """Once DeleteTemplate removes a template, SendTemplatedEmail naming it is refused with
    TemplateDoesNotExist while a sibling template still sends; deleting it again is a no-op,
    and a template re-created under the same name sends again.
    """
    ses = ctx.client("ses")
    domain = _verified_domain(ctx.client("route53"), ses)
    source = f"{ctx.unique_name('sim2real-tplsend-')}@{domain}"
    doomed = ctx.unique_name("sim2real-tpl-doomed-")
    kept = ctx.unique_name("sim2real-tpl-kept-")

    for name in (doomed, kept):
        ses.create_template(Template=_template(name, "v1"))
        ctx.on_cleanup(lambda n=name: ses.delete_template(TemplateName=n))

    def send(template):
        return ses.send_templated_email(
            Source=source,
            Destination={"ToAddresses": [_RECIPIENT]},
            Template=template,
            TemplateData='{"order": "A-100"}',
        )

    first = _message_id(send(doomed))

    ses.delete_template(TemplateName=doomed)
    _template_gone(ses, doomed)

    got = _refusal(lambda: send(doomed))
    assert got == ("TemplateDoesNotExist", f"Template {doomed} does not exist."), (
        f"a send naming the deleted template got {got!r}"
    )

    sibling = _message_id(send(kept))
    assert sibling != first, f"two accepted sends share MessageId {sibling!r}"

    again = ses.delete_template(TemplateName=doomed)
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a repeat DeleteTemplate answered {again['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    listed = {t["Name"] for p in ses.get_paginator("list_templates").paginate() for t in p["TemplatesMetadata"]}
    assert kept in listed and doomed not in listed, (
        f"ListTemplates should hold the kept template only: kept listed={kept in listed!r}, "
        f"deleted listed={doomed in listed!r}"
    )

    ses.create_template(Template=_template(doomed, "v2"))
    reborn = ses.get_template(TemplateName=doomed)["Template"]["SubjectPart"]
    assert reborn == "Order {{order}} v2", f"the re-created template reads Subject {reborn!r}"
    resent = _message_id(send(doomed))
    assert resent not in (first, sibling), f"the re-created template's send reused MessageId {resent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
