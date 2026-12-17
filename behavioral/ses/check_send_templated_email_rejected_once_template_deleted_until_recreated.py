"""send-templated-email-rejected-once-template-deleted-until-recreated."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-templated-email-rejected-once-template-deleted-until-recreated"
GROUP = "sending"
SERVICES = ["ses"]

_BASELINE_KEY = "sim2real-infra-dns-baseline"
_RECIPIENT = "success@simulator.amazonses.com"


def _verified_baseline(route53, ses):
    """The domain of the tagged public baseline zone, which SES must report as verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            tag_set = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone["Id"].rsplit("/", 1)[-1]
            )["ResourceTagSet"]["Tags"]
            if not any(t["Key"] == _BASELINE_KEY for t in tag_set):
                continue
            name = zone["Name"].rstrip(".")
            attrs = ses.get_identity_verification_attributes(Identities=[name])["VerificationAttributes"]
            status = attrs.get(name, {}).get("VerificationStatus")
            assert status == "Success", f"the baseline domain {name!r} reads {status!r}, not Success"
            return name
    raise AssertionError(
        "the account has no public zone tagged for the DNS baseline, so nothing verified to send from"
    )


def _error(fn):
    """(code, message) ``fn`` is refused with; raises naming the response when it succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _create(ses, name):
    ses.create_template(
        Template={
            "TemplateName": name,
            "SubjectPart": "Ticket {{ticket}} update",
            "TextPart": "Ticket {{ticket}} changed state.",
        }
    )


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
    """SendTemplatedEmail from a verified domain returns a MessageId while its template exists,
    is refused with TemplateDoesNotExist once it is deleted, and is accepted again after re-creation.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_SendTemplatedEmail.html
    """
    ses = ctx.client("ses")
    domain = _verified_baseline(ctx.client("route53"), ses)
    template = ctx.unique_name("sim2real-stt-")
    source = f"{ctx.unique_name('sim2real-stt-').lower()}@{domain}"

    def delete_template(n=template):
        try:
            ses.delete_template(TemplateName=n)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateDoesNotExist":
                raise

    def send():
        return ses.send_templated_email(
            Source=source,
            Destination={"ToAddresses": [_RECIPIENT]},
            Template=template,
            TemplateData='{"ticket": "T-42"}',
        )

    _create(ses, template)
    ctx.on_cleanup(delete_template)

    first = send()["MessageId"]
    assert isinstance(first, str) and first, f"the send with a live template returned {first!r}"

    ses.delete_template(TemplateName=template)
    missing = f"Template {template} does not exist."
    gone = _error(lambda: ses.get_template(TemplateName=template))
    assert gone == ("TemplateDoesNotExist", missing), f"GetTemplate after delete gave {gone!r}"

    refused = _error(send)
    assert refused == ("TemplateDoesNotExist", missing), (
        f"a send naming the deleted template gave {refused!r}"
    )

    _create(ses, template)
    second = send()["MessageId"]
    assert isinstance(second, str) and second, f"the send after re-creation returned {second!r}"
    assert second != first, f"the two accepted sends share the MessageId {first!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
