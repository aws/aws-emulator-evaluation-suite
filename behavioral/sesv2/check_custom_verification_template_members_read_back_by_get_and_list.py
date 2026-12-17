"""custom-verification-template-members-read-back-by-get-and-list."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-verification-template-members-read-back-by-get-and-list"
GROUP = "custom-verification"
SERVICES = ["sesv2"]

_ZONE_MARK = "sim2real-infra-dns-baseline"


def _verified_sending_domain(route53, sesv2) -> str:
    """Apex of a public zone carrying the DNS baseline mark that SES reports verified for sending."""
    candidates = []
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            marks = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if any(t["Key"] == _ZONE_MARK for t in marks["ResourceTagSet"]["Tags"]):
                candidates.append(zone["Name"].rstrip("."))
    for apex in sorted(candidates):
        if sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
            return apex
    raise AssertionError(
        f"account precondition missing: this check needs a verified DNS baseline domain, but no "
        f"public hosted zone marked {_ZONE_MARK!r} has an SES-verified domain "
        f"(marked zones: {sorted(candidates)!r}); this is account setup, not SES behavior"
    )


def _drop_template(sesv2, name: str):
    def undo() -> None:
        try:
            sesv2.delete_custom_verification_email_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _listed_template(sesv2, name: str):
    """The ListCustomVerificationEmailTemplates entry named ``name``, following every page."""
    token = None
    while True:
        kwargs = {"PageSize": 50}
        if token:
            kwargs["NextToken"] = token
        page = sesv2.list_custom_verification_email_templates(**kwargs)
        for entry in page.get("CustomVerificationEmailTemplates", []):
            if entry["TemplateName"] == name:
                return entry
        token = page.get("NextToken")
        if not token:
            return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:dns-baseline")
def run(ctx) -> None:
    """Every member CreateCustomVerificationEmailTemplate sets, tags included, reads back unchanged
    from GetCustomVerificationEmailTemplate, and the listing carries the same sender, subject and URLs.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/creating-identities.html
    """
    sesv2 = ctx.client("sesv2")
    domain = _verified_sending_domain(ctx.client("route53"), sesv2)

    name = ctx.unique_name("sim2real-cvt-")
    sender = f"{name.lower()}@{domain}"
    subject = f"Confirm the address for {name}"
    content = (
        "<html><body><h1>Confirm your address</h1>"
        f"<p>Reference <b>{name}</b>: choose the link below to finish.</p></body></html>"
    )
    success_url = f"https://example.com/verified/{name}"
    failure_url = f"https://example.com/not-verified/{name}"
    sent_tags = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "purpose", "Value": "address-confirmation"},
        {"Key": "empty-value", "Value": ""},
    ]

    sesv2.create_custom_verification_email_template(
        TemplateName=name,
        FromEmailAddress=sender,
        TemplateSubject=subject,
        TemplateContent=content,
        SuccessRedirectionURL=success_url,
        FailureRedirectionURL=failure_url,
        Tags=sent_tags,
    )
    ctx.on_cleanup(_drop_template(sesv2, name))

    got = sesv2.get_custom_verification_email_template(TemplateName=name)
    expected = {
        "TemplateName": name,
        "FromEmailAddress": sender,
        "TemplateSubject": subject,
        "TemplateContent": content,
        "SuccessRedirectionURL": success_url,
        "FailureRedirectionURL": failure_url,
    }
    for member, value in expected.items():
        assert got.get(member) == value, (
            f"GetCustomVerificationEmailTemplate {member} = {got.get(member)!r}, the create set {value!r}"
        )
    got_tags = sorted(got.get("Tags", []), key=lambda t: t["Key"])
    want_tags = sorted(sent_tags, key=lambda t: t["Key"])
    assert got_tags == want_tags, (
        f"GetCustomVerificationEmailTemplate Tags = {got_tags!r}, the create set {want_tags!r}"
    )

    listed = _listed_template(sesv2, name)
    assert listed is not None, f"ListCustomVerificationEmailTemplates does not list {name!r}"
    for member in ("FromEmailAddress", "TemplateSubject", "SuccessRedirectionURL", "FailureRedirectionURL"):
        assert listed.get(member) == expected[member], (
            f"ListCustomVerificationEmailTemplates {member} = {listed.get(member)!r}, "
            f"the create set {expected[member]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
