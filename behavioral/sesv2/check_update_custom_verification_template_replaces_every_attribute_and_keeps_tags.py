"""update-custom-verification-template-replaces-every-attribute-and-keeps-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-custom-verification-template-replaces-every-attribute-and-keeps-tags"
GROUP = "custom-verification"
SERVICES = ["sesv2"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_FIELDS = (
    "FromEmailAddress",
    "TemplateSubject",
    "TemplateContent",
    "SuccessRedirectionURL",
    "FailureRedirectionURL",
)


def _baseline_apex(route53, sesv2) -> str:
    """The SES-verified apex of the public zone tagged as the DNS baseline."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            listed = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone["Id"].split("/")[-1]
            )["ResourceTagSet"]["Tags"]
            if _ZONE_TAG in listed:
                apex = zone["Name"].rstrip(".")
                ident = sesv2.get_email_identity(EmailIdentity=apex)
                assert ident["VerificationStatus"] == "SUCCESS", (
                    f"baseline domain identity reads {ident['VerificationStatus']!r}, not SUCCESS"
                )
                return apex
    raise AssertionError("no public hosted zone carries the DNS baseline tag")


def _gone_ok(undo, code: str):
    """A teardown that tolerates only ``code`` (already deleted) and raises on anything else."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return _go


def _listed(sesv2, name: str):
    """The ListCustomVerificationEmailTemplates entry for ``name``, or None."""
    token = None
    while True:
        page = sesv2.list_custom_verification_email_templates(
            **({"NextToken": token} if token else {})
        )
        for entry in page.get("CustomVerificationEmailTemplates", []):
            if entry["TemplateName"] == name:
                return entry
        token = page.get("NextToken")
        if not token:
            return None


def _converge(read, want, what: str, budget_s: float = 30.0):
    stop = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1.5)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """UpdateCustomVerificationEmailTemplate replaces all five stored attributes of an existing
    template, as both Get and List then show, while tags set at creation stay attached.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/creating-identities.html
    """
    sesv2 = ctx.client("sesv2")
    apex = _baseline_apex(ctx.client("route53"), sesv2)
    name = ctx.unique_name("sim2real-cvt-upd-")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    first = {
        "FromEmailAddress": f"verify-first@{apex}",
        "TemplateSubject": "Confirm your address (first edition)",
        "TemplateContent": "<html><body><p>First edition: confirm below.</p></body></html>",
        "SuccessRedirectionURL": "https://example.com/first/ok",
        "FailureRedirectionURL": "https://example.com/first/no",
    }
    second = {
        "FromEmailAddress": f"verify-second@{apex}",
        "TemplateSubject": "Confirm your address (second edition)",
        "TemplateContent": "<html><body><h1>Second edition</h1><p>Confirm.</p></body></html>",
        "SuccessRedirectionURL": "https://example.org/second/ok",
        "FailureRedirectionURL": "https://example.org/second/no",
    }

    sesv2.create_custom_verification_email_template(TemplateName=name, Tags=marker, **first)
    ctx.on_cleanup(_gone_ok(
        lambda n=name: sesv2.delete_custom_verification_email_template(TemplateName=n),
        "NotFoundException",
    ))

    def stored():
        got = sesv2.get_custom_verification_email_template(TemplateName=name)
        return {f: got.get(f) for f in _FIELDS}

    _converge(stored, first, "template as created")

    sesv2.update_custom_verification_email_template(TemplateName=name, **second)

    _converge(stored, second, "every attribute after the update")
    full = sesv2.get_custom_verification_email_template(TemplateName=name)
    assert full["TemplateName"] == name, f"Get answered for {full['TemplateName']!r}"
    assert {(t["Key"], t["Value"]) for t in full.get("Tags", [])} == {("sim2real", CHECK)}, (
        f"an update that carries no tags must keep the creation tags; Get shows {full.get('Tags')!r}"
    )

    want_listed = {
        "TemplateName": name,
        "FromEmailAddress": second["FromEmailAddress"],
        "TemplateSubject": second["TemplateSubject"],
        "SuccessRedirectionURL": second["SuccessRedirectionURL"],
        "FailureRedirectionURL": second["FailureRedirectionURL"],
    }
    _converge(
        lambda: {k: (_listed(sesv2, name) or {}).get(k) for k in want_listed},
        want_listed,
        "the List entry after the update",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
