"""custom-verification-template-from-pending-domain-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-verification-template-from-pending-domain-rejected"
GROUP = "custom-verification"
SERVICES = ["sesv2"]

_ZONE_TAG = "sim2real-infra-dns-baseline"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _verified_domain(route53, sesv2) -> str:
    """The apex of a public zone carrying the baseline tag that SES reports verified for sending."""
    apexes = []
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            keys = {
                t["Key"]
                for t in route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)[
                    "ResourceTagSet"
                ]["Tags"]
            }
            if _ZONE_TAG in keys:
                apexes.append(zone["Name"].rstrip("."))
    for apex in sorted(apexes):
        if sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
            return apex
    raise AssertionError(
        f"no SES-verified domain behind a public zone tagged {_ZONE_TAG}; zones seen: {apexes!r}"
    )


def _drop(undo, not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise

    return run_undo


def _template_names(sesv2) -> set[str]:
    """Every custom verification template name, following NextToken to the last page."""
    names: set[str] = set()
    kwargs: dict = {"PageSize": 50}
    while True:
        page = sesv2.list_custom_verification_email_templates(**kwargs)
        names.update(t["TemplateName"] for t in page["CustomVerificationEmailTemplates"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


def _template(sesv2, name: str, sender: str) -> dict:
    return sesv2.create_custom_verification_email_template(
        TemplateName=name,
        FromEmailAddress=sender,
        TemplateSubject="Confirm your address",
        TemplateContent="<html><body><p>Select the link to confirm this address.</p></body></html>",
        SuccessRedirectionURL="https://example.com/confirmed",
        FailureRedirectionURL="https://example.com/not-confirmed",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A custom verification template sends From an address only once its domain is verified:
    an address under a verified domain is accepted, one under a still-pending domain identity
    is refused with NotFoundException and leaves no template behind.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/creating-identities.html
    """
    sesv2 = ctx.client("sesv2")
    verified = _verified_domain(ctx.client("route53"), sesv2)

    pending = f"{ctx.unique_name('sim2real-cvt-').lower()}.example"
    sesv2.create_email_identity(EmailIdentity=pending, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _drop(lambda: sesv2.delete_email_identity(EmailIdentity=pending), "NotFoundException")
    )
    state = sesv2.get_email_identity(EmailIdentity=pending)
    assert state["VerifiedForSendingStatus"] is False, (
        f"the new identity {pending!r} has no DNS records yet reads verified: "
        f"{state['VerifiedForSendingStatus']!r}"
    )

    local = ctx.unique_name("sim2real-cvt-from-").lower()
    good_name = ctx.unique_name("sim2real-cvt-ok-")
    good_from = f"{local}@{verified}"
    _template(sesv2, good_name, good_from)
    ctx.on_cleanup(
        _drop(
            lambda: sesv2.delete_custom_verification_email_template(TemplateName=good_name),
            "NotFoundException",
        )
    )
    stored = sesv2.get_custom_verification_email_template(TemplateName=good_name)
    assert stored["FromEmailAddress"] == good_from, (
        f"the accepted template stores From {stored['FromEmailAddress']!r}, sent {good_from!r}"
    )

    bad_name = ctx.unique_name("sim2real-cvt-no-")
    bad_from = f"{local}@{pending}"
    refused = _refusal(lambda: _template(sesv2, bad_name, bad_from))
    ctx.on_cleanup(
        _drop(
            lambda: sesv2.delete_custom_verification_email_template(TemplateName=bad_name),
            "NotFoundException",
        )
    )
    assert refused == ("NotFoundException", f"The from email address <{bad_from}> is not verified"), (
        f"a From address under the pending domain {pending!r} answered {refused!r}"
    )

    absent = _refusal(lambda: sesv2.get_custom_verification_email_template(TemplateName=bad_name))
    assert absent == (
        "NotFoundException",
        f"Custom verification email template <{bad_name}> does not exist",
    ), (
        f"the refused template {bad_name!r} can still be read: {absent!r}"
    )
    names = _template_names(sesv2)
    for _ in range(15):  # the listing may show a new template a moment after the create
        if good_name in names:
            break
        time.sleep(2)
        names = _template_names(sesv2)
    assert good_name in names and bad_name not in names, (
        f"listing shows accepted={good_name in names!r} refused={bad_name in names!r}; "
        "expected only the accepted template"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
