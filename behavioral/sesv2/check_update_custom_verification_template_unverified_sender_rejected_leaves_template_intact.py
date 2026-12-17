"""update-custom-verification-template-unverified-sender-rejected-leaves-template-intact."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-custom-verification-template-unverified-sender-rejected-leaves-template-intact"
GROUP = "custom-verification"
SERVICES = ["sesv2"]

_BASELINE = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_KEYS = (
    "FromEmailAddress",
    "TemplateSubject",
    "TemplateContent",
    "SuccessRedirectionURL",
    "FailureRedirectionURL",
)


def _sending_domain(route53, sesv2) -> str:
    """Domain of the baseline-tagged public zone; SES must report it verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for hz in page["HostedZones"]:
            if hz["Config"].get("PrivateZone"):
                continue
            tag_set = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=hz["Id"].split("/")[-1]
            )["ResourceTagSet"]["Tags"]
            if _BASELINE not in tag_set:
                continue
            name = hz["Name"].rstrip(".")
            status = sesv2.get_email_identity(EmailIdentity=name)["VerificationStatus"]
            assert status == "SUCCESS", f"baseline domain identity reads {status!r}"
            return name
    raise AssertionError("no public hosted zone carries the DNS baseline tag")


def _undo(fn, missing: str):
    """Teardown running ``fn``; only ``missing`` (already gone) is swallowed."""

    def _call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return _call


def _refused(fn):
    """(code, message) of the refusal ``fn`` raises; success fails loudly."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to be refused, it was accepted: {out!r}")


def _settle(read, want, label: str, budget_s: float = 30.0):
    stop = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: expected {want!r}, last read {got!r}")
        time.sleep(1.5)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """An update to an existing custom verification template whose FromEmailAddress is not
    verified is refused with NotFoundException and changes none of the template's attributes;
    the same update from a verified address then replaces them.
    """
    sesv2 = ctx.client("sesv2")
    domain = _sending_domain(ctx.client("route53"), sesv2)
    tname = ctx.unique_name("sim2real-cvt-rej-")

    original = {
        "FromEmailAddress": f"confirm@{domain}",
        "TemplateSubject": "Please confirm this mailbox",
        "TemplateContent": "<html><body><p>Original wording.</p></body></html>",
        "SuccessRedirectionURL": "https://example.com/cvt/done",
        "FailureRedirectionURL": "https://example.com/cvt/oops",
    }
    sesv2.create_custom_verification_email_template(
        TemplateName=tname, Tags=[{"Key": "sim2real", "Value": CHECK}], **original
    )
    ctx.on_cleanup(_undo(
        lambda n=tname: sesv2.delete_custom_verification_email_template(TemplateName=n),
        "NotFoundException",
    ))

    def current():
        got = sesv2.get_custom_verification_email_template(TemplateName=tname)
        return {k: got.get(k) for k in _KEYS}

    _settle(current, original, "template as created")

    revised = {
        "TemplateSubject": "Confirm this mailbox, revised",
        "TemplateContent": "<html><body><p>Revised wording.</p></body></html>",
        "SuccessRedirectionURL": "https://example.net/cvt/done",
        "FailureRedirectionURL": "https://example.net/cvt/oops",
    }
    stranger = f"{ctx.unique_name('sim2real-cvt-')}@example.com"
    got = _refused(lambda: sesv2.update_custom_verification_email_template(
        TemplateName=tname, FromEmailAddress=stranger, **revised
    ))
    assert got == ("NotFoundException", f"The from email address <{stranger}> is not verified"), (
        f"an unverified FromEmailAddress must be refused; got {got!r}"
    )

    untouched = current()
    assert untouched == original, (
        f"the refused update changed the stored template: {untouched!r}, expected {original!r}"
    )

    verified_from = f"confirm-revised@{domain}"
    sesv2.update_custom_verification_email_template(
        TemplateName=tname, FromEmailAddress=verified_from, **revised
    )
    _settle(current, {"FromEmailAddress": verified_from, **revised},
            "template after the same update from a verified address")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
