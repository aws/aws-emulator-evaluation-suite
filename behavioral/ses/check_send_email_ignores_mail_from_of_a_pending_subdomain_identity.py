"""send-email-ignores-mail-from-of-a-pending-subdomain-identity."""
from __future__ import annotations

import base64
import binascii
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-ignores-mail-from-of-a-pending-subdomain-identity"
GROUP = "identity"
SERVICES = ["ses"]

_BASELINE = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SIMULATOR = "success@simulator.amazonses.com"
# A send's id: 16 hex digits, a lowercase UUID and a six-digit suffix.
_MESSAGE_ID = re.compile(
    r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}"
)
# Publishing the token lets SES verify the subdomain on its own schedule, usually in minutes.
_SUCCESS_WAIT_S = 900.0


def _verified_apex(route53, ses):
    """The id and apex of the public zone tagged as the DNS baseline, asserted verified in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            zone_tags = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone_id
            )["ResourceTagSet"]["Tags"]
            if _BASELINE in zone_tags:
                apex = zone["Name"].rstrip(".")
                status = _verification(ses, apex)
                assert status == "Success", f"the baseline apex reads {status!r}, not Success"
                return zone_id, apex
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so the account has no verified "
        "domain to send from"
    )


def _verification(ses, identity):
    attrs = ses.get_identity_verification_attributes(Identities=[identity])
    return attrs["VerificationAttributes"].get(identity, {}).get("VerificationStatus")


def _token_bytes(token):
    """The decoded length of a verification token, which SES issues as base64."""
    try:
        return len(base64.b64decode(token, validate=True))
    except (binascii.Error, TypeError, ValueError):
        return None


def _record_batch(action, name, token):
    record = {"Name": name, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": f'"{token}"'}]}
    return {"Changes": [{"Action": action, "ResourceRecordSet": record}]}


def _remove_record(route53, zone_id, name, token):
    try:
        route53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch=_record_batch("DELETE", name, token)
        )
    except ClientError as exc:
        # A record that is already absent is answered with InvalidChangeBatch.
        if exc.response["Error"]["Code"] != "InvalidChangeBatch":
            raise


def _bounded(ctx, ceiling, reserve):
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - reserve))


def _await_record(route53, change_id, ctx):
    limit = _bounded(ctx, 120.0, 60.0)
    stop = time.monotonic() + limit
    while (state := route53.get_change(Id=change_id)["ChangeInfo"]["Status"]) != "INSYNC":
        assert time.monotonic() < stop, f"the TXT change is {state!r} after {limit:.0f}s"
        time.sleep(2)


def _await_success(ses, identity, ctx):
    limit = _bounded(ctx, _SUCCESS_WAIT_S, 90.0)
    stop = time.monotonic() + limit
    pause = 2.0
    while (state := _verification(ses, identity)) != "Success":
        assert state == "Pending", f"the published subdomain identity moved to {state!r}"
        assert time.monotonic() < stop, f"the published subdomain is {state!r} after {limit:.0f}s"
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _first_refusal(send):
    """The (Code, Message) of the first refused ``send``; the send path sees a newly verified
    identity eventually, so an acceptance is retried a bounded number of times."""
    last = None
    for attempt in range(6):
        try:
            last = send()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(min(2.0 * 2**attempt, 20.0))
    raise AssertionError(f"the verified subdomain's send was never refused; last answer {last!r}")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A subdomain identity left Pending under a verified parent sends by inheritance, and its own
    RejectMessage MAIL FROM setting (no MX record) does not refuse SendEmail; once the subdomain
    itself is verified, the identical send is refused with MailFromDomainNotVerifiedException.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/creating-identities.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/mail-from.html
    """
    ses = ctx.client("ses")
    route53 = ctx.client("route53")
    zone_id, apex = _verified_apex(route53, ses)

    subdomain = f"{ctx.unique_name('sim2real-behav-pendmf-').lower()}.{apex}"
    token = ses.verify_domain_identity(Domain=subdomain)["VerificationToken"]
    ctx.on_cleanup(lambda d=subdomain: ses.delete_identity(Identity=d))
    assert isinstance(token, str) and _token_bytes(token) == 32, (
        f"VerifyDomainIdentity returned a token that is not base64 of 32 bytes: {token!r}"
    )

    # No TXT record is published yet, so the subdomain's own verification stays Pending.
    status = _verification(ses, subdomain)
    assert status == "Pending", f"the unpublished subdomain identity reads {status!r}"

    mail_from = f"bounce.{subdomain}"
    ses.set_identity_mail_from_domain(
        Identity=subdomain, MailFromDomain=mail_from, BehaviorOnMXFailure="RejectMessage"
    )
    attrs = ses.get_identity_mail_from_domain_attributes(Identities=[subdomain])
    stored = attrs["MailFromDomainAttributes"].get(subdomain, {})
    assert stored.get("MailFromDomain") == mail_from, f"MAIL FROM settings read back {stored!r}"
    assert stored.get("BehaviorOnMXFailure") == "RejectMessage", f"settings read back {stored!r}"
    assert stored.get("MailFromDomainStatus") != "Success", (
        f"a MAIL FROM domain with no MX record read back as verified: {stored!r}"
    )

    def send():
        return ses.send_email(
            Source=f"updates@{subdomain}",
            Destination={"ToAddresses": [_SIMULATOR]},
            Message={"Subject": {"Data": "inherited sending"}, "Body": {"Text": {"Data": "body"}}},
        )

    sent = send()
    message_id = sent.get("MessageId")
    assert isinstance(message_id, str) and _MESSAGE_ID.fullmatch(message_id), (
        f"SendEmail from the pending subdomain returned a MessageId not in the SES form: {sent!r}"
    )
    assert _verification(ses, subdomain) == "Pending", (
        "sending by inheritance must not mark the subdomain identity itself verified"
    )

    # Control: verifying the subdomain itself makes its RejectMessage setting refuse the same send.
    name = f"_amazonses.{subdomain}"
    change = route53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_record_batch("UPSERT", name, token)
    )
    ctx.on_cleanup(lambda: _remove_record(route53, zone_id, name, token))
    _await_record(route53, change["ChangeInfo"]["Id"], ctx)
    _await_success(ses, subdomain, ctx)

    refused = _first_refusal(send)
    expected = ("MailFromDomainNotVerifiedException", "DNS setup for MAIL FROM domain is invalid.")
    assert refused == expected, f"the verified subdomain's send was refused with {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
