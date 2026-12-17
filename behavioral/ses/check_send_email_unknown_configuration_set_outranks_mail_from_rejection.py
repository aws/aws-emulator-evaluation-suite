"""send-email-unknown-configuration-set-outranks-mail-from-rejection."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-unknown-configuration-set-outranks-mail-from-rejection"
GROUP = "identity"
SERVICES = ["ses"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
# SES reads the new TXT record on its own schedule; a fresh subdomain usually verifies in minutes.
_VERIFY_WAIT_S = 900.0
_SIMULATOR = "success@simulator.amazonses.com"
# SES message ids: 16 hex digits, a lowercase UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(
    r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}"
)


def _baseline_zone(route53, ses):
    """The id and apex of the public zone carrying the DNS baseline tag, whose apex SES verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            tag_set = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_TAG not in tag_set["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            attrs = ses.get_identity_verification_attributes(Identities=[apex])
            status = attrs["VerificationAttributes"].get(apex, {}).get("VerificationStatus")
            assert status == "Success", (
                f"the tagged zone's apex is not a verified SES identity: status {status!r}"
            )
            return zone_id, apex
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so the account has no verified "
        "domain to send from"
    )


def _txt_change(action, name, token):
    return {"Changes": [{"Action": action, "ResourceRecordSet": {
        "Name": name, "Type": "TXT", "TTL": 60,
        "ResourceRecords": [{"Value": f'"{token}"'}]}}]}


def _delete_txt(route53, zone_id, name, token):
    try:
        route53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch=_txt_change("DELETE", name, token)
        )
    except ClientError as exc:
        # Route 53 answers InvalidChangeBatch when the record to delete is already gone.
        if exc.response["Error"]["Code"] != "InvalidChangeBatch":
            raise


def _wait_insync(route53, change_id, ctx):
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        status = route53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        assert time.monotonic() < deadline, f"record change still {status!r} after {cap:.0f}s"
        time.sleep(2)


def _wait_verified(ses, identity, ctx):
    left = ctx.time_left()
    cap = _VERIFY_WAIT_S if left is None else max(5.0, min(_VERIFY_WAIT_S, left - 90.0))
    deadline = time.monotonic() + cap
    delay = 2.0
    while True:
        attrs = ses.get_identity_verification_attributes(Identities=[identity])
        status = attrs["VerificationAttributes"].get(identity, {}).get("VerificationStatus")
        if status == "Success":
            return
        assert status == "Pending", f"subdomain identity verification reached {status!r}"
        assert time.monotonic() < deadline, (
            f"subdomain identity still {status!r} {cap:.0f}s after its TXT record was in sync"
        )
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _mail_from(ses, identity):
    attrs = ses.get_identity_mail_from_domain_attributes(Identities=[identity])
    return attrs["MailFromDomainAttributes"].get(identity, {})


def _until_refused(send):
    """The (Code, Message) of the first refusal of ``send``.

    A MAIL FROM change reaches the sending path eventually, so an acceptance is retried a few
    times with backoff; a send that is never refused raises, quoting the last answer.
    """
    result = None
    for attempt in range(5):
        try:
            result = send()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(min(2.0 * 2**attempt, 16.0))
    raise AssertionError(f"expected the send to be refused, but it kept succeeding: {result!r}")


def _until_accepted(send):
    """The answer of ``send`` once a lifted MAIL FROM refusal stops applying (bounded backoff)."""
    error = None
    for attempt in range(8):
        try:
            return send()
        except ClientError as exc:
            error = exc.response["Error"]
            if error["Code"] != "MailFromDomainNotVerifiedException":
                raise
        time.sleep(min(2.0 * 2**attempt, 16.0))
    raise AssertionError(f"the send was still refused after the MAIL FROM fix: {error!r}")


@tags(
    "axis:precedence",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """SendEmail naming an unknown configuration set from an identity whose MAIL FROM refusal also
    applies is refused with ConfigurationSetDoesNotExist; MailFromDomainNotVerifiedException loses
    and surfaces once the set exists, and fixing both lets the identical send through.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_SetIdentityMailFromDomain.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/mail-from.html
    """
    ses = ctx.client("ses")
    route53 = ctx.client("route53")
    zone_id, apex = _baseline_zone(route53, ses)

    subdomain = f"{ctx.unique_name('sim2real-behav-prec-').lower()}.{apex}"
    token = ses.verify_domain_identity(Domain=subdomain)["VerificationToken"]
    ctx.on_cleanup(lambda d=subdomain: ses.delete_identity(Identity=d))

    record = f"_amazonses.{subdomain}"
    change = route53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_txt_change("UPSERT", record, token)
    )
    ctx.on_cleanup(lambda: _delete_txt(route53, zone_id, record, token))
    _wait_insync(route53, change["ChangeInfo"]["Id"], ctx)
    _wait_verified(ses, subdomain, ctx)

    mail_from = f"bounce.{subdomain}"
    ses.set_identity_mail_from_domain(
        Identity=subdomain, MailFromDomain=mail_from, BehaviorOnMXFailure="RejectMessage"
    )
    attrs = _mail_from(ses, subdomain)
    assert attrs.get("BehaviorOnMXFailure") == "RejectMessage", f"settings read back {attrs!r}"

    config_set = ctx.unique_name("sim2real-behav-cs-")
    sender = f"orders@{subdomain}"

    def send():
        return ses.send_email(
            Source=sender,
            Destination={"ToAddresses": [_SIMULATOR]},
            Message={"Subject": {"Data": "precedence"}, "Body": {"Text": {"Data": "body"}}},
            ConfigurationSetName=config_set,
        )

    code, message = _until_refused(send)
    assert code == "ConfigurationSetDoesNotExist", (
        f"expected ConfigurationSetDoesNotExist to win, got {code!r}: {message!r}"
    )
    assert message == f"Configuration set <{config_set}> does not exist.", (
        f"unexpected refusal message {message!r}"
    )

    ses.create_configuration_set(ConfigurationSet={"Name": config_set})
    ctx.on_cleanup(lambda n=config_set: ses.delete_configuration_set(ConfigurationSetName=n))
    described = ses.describe_configuration_set(ConfigurationSetName=config_set)
    assert described["ConfigurationSet"]["Name"] == config_set, f"read back {described!r}"

    code, message = _until_refused(send)
    assert code == "MailFromDomainNotVerifiedException", (
        f"with the set in place the MAIL FROM refusal should remain, got {code!r}: {message!r}"
    )
    assert message == "DNS setup for MAIL FROM domain is invalid.", (
        f"unexpected refusal message {message!r}"
    )

    ses.set_identity_mail_from_domain(
        Identity=subdomain, MailFromDomain=mail_from, BehaviorOnMXFailure="UseDefaultValue"
    )
    attrs = _mail_from(ses, subdomain)
    assert attrs.get("BehaviorOnMXFailure") == "UseDefaultValue", f"settings read back {attrs!r}"

    accepted = _until_accepted(send)
    message_id = accepted.get("MessageId")
    assert isinstance(message_id, str) and _MESSAGE_ID.fullmatch(message_id), (
        f"the send with both inputs fixed returned a MessageId not in the SES form: {accepted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
