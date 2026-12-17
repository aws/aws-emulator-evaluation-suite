"""configuration-set-archiving-stores-each-sent-message-in-its-archive."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-set-archiving-stores-each-sent-message-in-its-archive"
GROUP = "archiving"
SERVICES = ["mailmanager", "sesv2"]

_BASELINE_TAG_KEY = "sim2real-infra-dns-baseline"
# How long a sent message may take to become searchable in the archive.
_ARCHIVED_WITHIN_S = 300.0
# Each poll starts a whole archive search, so the gap between searches backs off to this.
_MAX_SEARCH_GAP_S = 30.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sending_domain(route53, sesv2) -> str:
    """The apex of a public zone carrying the DNS-baseline tag that SES reports verified."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            keys = {
                t["Key"]
                for t in route53.list_tags_for_resource(
                    ResourceType="hostedzone", ResourceId=zone_id
                )["ResourceTagSet"]["Tags"]
            }
            if _BASELINE_TAG_KEY not in keys:
                continue
            apex = zone["Name"].rstrip(".")
            if sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]:
                return apex
    raise AssertionError(
        "no SES-verified public hosted zone carries the DNS-baseline tag, so there is no "
        "verified domain to send from"
    )


def _rows_with(mm, archive_id: str, token: str, since: datetime.datetime) -> list[dict]:
    """One completed archive search for messages whose subject contains ``token``."""
    search_id = mm.start_archive_search(
        ArchiveId=archive_id,
        FromTimestamp=since,
        ToTimestamp=since + datetime.timedelta(hours=1),
        MaxResults=20,
        Filters={"Include": [{"StringExpression": {
            "Evaluate": {"Attribute": "SUBJECT"},
            "Operator": "CONTAINS",
            "Values": [token],
        }}]},
    )["SearchId"]
    assert isinstance(search_id, str) and 1 <= len(search_id) <= 64, (
        f"expected a SearchId of 1-64 characters, got {search_id!r}"
    )
    deadline = time.monotonic() + 60.0
    while True:
        state = mm.get_archive_search(SearchId=search_id)["Status"]["State"]
        if state in ("COMPLETED", "FAILED", "CANCELLED"):
            break
        assert time.monotonic() < deadline, f"archive search still {state!r} after 60s"
        time.sleep(2.0)
    assert state == "COMPLETED", f"archive search ended {state!r}, expected 'COMPLETED'"
    return mm.get_archive_search_results(SearchId=search_id)["Rows"]


def _send(sesv2, sender: str, recipient: str, subject: str, text: str, config_set: str) -> None:
    message_id = sesv2.send_email(
        FromEmailAddress=sender,
        Destination={"ToAddresses": [recipient]},
        Content={"Simple": {
            "Subject": {"Data": subject},
            "Body": {"Text": {"Data": text}},
        }},
        ConfigurationSetName=config_set,
    )["MessageId"]
    assert isinstance(message_id, str) and message_id, (
        f"expected SendEmail to answer a non-empty MessageId, got {message_id!r}"
    )


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "plane:data",
    "dp:api",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A message sent through a configuration set whose ArchivingOptions name a Mail Manager
    archive is stored there, searchable by subject with its envelope, body and sending
    configuration set; one sent through a set without archiving never reaches the archive.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_PutConfigurationSetArchivingOptions.html
    """
    sesv2 = ctx.client("sesv2")
    mm = ctx.client("mailmanager")
    domain = _sending_domain(ctx.client("route53"), sesv2)

    archive_id = mm.create_archive(
        ArchiveName=ctx.unique_name("sim2real-xsvc-arc-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ArchiveId"]
    ctx.on_cleanup(_teardown(lambda: mm.delete_archive(ArchiveId=archive_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"a-\w{1,64}", archive_id), (
        f"expected an ArchiveId matching a-<1-64 word characters>, got {archive_id!r}"
    )
    archive_arn = mm.get_archive(ArchiveId=archive_id)["ArchiveArn"]
    assert re.fullmatch(
        rf"arn:aws(-[a-z-]+)?:ses:{re.escape(ctx.region)}:{ctx.account}:"
        rf"mailmanager-archive/{re.escape(archive_id)}",
        archive_arn,
    ), f"expected the archive's ARN in this Region and account, ending in its id; got {archive_arn!r}"

    archived_set = ctx.unique_name("sim2real-xsvc-arcset-")
    sesv2.create_configuration_set(
        ConfigurationSetName=archived_set,
        ArchivingOptions={"ArchiveArn": archive_arn},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=archived_set),
        "NotFoundException",
    ))
    plain_set = ctx.unique_name("sim2real-xsvc-plainset-")
    sesv2.create_configuration_set(
        ConfigurationSetName=plain_set,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=plain_set),
        "NotFoundException",
    ))

    stored = sesv2.get_configuration_set(ConfigurationSetName=archived_set)
    assert stored.get("ArchivingOptions") == {"ArchiveArn": archive_arn}, (
        f"expected ArchivingOptions naming the archive, got {stored.get('ArchivingOptions')!r}"
    )

    token = ctx.unique_name("arc").replace("-", "")
    sender = f"archiving@{domain}"
    recipient = "success@simulator.amazonses.com"
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    kept_subject = f"kept {token}"
    kept_text = f"archived body {token}"
    skipped_subject = f"skipped {token}"
    _send(sesv2, sender, recipient, skipped_subject, f"unarchived body {token}", plain_set)
    _send(sesv2, sender, recipient, kept_subject, kept_text, archived_set)

    left = ctx.time_left()
    budget = _ARCHIVED_WITHIN_S if left is None else max(5.0, min(_ARCHIVED_WITHIN_S, left - 120.0))
    start = time.monotonic()
    gap = 2.0
    while True:
        rows = _rows_with(mm, archive_id, token, since)
        if rows:
            break
        assert time.monotonic() - start < budget, (
            f"no message with {token!r} in its subject reached the archive within {budget}s"
        )
        time.sleep(gap)
        gap = min(gap * 2, _MAX_SEARCH_GAP_S)
    latency = time.monotonic() - start

    # Absence is graded by a freeze detector: every search over the window must find the kept
    # message alone. The unarchived message was sent first, by the same sender to the same
    # recipient, so a copy wrongly routed to the archive would enter the archive's pipeline no
    # later than the kept one; the kept message's latency bounds that pipeline's delay in this
    # run, and three times it (never under 10 s) of identical searches outlasts that delay.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    gap = 2.0
    while True:
        subjects = sorted(r.get("Subject") for r in rows)
        assert subjects == [kept_subject], (
            f"expected only {kept_subject!r} in the archive, found subjects {subjects!r}"
        )
        if time.monotonic() >= window_end:
            break
        time.sleep(gap)
        gap = min(gap * 2, _MAX_SEARCH_GAP_S)
        rows = _rows_with(mm, archive_id, token, since)

    row = rows[0]
    assert row.get("From") == sender, f"expected From {sender!r}, got {row.get('From')!r}"
    assert row.get("To") == recipient, f"expected To {recipient!r}, got {row.get('To')!r}"
    envelope_to = row.get("Envelope", {}).get("To")
    assert envelope_to == [recipient], f"expected envelope To [{recipient!r}], got {envelope_to!r}"

    archived_id = row.get("ArchivedMessageId")
    assert isinstance(archived_id, str) and archived_id, (
        f"expected the archived row to carry a non-empty ArchivedMessageId, got {archived_id!r}"
    )
    message = mm.get_archive_message(ArchivedMessageId=archived_id)
    metadata = message.get("Metadata", {})
    assert metadata.get("ConfigurationSet") == archived_set, (
        f"expected Metadata.ConfigurationSet {archived_set!r}, got {metadata.get('ConfigurationSet')!r}"
    )
    assert metadata.get("SendingMethod") == "SendEmail", (
        f"expected Metadata.SendingMethod 'SendEmail', got {metadata.get('SendingMethod')!r}"
    )
    partition = archive_arn.split(":")[1]
    set_arn = f"arn:{partition}:ses:{ctx.region}:{ctx.account}:configuration-set/{archived_set}"
    assert metadata.get("SourceArn") == set_arn, (
        f"expected Metadata.SourceArn {set_arn!r}, got {metadata.get('SourceArn')!r}"
    )

    body = mm.get_archive_message_content(ArchivedMessageId=archived_id)["Body"]
    assert body.get("Text", "").strip() == kept_text, (
        f"expected archived text body {kept_text!r}, got {body.get('Text')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
