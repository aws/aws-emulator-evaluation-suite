"""send-bulk-email-headers-naming-ses-set-fields-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-headers-naming-ses-set-fields-rejected"
GROUP = "bulk-sending"
SERVICES = ["sesv2"]

_BASELINE_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SIMULATOR = "success@simulator.amazonses.com"
# An SES message id: 16 hex digits, a UUID, then a six-digit suffix.
_MESSAGE_ID = re.compile(
    r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}"
)

# Header fields SES writes itself, which a caller may not supply as a custom header.
_SES_SET_FIELDS = (
    "BCC",
    "CC",
    "Content-Disposition",
    "Content-Type",
    "Date",
    "From",
    "Message-ID",
    "MIME-Version",
    "Reply-To",
    "Return-Path",
    "Subject",
    "To",
)


def _verified_sending_domain(route53, sesv2) -> str:
    """Apex of the public hosted zone carrying the DNS baseline tag, verified for sending in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            labels = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_ZONE_TAG not in labels["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            status = sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
            assert status is True, f"the DNS baseline domain is not verified for sending: {status!r}"
            return apex
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so there is no verified "
        "domain to send from"
    )


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; an accepted call fails the check with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the bulk send was accepted although it should be refused: {answer!r}")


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
    """SendBulkEmail refuses a template default header or a per-entry replacement header that names
    a field SES sets itself, in any letter case, with BadRequestException naming the first such
    header, while the identical request carrying a custom header name sends every entry.
    """
    sesv2 = ctx.client("sesv2")
    domain = _verified_sending_domain(ctx.client("route53"), sesv2)
    sender = f"{ctx.unique_name('sim2real-bulkhdr-')}@{domain}"

    def bulk(default_headers, entry_headers=None):
        entry = {"Destination": {"ToAddresses": [_SIMULATOR]}}
        if entry_headers is not None:
            entry["ReplacementHeaders"] = entry_headers
        return lambda: sesv2.send_bulk_email(
            FromEmailAddress=sender,
            DefaultContent={
                "Template": {
                    "TemplateContent": {"Subject": "Notice {{n}}", "Text": "item={{n}}"},
                    "TemplateData": '{"n": "7"}',
                    "Headers": default_headers,
                }
            },
            BulkEmailEntries=[entry],
        )

    for field in _SES_SET_FIELDS:
        got = _refusal(bulk([{"Name": field, "Value": "caller-value"}]))
        expected = ("BadRequestException", f"Header <{field}> is not supported")
        assert got == expected, f"a template default header {field!r} gave {got!r}, expected {expected!r}"

    lowered = _refusal(bulk([{"Name": "content-type", "Value": "text/plain"}]))
    assert lowered == ("BadRequestException", "Header <content-type> is not supported"), (
        f"a lower-case Content-Type default header gave {lowered!r}; the match ignores case"
    )

    first_named = _refusal(
        bulk([
            {"Name": "X-Notice-Batch", "Value": "ok"},
            {"Name": "Reply-To", "Value": "jane.doe@example.com"},
            {"Name": "Date", "Value": "Mon, 1 Jan 2024 00:00:00 +0000"},
        ])
    )
    assert first_named == ("BadRequestException", "Header <Reply-To> is not supported"), (
        f"with Reply-To listed before Date the refusal named {first_named!r}"
    )

    per_entry = _refusal(
        bulk([{"Name": "X-Notice-Batch", "Value": "ok"}], [{"Name": "To", "Value": "jane.doe@example.com"}])
    )
    assert per_entry == ("BadRequestException", "Header <To> is not supported"), (
        f"a per-entry replacement header To gave {per_entry!r}"
    )

    sent = bulk(
        [{"Name": "X-Notice-Batch", "Value": "ok"}], [{"Name": "X-Notice-Entry", "Value": "one"}]
    )()
    results = sent["BulkEmailEntryResults"]
    assert len(results) == 1, f"one entry was sent, but {len(results)} results came back: {results!r}"
    assert results[0]["Status"] == "SUCCESS", f"the custom-header bulk send entry reported {results[0]!r}"
    message_id = results[0].get("MessageId")
    assert isinstance(message_id, str) and _MESSAGE_ID.fullmatch(message_id), (
        f"a SUCCESS entry must carry an SES message id, got a {type(message_id).__name__} "
        f"of length {len(message_id or '')}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
