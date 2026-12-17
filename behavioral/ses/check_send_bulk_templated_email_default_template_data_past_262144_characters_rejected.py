"""send-bulk-templated-email-default-template-data-past-262144-characters-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-templated-email-default-template-data-past-262144-characters-rejected"
GROUP = "send-validation"
SERVICES = ["ses"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_LIMIT = 262144
_RECIPIENT = "success@simulator.amazonses.com"
#: An SES message id: 16 hex digits, a lowercase UUID, then a six-digit sequence.
_MESSAGE_ID = re.compile(
    r"[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9]{6}"
)


def _sending_domain(ctx, route53, ses) -> str:
    """Apex of the account's tagged public zone, which SES must report verified here."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_TAG in found["ResourceTagSet"]["Tags"]:
                domain = zone["Name"].rstrip(".")
                attrs = ses.get_identity_verification_attributes(Identities=[domain])
                status = attrs["VerificationAttributes"].get(domain, {}).get("VerificationStatus")
                assert status == "Success", (
                    f"the sending domain must be verified in {ctx.region}; SES reports {status!r}"
                )
                return domain
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag; the check needs a delegated "
        "public zone with that tag whose apex SES has verified"
    )


def _template_data(length: int) -> str:
    """A JSON object of exactly ``length`` characters whose ``k`` value the template renders."""
    head = '{"k":"bound","pad":"'
    tail = '"}'
    data = head + "x" * (length - len(head) - len(tail)) + tail
    assert len(data) == length and json.loads(data)["k"] == "bound", "template data built wrong"
    return data


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the send to be refused, but it was accepted: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
    """A bulk send accepts DefaultTemplateData of exactly 262144 characters and refuses 262145."""
    ses = ctx.client("ses")
    route53 = ctx.client("route53")
    domain = _sending_domain(ctx, route53, ses)
    source = f"bulk-bound@{domain}"

    template = ctx.unique_name("sim2real-behav-ses-bulkdata-")
    ses.create_template(
        Template={
            "TemplateName": template,
            "SubjectPart": "Data bound {{k}}",
            "TextPart": "The rendered value is {{k}}.",
        }
    )
    ctx.on_cleanup(
        _teardown(lambda name=template: ses.delete_template(TemplateName=name), "TemplateDoesNotExist")
    )

    def send(length: int):
        return ses.send_bulk_templated_email(
            Source=source,
            Template=template,
            DefaultTemplateData=_template_data(length),
            Destinations=[{"Destination": {"ToAddresses": [_RECIPIENT]}}],
        )

    accepted = send(_LIMIT)
    statuses = accepted["Status"]
    assert len(statuses) == 1, f"one destination should give one status, got {statuses!r}"
    assert statuses[0].get("Status") == "Success", (
        f"data of exactly {_LIMIT} characters should be sent, the destination got {statuses[0]!r}"
    )
    message_id = statuses[0].get("MessageId")
    assert isinstance(message_id, str) and _MESSAGE_ID.fullmatch(message_id), (
        "an accepted destination carries an SES message id (16 hex digits, a UUID, six digits), "
        f"got a {type(message_id).__name__} of length {len(message_id or '')}"
    )

    got = _refusal(lambda: send(_LIMIT + 1))
    assert got == (
        "ValidationError",
        "1 validation error detected: Value at 'defaultTemplateData' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}",
    ), f"data of {_LIMIT + 1} characters should be refused at its length bound, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
