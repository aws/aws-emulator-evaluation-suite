"""hosted-zone-association-on-a-global-resolver-arn-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-zone-association-on-a-global-resolver-arn-rejected"
GROUP = "validation"
SERVICES = ["route53globalresolver"]


def _refusal(call):
    """(HTTP status, code, message) of the refused ``call``; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Hosted zone associations are keyed by a DNS view ARN: a global resolver ARN is refused by
    its resource type, while a DNS view ARN with the same id goes on to the view and zone lookups.
    """
    client = ctx.client(
        "route53globalresolver",
        region="us-east-2",
        endpoint_url=ctx.service_url("https://route53globalresolver.us-east-2.api.aws"),
        config=Config(retries={"max_attempts": 4, "mode": "standard"}),
    )
    resource_id = ctx.unique_name("sim2real-view-")
    view_arn = f"arn:aws:route53globalresolver::{ctx.account}:dns-view/{resource_id}"
    resolver_arn = f"arn:aws:route53globalresolver::{ctx.account}:global-resolver/{resource_id}"
    zone_id = f"Z0{resource_id[-12:].upper()}DEADBE"
    name = ctx.unique_name("sim2real-hza-")

    # A DNS view ARN passes the type check and reaches the lookups behind it.
    got = _refusal(lambda: client.list_hosted_zone_associations(resourceArn=view_arn))
    assert got == (
        404, "ResourceNotFoundException", f"[GR-ERR00309] No DnsView found with the ID: {resource_id}"
    ), f"listing by a DNS view ARN must reach the view lookup, got {got!r}"
    got = _refusal(lambda: client.associate_hosted_zone(
        hostedZoneId=zone_id, resourceArn=view_arn, name=name))
    assert got == (
        404, "ResourceNotFoundException", f"[GR-ERR03600] Hosted zone not found: {zone_id}"
    ), f"associating with a DNS view ARN must reach the hosted zone lookup, got {got!r}"

    # The same id under the global-resolver resource type is refused before any lookup.
    got = _refusal(lambda: client.list_hosted_zone_associations(resourceArn=resolver_arn))
    assert got == (400, "ValidationException", "[GR-ERR03000] Resource type must be dns-view"), (
        f"listing by a global resolver ARN must be refused by resource type, got {got!r}"
    )
    got = _refusal(lambda: client.associate_hosted_zone(
        hostedZoneId=zone_id, resourceArn=resolver_arn, name=name))
    assert got == (
        400, "ValidationException",
        "[GR-ERR03001] Unable to process request. Please verify the resource ARN and your "
        "permissions.",
    ), f"associating with a global resolver ARN must be refused, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
