"""list-acme-domain-validations-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-acme-domain-validations-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["acm"]

_PAYLOAD = b"page-two-of-a-listing-never-served"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` meets; a success raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until_not_conflicting(call) -> None:
    """Run ``call``, backing off while ACM answers ConflictException for a resource in flux."""
    pause = 1.0
    for _ in range(9):
        try:
            call()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    call()


def _wait_active(ctx, acm, arn: str) -> None:
    """Read the endpoint until ACTIVE; a FAILED endpoint ends the wait loudly."""
    left = ctx.time_left()
    stop = time.monotonic() + (min(left - 60, 300) if left else 300)
    while True:
        endpoint = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]
        if endpoint["Status"] == "ACTIVE":
            return
        if endpoint["Status"] == "FAILED":
            raise AssertionError(f"endpoint went FAILED: {endpoint.get('FailureReason')!r}")
        if time.monotonic() > stop:
            raise AssertionError(f"endpoint still {endpoint['Status']!r}, never ACTIVE")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAcmeDomainValidations refuses a NextToken it never issued with ValidationException,
    while the token its own first page issued continues to the remaining validation.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_ListAcmeDomainValidations.html
    """
    acm = ctx.client("acm")
    endpoint = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-dvtokn-")}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(
        lambda: _until_not_conflicting(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=endpoint)),
        "ResourceNotFoundException",
    ))
    _wait_active(ctx, acm, endpoint)

    zone = ctx.unique_name("sim2real-dvtokn-").lower()
    created: set[str] = set()
    for label in ("north", "south"):
        arn = acm.create_acme_domain_validation(
            AcmeEndpointArn=endpoint, DomainName=f"{label}.{zone}.example.com",
            PrevalidationOptions={"DnsPrevalidation": {}},
            Tags=[{"Key": "sim2real", "Value": zone}],
        )["AcmeDomainValidationArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: _until_not_conflicting(lambda: acm.delete_acme_domain_validation(AcmeDomainValidationArn=a)),
            "ResourceNotFoundException",
        ))
        created.add(arn)

    left = ctx.time_left()
    stop = time.monotonic() + (min(left - 60, 120) if left else 120)
    while True:
        first = acm.list_acme_domain_validations(AcmeEndpointArn=endpoint, MaxResults=1)
        issued = first.get("NextToken")
        if issued and len(first["AcmeDomainValidations"]) == 1:
            break
        if time.monotonic() > stop:
            raise AssertionError(
                f"a one-item page over two validations never carried a NextToken: "
                f"{len(first['AcmeDomainValidations'])} item(s), token present={bool(issued)}"
            )
        time.sleep(2)
    head = first["AcmeDomainValidations"][0]["AcmeDomainValidationArn"]

    forged = base64.b64encode(_PAYLOAD).decode()
    assert forged != issued, "the made-up token coincided with the issued one"
    # The refusal names the schema marker it read: the token's first two bytes, big-endian.
    marker = int.from_bytes(_PAYLOAD[:2], "big")
    expected = (
        "ValidationException",
        f"Pagination token exception in operation 'ListAcmeDomainValidations': "
        f"invalid payload wrapping schema {marker}",
    )
    got = _refused(lambda: acm.list_acme_domain_validations(
        AcmeEndpointArn=endpoint, MaxResults=1, NextToken=forged,
    ))
    assert got == expected, f"an unissued NextToken was refused with {got!r}, expected {expected!r}"

    rest = acm.list_acme_domain_validations(AcmeEndpointArn=endpoint, MaxResults=1, NextToken=issued)
    tail = [v["AcmeDomainValidationArn"] for v in rest["AcmeDomainValidations"]]
    assert tail and head not in tail, (
        f"the issued token continued to {len(tail)} item(s), repeating the first page={head in tail}"
    )
    assert {head, *tail} == created, (
        f"first page plus continuation named {len({head, *tail})} validations, not the {len(created)} created"
    )
    assert not rest.get("NextToken"), "the continuation past the last validation still carried a NextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
