"""list-acme-domain-validations-one-and-two-item-pages-cover-each-validation-once."""
from __future__ import annotations

import re
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-acme-domain-validations-one-and-two-item-pages-cover-each-validation-once"
GROUP = "pagination"
SERVICES = ["acm"]

_LABELS = ("alpha", "bravo", "charlie")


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


def _walk(acm, endpoint: str, size: int | None) -> list[list[str]]:
    """Each page of validation ARNs under ``endpoint``, following NextToken to the end."""
    pages: list[list[str]] = []
    request: dict = {"AcmeEndpointArn": endpoint}
    if size is not None:
        request["MaxResults"] = size
    for _ in range(60):
        answer = acm.list_acme_domain_validations(**request)
        pages.append([v["AcmeDomainValidationArn"] for v in answer["AcmeDomainValidations"]])
        token = answer.get("NextToken")
        if not token:
            return pages
        request["NextToken"] = token
    raise AssertionError(f"MaxResults={size}: still handing out NextToken after 60 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAcmeDomainValidations read one or two items per page keeps each page within MaxResults,
    and following NextToken yields every validation of the endpoint exactly once, as unpaged.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_ListAcmeDomainValidations.html
    """
    acm = ctx.client("acm")
    endpoint = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["RSA_2048"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-dvpage-")}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(
        lambda: _until_not_conflicting(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=endpoint)),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+", endpoint
    ), f"endpoint ARN has an unexpected form: {endpoint!r}"
    _wait_active(ctx, acm, endpoint)

    zone = ctx.unique_name("sim2real-dvpage-").lower()
    made: dict[str, str] = {}
    for label in _LABELS:
        domain = f"{label}.{zone}.example.com"
        arn = acm.create_acme_domain_validation(
            AcmeEndpointArn=endpoint, DomainName=domain,
            PrevalidationOptions={"DnsPrevalidation": {}},
            Tags=[{"Key": "sim2real", "Value": zone}],
        )["AcmeDomainValidationArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: _until_not_conflicting(lambda: acm.delete_acme_domain_validation(AcmeDomainValidationArn=a)),
            "ResourceNotFoundException",
        ))
        assert arn.startswith(endpoint + "/acme-domain-validation/"), (
            f"validation for {label!r} is not nested under its endpoint: {arn!r}"
        )
        made[domain] = arn
    want = Counter(made.values())
    assert len(want) == len(_LABELS), f"{len(_LABELS)} creates gave {len(want)} distinct ARNs"

    left = ctx.time_left()
    stop = time.monotonic() + (min(left - 60, 120) if left else 120)
    while True:
        unpaged = _walk(acm, endpoint, None)
        whole = Counter(a for page in unpaged for a in page)
        if whole == want:
            break
        if time.monotonic() > stop:
            raise AssertionError(
                f"unpaged listing held {sum(whole.values())} entries, never exactly the {len(want)} created"
            )
        time.sleep(2)
    assert len(unpaged) == 1, f"an unpaged read of {len(want)} validations took {len(unpaged)} pages"

    for size in (1, 2):
        pages = _walk(acm, endpoint, size)
        too_big = [len(p) for p in pages if len(p) > size]
        assert not too_big, f"MaxResults={size} returned pages holding {too_big} items"
        seen = Counter(a for page in pages for a in page)
        twice = sorted(n for n in seen.values() if n > 1)
        assert not twice, f"MaxResults={size}: a validation came back on more than one page ({twice})"
        assert seen == want, (
            f"MaxResults={size}: pages held {sum(seen.values())} validations "
            f"({len(set(seen) - set(want))} unknown, {len(set(want) - set(seen))} missing), expected {len(want)}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
