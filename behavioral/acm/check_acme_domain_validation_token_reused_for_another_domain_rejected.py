"""acme-domain-validation-token-reused-for-another-domain-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acme-domain-validation-token-reused-for-another-domain-rejected"
GROUP = "idempotency"
SERVICES = ["acm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_endpoint(acm, arn: str) -> None:
    """Delete the endpoint once its validations are gone; it refuses with ConflictException until then."""
    delay = 1.0
    for _ in range(8):
        try:
            acm.delete_acme_endpoint(AcmeEndpointArn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    acm.delete_acme_endpoint(AcmeEndpointArn=arn)


def _delete_validation(acm, arn: str) -> None:
    """Delete one validation, waiting out a ConflictException while it is still being modified."""
    delay = 1.0
    for _ in range(8):
        try:
            acm.delete_acme_domain_validation(AcmeDomainValidationArn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    acm.delete_acme_domain_validation(AcmeDomainValidationArn=arn)


def _domains(acm, endpoint: str) -> dict[str, str]:
    """DomainName -> validation ARN for every validation under ``endpoint``, across pages."""
    out: dict[str, str] = {}
    token = None
    for _ in range(100):
        kwargs = {"AcmeEndpointArn": endpoint, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = acm.list_acme_domain_validations(**kwargs)
        for dv in resp["AcmeDomainValidations"]:
            assert dv["DomainName"] not in out, f"{dv['DomainName']!r} is listed twice"
            out[dv["DomainName"]] = dv["AcmeDomainValidationArn"]
        token = resp.get("NextToken")
        if not token:
            return out
    raise AssertionError("ListAcmeDomainValidations kept returning a NextToken after 100 pages")


def _settled(ctx, acm, endpoint: str, want: dict[str, str]) -> dict[str, str]:
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 60, 120) if left else 120)
    while True:
        seen = _domains(acm, endpoint)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint lists domains {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(2)


def _await_active(ctx, acm, arn: str) -> None:
    """Poll the endpoint until it is ACTIVE; FAILED stops the wait."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 60, 300) if left else 300)
    while True:
        ep = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]
        if ep["Status"] == "ACTIVE":
            return
        if ep["Status"] == "FAILED":
            raise AssertionError(f"the endpoint reached FAILED: {ep.get('FailureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint stayed {ep['Status']!r} and never reached ACTIVE")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAcmeDomainValidation replayed with its IdempotencyToken returns the same validation,
    but the token with another DomainName is refused with ConflictException and creates nothing.
    """
    acm = ctx.client("acm")
    endpoint = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-dvtok-")}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_endpoint(acm, endpoint), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+", endpoint
    ), f"CreateAcmeEndpoint returned an ARN of unexpected shape: {endpoint!r}"
    _await_active(ctx, acm, endpoint)
    nested = re.compile(re.escape(endpoint) + r"/acme-domain-validation/[a-zA-Z0-9-]+")

    stem = ctx.unique_name("sim2real-dvtok-").lower()
    first_domain, other_domain = f"one.{stem}.example.com", f"two.{stem}.example.com"
    token = str(uuid.uuid4())

    def create(domain: str, tok: str) -> str:
        return acm.create_acme_domain_validation(
            AcmeEndpointArn=endpoint, DomainName=domain, IdempotencyToken=tok,
            PrevalidationOptions={"DnsPrevalidation": {}},
        )["AcmeDomainValidationArn"]

    first = create(first_domain, token)
    ctx.on_cleanup(_teardown(
        lambda: _delete_validation(acm, first), "ResourceNotFoundException"
    ))
    assert nested.fullmatch(first), f"the validation ARN is not nested under its endpoint: {first!r}"

    replay = create(first_domain, token)
    assert replay == first, "replaying the token with identical parameters returned a different validation"
    _settled(ctx, acm, endpoint, {first_domain: first})

    code, message = _refusal(lambda: create(other_domain, token))
    assert (code, message) == (
        "ConflictException", "Idempotency token was already used with different request parameters"
    ), f"reusing the token for another domain was refused with {(code, message)!r}"

    still = _domains(acm, endpoint)
    assert still == {first_domain: first}, f"after the refusal the endpoint lists {sorted(still)!r}"

    other = create(other_domain, str(uuid.uuid4()))
    ctx.on_cleanup(_teardown(
        lambda: _delete_validation(acm, other), "ResourceNotFoundException"
    ))
    assert nested.fullmatch(other) and other != first, f"a fresh token gave validation {other!r}"
    _settled(ctx, acm, endpoint, {first_domain: first, other_domain: other})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
