"""create-acme-endpoint-token-replay-with-other-certificate-tags-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-acme-endpoint-token-replay-with-other-certificate-tags-rejected"
GROUP = "idempotency"
SERVICES = ["acm"]

_ISSUED_TAG = "sim2real-issued-by"
_GONE = "ResourceNotFoundException"
_CA = {"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["RSA_2048"]}}
_REUSED = ("ConflictException", "Idempotency token was already used with different request parameters")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop(acm, arn: str) -> None:
    """DeleteAcmeEndpoint, then wait until DescribeAcmeEndpoint reports it not found."""
    acm.delete_acme_endpoint(AcmeEndpointArn=arn)
    deadline = time.monotonic() + 120
    while True:
        try:
            acm.describe_acme_endpoint(AcmeEndpointArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the endpoint still describes 120 s after DeleteAcmeEndpoint")
        time.sleep(2)


def _refusal(fn, on_success) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn()`` raises; a success registers its undo and fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    on_success(result)
    raise AssertionError(f"the replay with other CertificateTags was accepted: {result!r}")


def _own(acm, label: str) -> list[dict]:
    """Every ListAcmeEndpoints entry, across pages, whose CertificateTags name ``label``."""
    hits: list[dict] = []
    kwargs: dict = {"MaxResults": 50}
    for _ in range(50):
        page = acm.list_acme_endpoints(**kwargs)
        hits += [e for e in page["AcmeEndpoints"]
                 if any(t["Key"] == _ISSUED_TAG and t.get("Value", "").startswith(label)
                        for t in e.get("CertificateTags", []))]
        if not page.get("NextToken"):
            return hits
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListAcmeEndpoints kept paging past 50 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateAcmeEndpoint replay that reuses an IdempotencyToken but changes only CertificateTags
    is refused with ConflictException; no endpoint is added and the original keeps its tags, while
    the identical replay returns the original ARN.
    """
    acm = ctx.client("acm")
    label = ctx.unique_name("sim2real-acme-ctag-")
    token = str(uuid.uuid4())

    def create(value: str) -> dict:
        return acm.create_acme_endpoint(
            IdempotencyToken=token, AuthorizationBehavior="PRE_APPROVED", Contact="REQUIRED",
            CertificateAuthority=_CA, CertificateTags=[{"Key": _ISSUED_TAG, "Value": value}],
            Tags=[{"Key": "sim2real", "Value": label}],
        )

    original = create(f"{label}-a")["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda a=original: _drop(acm, a), _GONE))

    # Positive control: the identical request under the same token names the same endpoint.
    same = create(f"{label}-a")["AcmeEndpointArn"]
    assert same == original, f"the identical replay named another endpoint: {same!r} vs {original!r}"

    got = _refusal(
        lambda: create(f"{label}-b"),
        lambda r: ctx.on_cleanup(_teardown(lambda a=r["AcmeEndpointArn"]: _drop(acm, a), _GONE)),
    )
    assert got == _REUSED, f"the replay with other CertificateTags answered {got!r}, expected {_REUSED!r}"

    # Effect absent: exactly the original is listed, still carrying the first value.
    deadline = time.monotonic() + 120
    while True:
        listed = _own(acm, label)
        if [e["AcmeEndpointArn"] for e in listed] == [original]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListAcmeEndpoints shows {len(listed)} endpoint(s) of the run, expected 1")
        time.sleep(2)
    # The listing must stay that way: a lagging second endpoint shows on a later read.
    for _ in range(3):
        time.sleep(5)
        held = [e["AcmeEndpointArn"] for e in _own(acm, label)]
        assert held == [original], f"a later ListAcmeEndpoints shows {len(held)} endpoint(s) of the run, expected 1"
    tags_now = acm.describe_acme_endpoint(AcmeEndpointArn=original)["AcmeEndpoint"]["CertificateTags"]
    assert tags_now == [{"Key": _ISSUED_TAG, "Value": f"{label}-a"}], (
        f"after the refused replay the endpoint's CertificateTags read {tags_now!r}"
    )

    # The identical call still succeeds after the refusal.
    again = create(f"{label}-a")["AcmeEndpointArn"]
    assert again == original, f"after the refusal the identical replay named {again!r}, not the original"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
