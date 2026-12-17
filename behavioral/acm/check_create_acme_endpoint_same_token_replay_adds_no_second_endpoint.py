"""create-acme-endpoint-same-token-replay-adds-no-second-endpoint."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-acme-endpoint-same-token-replay-adds-no-second-endpoint"
GROUP = "idempotency"
SERVICES = ["acm"]

_MARK_KEY = "sim2real-replay-mark"
_GONE = "ResourceNotFoundException"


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


def _delete_endpoint(acm, arn: str) -> None:
    """Delete the endpoint and poll DescribeAcmeEndpoint until it answers not-found."""
    acm.delete_acme_endpoint(AcmeEndpointArn=arn)
    deadline = time.monotonic() + 120
    while True:
        try:
            status = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted endpoint still reads {status!r} after 120 s")
        time.sleep(2)


def _create(acm, token: str, mark: str) -> str:
    """CreateAcmeEndpoint with fixed parameters and the given IdempotencyToken; its ARN."""
    return acm.create_acme_endpoint(
        IdempotencyToken=token,
        AuthorizationBehavior="PRE_APPROVED",
        Contact="NOT_REQUIRED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_secp384r1"]}},
        CertificateTags=[{"Key": _MARK_KEY, "Value": mark}],
        Tags=[{"Key": "sim2real", "Value": mark}],
    )["AcmeEndpointArn"]


def _status(acm, arn: str) -> str:
    """The endpoint's Status; FAILED stops the wait at once."""
    ep = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]
    if ep["Status"] == "FAILED":
        raise AssertionError(f"the endpoint reached FAILED: {ep.get('FailureReason')!r}")
    return ep["Status"]


def _marked(acm, mark: str) -> dict[str, dict]:
    """Every listed endpoint whose CertificateTags carry ``mark``, by ARN, across all pages."""
    found: dict[str, dict] = {}
    kwargs: dict = {"MaxResults": 100}
    for _ in range(50):
        page = acm.list_acme_endpoints(**kwargs)
        for ep in page["AcmeEndpoints"]:
            if {"Key": _MARK_KEY, "Value": mark} in ep.get("CertificateTags", []):
                found[ep["AcmeEndpointArn"]] = ep
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListAcmeEndpoints still returned a NextToken after 50 pages")


def _until(ctx, read, done, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 90, 240) if left else 240)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _settled(ctx, acm, mark: str, want: list[str], what: str) -> dict[str, dict]:
    """List until every ARN in ``want`` reads ACTIVE, then require exactly ``want`` on that read
    and on three later ones, so a duplicate that appears after a lag is caught."""
    listed = _until(ctx, lambda: _marked(acm, mark),
                    lambda m: all(a in m and m[a]["Status"] == "ACTIVE" for a in want), what)
    for later in range(4):
        if later:
            time.sleep(5)
            listed = _marked(acm, mark)
        assert sorted(listed) == sorted(want), (
            f"{len(listed)} endpoints carry the run's certificate tag, expected {len(want)}"
        )
    return listed


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAcmeEndpoint repeated with the same IdempotencyToken and parameters, while the endpoint
    is new and again once it is ACTIVE, returns the first ARN and leaves exactly one endpoint
    listed; the same parameters under a fresh token make a second endpoint.
    """
    acm = ctx.client("acm")
    mark = ctx.unique_name("sim2real-acme-replay-")
    token = str(uuid.uuid4())

    first = _create(acm, token, mark)
    ctx.on_cleanup(_teardown(lambda a=first: _delete_endpoint(acm, a), _GONE))

    early = _create(acm, token, mark)
    assert early == first, f"an immediate replay returned another ARN: {early!r} vs {first!r}"

    _until(ctx, lambda: _status(acm, first), lambda s: s == "ACTIVE", "the endpoint reaching ACTIVE")

    late = _create(acm, token, mark)
    assert late == first, f"a replay after ACTIVE returned another ARN: {late!r} vs {first!r}"

    listed = _settled(ctx, acm, mark, [first], "the endpoint listing as ACTIVE")
    assert sorted(listed) == [first], (
        f"after two replays {len(listed)} endpoints carry the run's certificate tag, expected 1"
    )
    entry = listed[first]
    got = (entry["Status"], entry["AuthorizationBehavior"], entry["Contact"],
           entry["CertificateAuthority"], entry["CertificateTags"])
    want = ("ACTIVE", "PRE_APPROVED", "NOT_REQUIRED",
            {"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_secp384r1"]}},
            [{"Key": _MARK_KEY, "Value": mark}])
    assert got == want, f"the listed endpoint reads {got!r}, expected {want!r}"

    second = _create(acm, str(uuid.uuid4()), mark)
    ctx.on_cleanup(_teardown(lambda a=second: _delete_endpoint(acm, a), _GONE))
    assert second != first, "a fresh IdempotencyToken returned the first endpoint's ARN"
    both = _settled(ctx, acm, mark, [first, second], "both endpoints listing as ACTIVE")
    assert sorted(both) == sorted([first, second]), (
        f"with two tokens {len(both)} endpoints carry the run's certificate tag, expected 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
