"""list-operations-marker-not-issued-by-a-response-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-operations-marker-not-issued-by-a-response-rejected"
GROUP = "pagination"
SERVICES = ["route53domains"]

_INVALID_MARKER = "Invalid request. Problems: Invalid Marker."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListOperations serves an initial request that omits Marker, and refuses a Marker no
    ListOperations response issued: a made-up token, an empty one, or one ListPrices issued.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_domains_ListOperations.html
    """
    # Route 53 Domains is served only from us-east-1.
    r53d = ctx.client("route53domains", region="us-east-1")

    initial = r53d.list_operations(MaxItems=10)
    listed = initial.get("Operations")
    assert isinstance(listed, list) and len(listed) <= 10, (
        f"an initial ListOperations(MaxItems=10) without Marker gave {initial.get('Operations')!r}"
    )
    malformed = [op for op in listed if not op.get("OperationId") or not op.get("Status")]
    assert not malformed, f"listed operations lack OperationId or Status: {malformed!r}"

    made_up = ctx.unique_name("sim2real-behav-r53d-marker-")
    got = _refusal(lambda: r53d.list_operations(Marker=made_up, MaxItems=10))
    assert got == ("InvalidInput", _INVALID_MARKER), f"a made-up Marker was answered {got!r}"

    got = _refusal(lambda: r53d.list_operations(Marker="", MaxItems=10))
    assert got == ("InvalidInput", _INVALID_MARKER), f"an empty Marker was answered {got!r}"

    # A marker ListPrices issued pages ListPrices, and only ListPrices.
    first = r53d.list_prices(MaxItems=5)
    foreign = first.get("NextPageMarker")
    assert isinstance(foreign, str) and foreign, (
        f"ListPrices(MaxItems=5) returned no NextPageMarker: {first.get('NextPageMarker')!r}"
    )
    got = _refusal(lambda: r53d.list_operations(Marker=foreign, MaxItems=10))
    assert got == ("InvalidInput", _INVALID_MARKER), f"a ListPrices Marker was answered {got!r}"

    following = r53d.list_prices(MaxItems=5, Marker=foreign)["Prices"]
    seen = {p["Name"] for p in first["Prices"]}
    assert following and not seen & {p["Name"] for p in following}, (
        f"ListPrices did not advance on its own Marker: first {sorted(seen)!r}, "
        f"next {[p['Name'] for p in following]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
