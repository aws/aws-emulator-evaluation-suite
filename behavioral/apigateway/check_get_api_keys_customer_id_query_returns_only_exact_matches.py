"""get-api-keys-customer-id-query-returns-only-exact-matches."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-api-keys-customer-id-query-returns-only-exact-matches"
GROUP = "api-keys"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(ag, **query) -> list[dict]:
    """Every API key GetApiKeys returns for ``query``, across all pages."""
    pages = ag.get_paginator("get_api_keys").paginate(**query)
    return [item for page in pages for item in page.get("items", [])]


def _poll(read, holds, *, budget_s: float = 60.0):
    """Re-read until ``holds(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if holds(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"listing never converged within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetApiKeys with customerId returns only keys whose customerId equals it exactly: a key whose
    customerId merely extends it, and a key with none, are left out of that listing.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_GetApiKeys.html
    """
    ag = ctx.client("apigateway")
    customer = ctx.unique_name("sim2real-cust-")
    longer = customer + "-west"

    def key(label: str, **extra) -> str:
        kid = ag.create_api_key(
            name=ctx.unique_name(f"sim2real-cust-{label}-"), enabled=True,
            tags={"sim2real": CHECK}, **extra,
        )["id"]
        ctx.on_cleanup(_teardown(lambda k=kid: ag.delete_api_key(apiKey=k), "NotFoundException"))
        return kid

    first = key("a", customerId=customer)
    second = key("b", customerId=customer)
    extended = key("c", customerId=longer)
    bare = key("d")
    ours = {first, second, extended, bare}

    matched = _poll(
        lambda: _listed(ag, customerId=customer),
        lambda items: {first, second} <= {i["id"] for i in items},
    )
    stray = [(i["id"] == extended, i["id"] == bare, i.get("customerId")) for i in matched
             if i.get("customerId") != customer]
    assert stray == [], f"customerId listing returned keys with another customerId: {stray!r}"
    matched_ours = {i["id"] for i in matched} & ours
    assert matched_ours == {first, second}, (
        f"customerId listing held {len(matched_ours)} of this check's keys; the extended-id key "
        f"listed: {extended in matched_ours}, the key without a customerId listed: {bare in matched_ours}"
    )

    widened = _poll(
        lambda: _listed(ag, customerId=longer),
        lambda items: extended in {i["id"] for i in items},
    )
    widened_ours = {i["id"] for i in widened} & ours
    assert widened_ours == {extended}, (
        f"the extended customerId listed {len(widened_ours)} of this check's keys, expected only its own"
    )
    assert all(i.get("customerId") == longer for i in widened), (
        f"the extended customerId listing carried customerIds {sorted({i.get('customerId') for i in widened})!r}"
    )

    prefix = customer[:-4]
    by_prefix = {i["id"] for i in _listed(ag, customerId=prefix)} & ours
    assert by_prefix == set(), (
        f"a customerId that is only a prefix matched {len(by_prefix)} of this check's keys; "
        f"matching must be exact"
    )

    unfiltered = _poll(
        lambda: _listed(ag, nameQuery="sim2real-cust-"),
        lambda items: ours <= {i["id"] for i in items},
    )
    by_id = {i["id"]: i for i in unfiltered if i["id"] in ours}
    assert by_id[bare].get("customerId") is None, (
        f"the key created without a customerId reports {by_id[bare].get('customerId')!r}"
    )
    assert by_id[first].get("customerId") == customer, (
        "an unfiltered listing must still report each key's own customerId"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
