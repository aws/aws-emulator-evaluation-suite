"""create-workload-estimate-same-client-token-returns-same-estimate."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workload-estimate-same-client-token-returns-same-estimate"
GROUP = "idempotency"
SERVICES = ["bcm-pricing-calculator"]

ESTIMATE_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _assert_estimate_id(value, what: str) -> None:
    """A workload estimate id is the model's 36-character lowercase UUID."""
    assert isinstance(value, str) and len(value) == 36 and ESTIMATE_ID.fullmatch(value), (
        f"{what} returned an id of type {type(value).__name__} and length "
        f"{len(value) if isinstance(value, str) else 'n/a'}, expected a 36-character lowercase UUID"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ids_named(client, name: str) -> set[str]:
    """Ids of every workload estimate ListWorkloadEstimates reports under exactly ``name``."""
    found: set[str] = set()
    kwargs = {"filters": [{"name": "NAME", "values": [name]}], "maxResults": 25}
    while True:
        page = client.list_workload_estimates(**kwargs)
        found |= {item["id"] for item in page.get("items", []) if item.get("name") == name}
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _listed_until(client, name: str, want: set[str], ctx) -> set[str]:
    """Poll the name-filtered listing until it holds exactly ``want``, within the check's budget."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        seen = _ids_named(client, name)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateWorkloadEstimate repeated with the same client token and parameters returns the first
    estimate and makes no second one, while a fresh token and name do create one.
    """
    client = ctx.client("bcm-pricing-calculator")
    name = ctx.unique_name("sim2real-behav-idem-")
    token = ctx.unique_name("tok-")
    labels = {"sim2real": CHECK}

    first = client.create_workload_estimate(name=name, clientToken=token, tags=labels)
    first_id = first["id"]
    ctx.on_cleanup(_teardown(lambda i=first_id: client.delete_workload_estimate(identifier=i),
                             "ResourceNotFoundException"))
    _assert_estimate_id(first_id, "the first CreateWorkloadEstimate")

    again = client.create_workload_estimate(name=name, clientToken=token, tags=labels)
    again_id = again["id"]
    ctx.on_cleanup(_teardown(lambda i=again_id: client.delete_workload_estimate(identifier=i),
                             "ResourceNotFoundException"))
    _assert_estimate_id(again_id, "the repeated CreateWorkloadEstimate")
    assert again_id == first_id, (
        f"a repeat with the same client token returned id {again_id!r}, not the first {first_id!r}"
    )
    assert again["name"] == name, f"the repeat returned name {again['name']!r}, expected {name!r}"
    assert again["createdAt"] == first["createdAt"], (
        f"the repeat reports createdAt {again['createdAt']!r}, the first {first['createdAt']!r}"
    )

    only_one = _listed_until(client, name, {first_id}, ctx)
    assert only_one == {first_id}, (
        f"after two creates with one token the listing under the name holds {sorted(only_one)!r}, "
        f"expected only {first_id!r}"
    )

    # Control: a fresh token with a fresh name does create a second estimate.
    other_name = f"{name}-b"
    other = client.create_workload_estimate(name=other_name, clientToken=ctx.unique_name("tok-"),
                                            tags=labels)
    other_id = other["id"]
    ctx.on_cleanup(_teardown(lambda i=other_id: client.delete_workload_estimate(identifier=i),
                             "ResourceNotFoundException"))
    _assert_estimate_id(other_id, "the fresh-token CreateWorkloadEstimate")
    assert other_id != first_id, f"a fresh client token and name returned the existing id {first_id!r}"
    listed = _listed_until(client, other_name, {other_id}, ctx)
    assert listed == {other_id}, (
        f"the listing under {other_name!r} holds {sorted(listed)!r}, expected only {other_id!r}"
    )

    read = client.get_workload_estimate(identifier=first_id)
    assert read["name"] == name, f"GetWorkloadEstimate on the first id named {read['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
