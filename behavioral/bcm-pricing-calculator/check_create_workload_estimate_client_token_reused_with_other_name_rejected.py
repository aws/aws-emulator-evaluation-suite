"""create-workload-estimate-client-token-reused-with-other-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workload-estimate-client-token-reused-with-other-name-rejected"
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


def _refused_create(ctx, client, **kwargs):
    """``(code, message)`` of a refused create; an unexpected success is cleaned up, then raises."""
    try:
        made = client.create_workload_estimate(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(_teardown(lambda i=made["id"]: client.delete_workload_estimate(identifier=i),
                             "ResourceNotFoundException"))
    raise AssertionError(f"expected a refusal, but the create succeeded with {made!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reusing a CreateWorkloadEstimate client token with a different name is refused, and the
    estimate the token first made keeps its name.
    """
    client = ctx.client("bcm-pricing-calculator")
    name = ctx.unique_name("sim2real-behav-tok-")
    renamed = f"{name}-b"
    token = ctx.unique_name("tok-")
    labels = {"sim2real": CHECK}

    first = client.create_workload_estimate(name=name, clientToken=token, tags=labels)
    first_id = first["id"]
    ctx.on_cleanup(_teardown(lambda i=first_id: client.delete_workload_estimate(identifier=i),
                             "ResourceNotFoundException"))
    _assert_estimate_id(first_id, "the first CreateWorkloadEstimate")

    got = _refused_create(ctx, client, name=renamed, clientToken=token, tags=labels)
    assert got == (
        "ConflictException",
        "The client token provided was used in a previous different request. "
        "Update the client token and try again.",
    ), f"reusing the token with another name answered {got!r}"

    kept = client.get_workload_estimate(identifier=first_id)
    assert kept["name"] == name, f"the first estimate is now named {kept['name']!r}, expected {name!r}"
    stray = _ids_named(client, renamed)
    assert stray == set(), f"the refused request left estimates {sorted(stray)!r} under {renamed!r}"

    # Control: the same request under a fresh token is accepted and listed.
    control = client.create_workload_estimate(name=renamed, clientToken=ctx.unique_name("tok-"),
                                              tags=labels)
    control_id = control["id"]
    ctx.on_cleanup(_teardown(lambda i=control_id: client.delete_workload_estimate(identifier=i),
                             "ResourceNotFoundException"))
    _assert_estimate_id(control_id, "the fresh-token CreateWorkloadEstimate")
    assert control["name"] == renamed, f"the control create returned name {control['name']!r}"
    listed = _listed_until(client, renamed, {control_id}, ctx)
    assert listed == {control_id}, (
        f"the listing under {renamed!r} holds {sorted(listed)!r}, expected only {control_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
