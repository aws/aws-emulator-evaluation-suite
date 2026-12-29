"""create-workload-estimate-duplicate-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workload-estimate-duplicate-name-rejected"
GROUP = "naming"
SERVICES = ["bcm-pricing-calculator"]

ESTIMATE_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")

NAME_TAKEN = (
    "A WorkloadEstimate with the provided name already exists for this account. "
    "Update the name of your estimate and try again."
)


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


def _gone(client, estimate_id: str, ctx) -> str:
    """Poll GetWorkloadEstimate until it answers not-found; returns the code seen last."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        try:
            client.get_workload_estimate(identifier=estimate_id)
            code = "present"
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return code
        if time.monotonic() > deadline:
            return code
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateWorkloadEstimate under a name the account already holds is refused with
    ConflictException, and once the holder is deleted the same name is accepted again.
    """
    client = ctx.client("bcm-pricing-calculator")
    name = ctx.unique_name("sim2real-behav-dup-")
    labels = {"sim2real": CHECK}

    held = client.create_workload_estimate(name=name, clientToken=ctx.unique_name("tok-"), tags=labels)
    held_id = held["id"]
    ctx.on_cleanup(_teardown(lambda i=held_id: client.delete_workload_estimate(identifier=i),
                             "ResourceNotFoundException"))
    _assert_estimate_id(held_id, "the first CreateWorkloadEstimate")
    assert held["name"] == name, f"the first create returned name {held['name']!r}, expected {name!r}"

    got = _refused_create(ctx, client, name=name, clientToken=ctx.unique_name("tok-"), tags=labels)
    assert got == ("ConflictException", NAME_TAKEN), f"a second create under {name!r} answered {got!r}"
    listed = _ids_named(client, name)
    assert listed == {held_id}, (
        f"after the refusal the listing under {name!r} holds {sorted(listed)!r}, expected {held_id!r}"
    )

    client.delete_workload_estimate(identifier=held_id)
    after = _gone(client, held_id, ctx)
    assert after == "ResourceNotFoundException", f"the deleted estimate still reads as {after!r}"

    again = client.create_workload_estimate(name=name, clientToken=ctx.unique_name("tok-"), tags=labels)
    again_id = again["id"]
    ctx.on_cleanup(_teardown(lambda i=again_id: client.delete_workload_estimate(identifier=i),
                             "ResourceNotFoundException"))
    _assert_estimate_id(again_id, "the re-create after deletion")
    assert again_id != held_id, f"the re-create returned the deleted id {held_id!r}"
    read = client.get_workload_estimate(identifier=again_id)
    assert read["name"] == name, f"the re-created estimate reads name {read['name']!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
