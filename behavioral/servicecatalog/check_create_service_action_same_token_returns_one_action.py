"""create-service-action-same-token-returns-one-action."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

# The service action Id shape the API model declares: length 1-100 over [a-zA-Z0-9_-].
ACTION_ID = re.compile(r"[a-zA-Z0-9_\-]{1,100}")

CHECK = "create-service-action-same-token-returns-one-action"
GROUP = "idempotency"
SERVICES = ["servicecatalog"]


def _restart_definition() -> dict:
    return {
        "Name": "AWS-RestartEC2Instance",
        "Version": "1",
        "AssumeRole": "LAUNCH_ROLE",
        "Parameters": json.dumps([{"Name": "InstanceId", "Type": "TARGET"}]),
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ids_named(sc, name: str) -> list:
    """Every listed service action id whose name is ``name``, across all pages."""
    found = []
    for page in sc.get_paginator("list_service_actions").paginate(PageSize=20):
        found.extend(s["Id"] for s in page["ServiceActionSummaries"] if s["Name"] == name)
    return found


def _until_listed(sc, name: str, count: int, budget_s: float) -> list:
    """Poll the listing until ``count`` actions named ``name`` appear; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _ids_named(sc, name)
        if len(ids) >= count:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s ListServiceActions held {ids!r} named {name!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A repeated CreateServiceAction with the same token and parameters returns the first action
    and creates no second one; the same parameters under a new token create a distinct action.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_CreateServiceAction.html
    """
    sc = ctx.client("servicecatalog")
    name = ctx.unique_name("sim2real-behav-sa-")
    token = uuid.uuid4().hex
    request = {
        "Name": name,
        "DefinitionType": "SSM_AUTOMATION",
        "Definition": _restart_definition(),
        "Description": "restart the target instance",
    }

    first = sc.create_service_action(IdempotencyToken=token, **request)["ServiceActionDetail"]
    first_id = first["ServiceActionSummary"]["Id"]
    ctx.on_cleanup(_teardown(lambda i=first_id: sc.delete_service_action(Id=i),
                             "ResourceNotFoundException"))
    assert isinstance(first_id, str) and ACTION_ID.fullmatch(first_id), (
        f"CreateServiceAction returned action id {first_id!r}, outside the model's Id shape"
    )

    again = sc.create_service_action(IdempotencyToken=token, **request)["ServiceActionDetail"]
    again_id = again["ServiceActionSummary"]["Id"]
    ctx.on_cleanup(_teardown(lambda i=again_id: sc.delete_service_action(Id=i),
                             "ResourceNotFoundException"))
    assert again_id == first_id, (
        f"the repeated request returned action id shape {again_id[:4]!r}... that differs from the first"
    )
    assert again == first, f"the repeated request returned {again!r}, the first returned {first!r}"

    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(5.0, min(60.0, left - 60.0))
    listed = _until_listed(sc, name, 1, budget)
    assert listed == [first_id], (
        f"ListServiceActions held {len(listed)} action(s) named {name!r} after two same-token creates, "
        f"expected exactly the first one"
    )

    twin = sc.create_service_action(IdempotencyToken=uuid.uuid4().hex, **request)["ServiceActionDetail"]
    twin_id = twin["ServiceActionSummary"]["Id"]
    ctx.on_cleanup(_teardown(lambda i=twin_id: sc.delete_service_action(Id=i),
                             "ResourceNotFoundException"))
    assert isinstance(twin_id, str) and ACTION_ID.fullmatch(twin_id), (
        f"the new-token CreateServiceAction returned action id {twin_id!r}, outside the model's Id shape"
    )
    assert twin_id != first_id, "a new token with the same parameters returned the first action's id"
    both = _until_listed(sc, name, 2, budget)
    assert sorted(both) == sorted([first_id, twin_id]), (
        f"after a new-token create ListServiceActions held {len(both)} action(s) named {name!r}, "
        f"expected the first and the new one"
    )

    described = sc.describe_service_action(Id=first_id)["ServiceActionDetail"]
    assert described["ServiceActionSummary"]["Description"] == request["Description"], (
        f"DescribeServiceAction returned description "
        f"{described['ServiceActionSummary'].get('Description')!r}, expected {request['Description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
