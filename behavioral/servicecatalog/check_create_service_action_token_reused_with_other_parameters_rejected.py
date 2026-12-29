"""create-service-action-token-reused-with-other-parameters-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

# The service action Id shape the API model declares: length 1-100 over [a-zA-Z0-9_-].
ACTION_ID = re.compile(r"[a-zA-Z0-9_\-]{1,100}")

CHECK = "create-service-action-token-reused-with-other-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["servicecatalog"]


def _stop_definition() -> dict:
    return {
        "Name": "AWS-StopEC2Instance",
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _delete_named(sc, name: str) -> None:
    """Delete every service action named ``name``; only the not-found code means it is gone."""
    ids = []
    for page in sc.get_paginator("list_service_actions").paginate(PageSize=20):
        ids.extend(s["Id"] for s in page["ServiceActionSummaries"] if s["Name"] == name)
    for action_id in ids:
        _teardown(lambda i=action_id: sc.delete_service_action(Id=i), "ResourceNotFoundException")()


def _names_listed(sc, wanted: set) -> set:
    """The subset of ``wanted`` names that ListServiceActions holds, across all pages."""
    seen = set()
    for page in sc.get_paginator("list_service_actions").paginate(PageSize=20):
        seen.update(s["Name"] for s in page["ServiceActionSummaries"] if s["Name"] in wanted)
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateServiceAction refuses a token already used with other parameters and creates nothing,
    while the original request under that token and the new one under a fresh token both succeed.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_CreateServiceAction.html
    """
    sc = ctx.client("servicecatalog")
    original = ctx.unique_name("sim2real-behav-sa-")
    other = ctx.unique_name("sim2real-behav-sa-")
    token = uuid.uuid4().hex

    def create(name: str, tok: str) -> dict:
        return sc.create_service_action(
            Name=name, DefinitionType="SSM_AUTOMATION", Definition=_stop_definition(),
            Description="stop the target instance", IdempotencyToken=tok,
        )["ServiceActionDetail"]

    first = create(original, token)
    first_id = first["ServiceActionSummary"]["Id"]
    ctx.on_cleanup(_teardown(lambda i=first_id: sc.delete_service_action(Id=i),
                             "ResourceNotFoundException"))
    assert isinstance(first_id, str) and ACTION_ID.fullmatch(first_id), (
        f"CreateServiceAction returned action id {first_id!r}, outside the model's Id shape"
    )

    # Registered before the refused request, so an unexpected success does not leave an action behind.
    ctx.on_cleanup(lambda n=other: _delete_named(sc, n))
    got = _refusal(lambda: create(other, token))
    assert got == (
        "InvalidParametersException",
        "Specified client token was used with different request parameters within the idempotency window",
    ), f"reusing the token with another name answered {got!r}"

    replay = create(original, token)
    assert replay["ServiceActionSummary"]["Id"] == first_id, (
        "the original request repeated under its token after the refusal returned another action id"
    )

    fresh = create(other, uuid.uuid4().hex)
    fresh_id = fresh["ServiceActionSummary"]["Id"]
    ctx.on_cleanup(_teardown(lambda i=fresh_id: sc.delete_service_action(Id=i),
                             "ResourceNotFoundException"))
    assert isinstance(fresh_id, str) and ACTION_ID.fullmatch(fresh_id), (
        f"the fresh-token CreateServiceAction returned action id {fresh_id!r}, outside the model's Id shape"
    )
    assert fresh["ServiceActionSummary"]["Name"] == other, (
        f"the fresh-token create returned name {fresh['ServiceActionSummary']['Name']!r}, expected {other!r}"
    )
    assert fresh_id != first_id, "the fresh-token create returned the original action's id"

    # Wait for both of the check's own actions to be listed; the refused request made none of its own.
    wanted = {original, other}
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        seen = _names_listed(sc, wanted)
        if seen == wanted:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListServiceActions held only {sorted(seen)!r} of {sorted(wanted)!r}")
        time.sleep(2)

    ids = set()
    for page in sc.get_paginator("list_service_actions").paginate(PageSize=20):
        ids.update(s["Id"] for s in page["ServiceActionSummaries"] if s["Name"] in wanted)
    assert ids == {first_id, fresh_id}, (
        f"ListServiceActions held {len(ids)} action(s) under the check's two names, expected exactly 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
