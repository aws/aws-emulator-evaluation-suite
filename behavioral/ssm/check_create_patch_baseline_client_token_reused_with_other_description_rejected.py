"""create-patch-baseline-client-token-reused-with-other-description-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-patch-baseline-client-token-reused-with-other-description-rejected"
GROUP = "idempotency"
SERVICES = ["ssm"]

# AWS sends this refusal with no message text.
_MISMATCH_MESSAGE = ""


def _time_left(ctx) -> float:
    """Seconds left in the run; 120.0 outside a runner's budget."""
    left = ctx.time_left()
    return 120.0 if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {out!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_baselines(ssm, name: str) -> list[str]:
    """Ids of the baselines whose name equals ``name``, across every page."""
    ids: list[str] = []
    for page in ssm.get_paginator("describe_patch_baselines").paginate(
        Filters=[{"Key": "NAME_PREFIX", "Values": [name]}]
    ):
        ids.extend(b["BaselineId"] for b in page["BaselineIdentities"] if b["BaselineName"] == name)
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreatePatchBaseline replayed with its ClientToken and identical input returns the same baseline
    and makes no second one; the same token with another Description is refused and changes nothing.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreatePatchBaseline.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-pb-")
    token = str(uuid.uuid4())
    request = {
        "Name": name,
        "OperatingSystem": "AMAZON_LINUX_2023",
        "Description": "baseline approving security patches after seven days",
        "ApprovalRules": {
            "PatchRules": [
                {
                    "PatchFilterGroup": {
                        "PatchFilters": [{"Key": "CLASSIFICATION", "Values": ["Security"]}]
                    },
                    "ApproveAfterDays": 7,
                }
            ]
        },
        "ClientToken": token,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    first = ssm.create_patch_baseline(**request)["BaselineId"]
    ctx.on_cleanup(
        _teardown(lambda bid=first: ssm.delete_patch_baseline(BaselineId=bid), "DoesNotExistException")
    )

    replay = ssm.create_patch_baseline(**request)["BaselineId"]
    if replay != first:
        ctx.on_cleanup(
            _teardown(
                lambda bid=replay: ssm.delete_patch_baseline(BaselineId=bid), "DoesNotExistException"
            )
        )
    assert replay == first, (
        f"an identical replay of the token returned another baseline id ({len(replay)} chars) "
        f"than the first call ({len(first)} chars)"
    )

    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30.0))
    ids = _own_baselines(ssm, name)
    while not ids and time.monotonic() < deadline:
        time.sleep(2)
        ids = _own_baselines(ssm, name)
    assert ids == [first], (
        f"expected exactly the one baseline named after this check, got {len(ids)} matching id(s)"
    )

    changed = dict(request, Description="baseline approving security patches after one day")
    got = _refusal(lambda: ssm.create_patch_baseline(**changed))
    assert got == ("IdempotentParameterMismatch", _MISMATCH_MESSAGE), (
        f"reusing the token with another Description gave {got!r}"
    )

    stored = ssm.get_patch_baseline(BaselineId=first)
    assert stored["Description"] == request["Description"], (
        f"the refused call changed the stored Description to {stored['Description']!r}"
    )
    assert stored["Name"] == name, f"the stored baseline name is {stored['Name']!r}, expected {name!r}"
    assert _own_baselines(ssm, name) == [first], "the refused call left a second baseline behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
