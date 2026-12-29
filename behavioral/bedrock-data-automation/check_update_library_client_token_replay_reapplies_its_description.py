"""update-library-client-token-replay-reapplies-its-description."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-library-client-token-replay-reapplies-its-description"
GROUP = "idempotency"
SERVICES = ["bedrock-data-automation"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _token() -> str:
    # The model requires at least 33 characters; two hex UUIDs joined by a dash give 65.
    return f"{uuid.uuid4().hex}-{uuid.uuid4().hex}"


def _answer(resp: dict) -> dict:
    return {k: resp.get(k) for k in ("libraryArn", "status")}


def _settles_on(bda, arn: str, expected: str, budget_s: float = 15.0):
    """Read the library description until it equals ``expected``; the last read otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = bda.get_data_automation_library(libraryArn=arn)["library"].get("libraryDescription")
        if seen == expected or time.monotonic() > deadline:
            return seen
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateDataAutomationLibrary repeated with one client token answers as the first call did,
    and each request is applied by value: a replay after a later update restores its own
    description, and the same token with a new description is applied too.
    """
    bda = ctx.client("bedrock-data-automation")
    arn = bda.create_data_automation_library(
        libraryName=ctx.unique_name("sim2real-bda-idem-"),
        libraryDescription="created state",
        clientToken=_token(),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["libraryArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: bda.delete_data_automation_library(libraryArn=a), "ResourceNotFoundException")
    )
    arn_form = rf"arn:[^:]+:bedrock:{re.escape(ctx.region)}:{ctx.account}:data-automation-library/[a-zA-Z0-9-]{{12,36}}"
    assert re.fullmatch(arn_form, arn), f"library ARN {arn!r} is not of the data-automation-library form"

    token = _token()
    first = _answer(
        bda.update_data_automation_library(libraryArn=arn, libraryDescription="first update", clientToken=token)
    )
    assert first == {"libraryArn": arn, "status": "ACTIVE"}, f"first update answered {first!r}"
    repeat = _answer(
        bda.update_data_automation_library(libraryArn=arn, libraryDescription="first update", clientToken=token)
    )
    assert repeat == first, f"repeat answered {repeat!r}, first answered {first!r}"
    seen = _settles_on(bda, arn, "first update")
    assert seen == "first update", f"description after the repeat is {seen!r}, expected 'first update'"

    later = _answer(
        bda.update_data_automation_library(
            libraryArn=arn, libraryDescription="second update", clientToken=_token()
        )
    )
    assert later == first, f"second update answered {later!r}"
    seen = _settles_on(bda, arn, "second update")
    assert seen == "second update", f"description after the second update is {seen!r}"

    replay = _answer(
        bda.update_data_automation_library(libraryArn=arn, libraryDescription="first update", clientToken=token)
    )
    assert replay == first, f"replay answered {replay!r}, first answered {first!r}"
    seen = _settles_on(bda, arn, "first update")
    assert seen == "first update", f"description after the replay is {seen!r}, expected 'first update'"

    reused = _answer(
        bda.update_data_automation_library(libraryArn=arn, libraryDescription="third update", clientToken=token)
    )
    assert reused == first, f"reused token with a new description answered {reused!r}"
    seen = _settles_on(bda, arn, "third update")
    assert seen == "third update", f"description after the reused token is {seen!r}, expected 'third update'"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
