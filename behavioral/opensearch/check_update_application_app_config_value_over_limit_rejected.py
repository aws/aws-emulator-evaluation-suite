"""update-application-app-config-value-over-limit-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-app-config-value-over-limit-rejected"
GROUP = "application"
SERVICES = ["opensearch"]

_GROUPS = "opensearchDashboards.dashboardAdmin.groups"
_MAX = 4096


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _settled(ctx, client, app_id: str) -> dict:
    """GetApplication once the application is ACTIVE; FAILED or the deadline raises."""
    deadline = time.monotonic() + min(600.0, max(30.0, (ctx.time_left() or 600.0) - 120.0))
    while True:
        got = client.get_application(id=app_id)
        status = got.get("status")
        if status == "ACTIVE":
            return got
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"application did not settle ACTIVE; last status {status!r}")
        time.sleep(2)


def _configs(got: dict) -> dict:
    return {c["key"]: c["value"] for c in got.get("appConfigs") or []}


def _value_of_length(base: list, length: int) -> str:
    """A JSON array string of ``base`` plus one filler entry, exactly ``length`` characters long."""
    shell = json.dumps(base + [""])
    filler = "g" * (length - len(shell))
    value = json.dumps(base + [filler])
    assert len(value) == length, f"built a {len(value)}-character value, wanted {length}"
    return value


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An appConfigs value of exactly 4096 characters is stored whole, and one of 4097 is refused
    with ValidationException, leaving the stored value as it was.
    """
    iam = ctx.client("iam")
    client = ctx.client("opensearch")

    role_name = ctx.unique_name("sim2real-osgrp-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-osui-")
    app_id = client.create_application(
        name=name, tagList=[{"Key": "sim2real", "Value": CHECK}]
    )["id"]
    ctx.on_cleanup(
        _teardown(lambda: client.delete_application(id=app_id), "ResourceNotFoundException")
    )
    _settled(ctx, client, app_id)

    at_limit = _value_of_length([role_arn], _MAX)
    client.update_application(id=app_id, appConfigs=[{"key": _GROUPS, "value": at_limit}])
    stored = _configs(_settled(ctx, client, app_id))
    assert stored == {_GROUPS: at_limit}, (
        f"a {_MAX}-character value was not stored whole; stored lengths "
        f"{ {k: len(v) for k, v in stored.items()}!r}"
    )

    over = _value_of_length([role_arn], _MAX + 1)
    code, message = _refusal(
        lambda: client.update_application(id=app_id, appConfigs=[{"key": _GROUPS, "value": over}])
    )
    assert code == "ValidationException", f"a {_MAX + 1}-character value answered code {code!r}"
    head = "1 validation error detected: Value '"
    tail = (
        "' at 'appConfigs.1.member.value' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX}"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"a {_MAX + 1}-character value answered message {message[:120]!r}...{message[-160:]!r}"
    )

    after = _configs(_settled(ctx, client, app_id))
    assert after == {_GROUPS: at_limit}, (
        f"the refused update changed the stored value; lengths now "
        f"{ {k: len(v) for k, v in after.items()}!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
