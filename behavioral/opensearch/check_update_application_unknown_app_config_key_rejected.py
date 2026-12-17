"""update-application-unknown-app-config-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-unknown-app-config-key-rejected"
GROUP = "application"
SERVICES = ["opensearch"]

_USERS = "opensearchDashboards.dashboardAdmin.users"
_GROUPS = "opensearchDashboards.dashboardAdmin.groups"
_UNKNOWN = "opensearchDashboards.dashboardAdmin.roles"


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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An admin-users appConfig naming an IAM role ARN is accepted and kept, while an appConfigs key
    outside the documented enum is refused with ValidationException and changes nothing.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/application-settings.html
    """
    iam = ctx.client("iam")
    client = ctx.client("opensearch")

    role_name = ctx.unique_name("sim2real-osadm-")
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

    # Positive control: the single role ARN becomes the admin-users value.
    admin_value = json.dumps([role_arn])
    client.update_application(id=app_id, appConfigs=[{"key": _USERS, "value": admin_value}])
    kept = _configs(_settled(ctx, client, app_id))
    assert kept == {_USERS: admin_value}, f"appConfigs after the role-ARN update: {kept!r}"

    code, message = _refusal(
        lambda: client.update_application(
            id=app_id, appConfigs=[{"key": _UNKNOWN, "value": admin_value}]
        )
    )
    # The enum values are graded as a set: their listing order is not part of the contract.
    before, marker, listed = message.partition("enum value set: [")
    values = sorted(v.strip() for v in listed.removesuffix("]").split(","))
    got = (code, f"{before}{marker}{', '.join(values)}]")
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{_UNKNOWN}' at 'appConfigs.1.member.key' failed to "
        f"satisfy constraint: Member must satisfy enum value set: [{_GROUPS}, {_USERS}]",
    )
    assert got == expected, f"an unknown appConfigs key answered {code!r} {message!r}"

    after = _configs(_settled(ctx, client, app_id))
    assert after == {_USERS: admin_value}, (
        f"the refused update changed appConfigs to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
