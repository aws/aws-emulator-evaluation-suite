"""update-application-app-configs-replace-drops-omitted-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-app-configs-replace-drops-omitted-key"
GROUP = "application"
SERVICES = ["opensearch"]

_USERS = "opensearchDashboards.dashboardAdmin.users"
_GROUPS = "opensearchDashboards.dashboardAdmin.groups"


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


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApplication replaces appConfigs whole: a key omitted from the update is removed from
    the application, and only a payload naming both keys keeps both.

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

    users_value = json.dumps([role_arn])
    groups_value = json.dumps([role_arn, "dashboard-admins"])

    name = ctx.unique_name("sim2real-osui-")
    app_id = client.create_application(
        name=name,
        appConfigs=[{"key": _USERS, "value": users_value}],
        tagList=[{"Key": "sim2real", "Value": CHECK}],
    )["id"]
    ctx.on_cleanup(
        _teardown(lambda: client.delete_application(id=app_id), "ResourceNotFoundException")
    )

    created = _configs(_settled(ctx, client, app_id))
    assert created == {_USERS: users_value}, f"appConfigs after create: {created!r}"

    # An update naming only the groups key: the users key is not carried over.
    client.update_application(id=app_id, appConfigs=[{"key": _GROUPS, "value": groups_value}])
    replaced = _configs(_settled(ctx, client, app_id))
    assert _USERS not in replaced, (
        f"the users key omitted from the update survived it: {replaced!r}"
    )
    assert replaced == {_GROUPS: groups_value}, f"appConfigs after a groups-only update: {replaced!r}"

    # Naming both keys in one update keeps both.
    client.update_application(
        id=app_id,
        appConfigs=[
            {"key": _USERS, "value": users_value},
            {"key": _GROUPS, "value": groups_value},
        ],
    )
    both = _configs(_settled(ctx, client, app_id))
    assert both == {_USERS: users_value, _GROUPS: groups_value}, (
        f"appConfigs after an update naming both keys: {both!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
