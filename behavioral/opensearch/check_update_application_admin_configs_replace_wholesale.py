"""update-application-admin-configs-replace-wholesale."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-admin-configs-replace-wholesale"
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


def _remove_application(aos, app_id: str) -> None:
    """DeleteApplication, then read until GetApplication answers not-found."""
    aos.delete_application(id=app_id)
    deadline = time.monotonic() + 600.0
    while time.monotonic() < deadline:
        aos.get_application(id=app_id)  # ResourceNotFoundException ends the wait
        time.sleep(2)
    raise AssertionError("the application still answered GetApplication when the wait ran out")


def _configs(app: dict) -> dict:
    """The application's appConfigs as key to value."""
    return {c["key"]: c.get("value") for c in app.get("appConfigs", [])}


def _settles_to(aos, app_id: str, want: dict, ctx) -> dict:
    """Read GetApplication until it is ACTIVE with exactly ``want`` as its appConfigs."""
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(30.0, min(300.0, left - 120.0)))
    app = None
    while time.monotonic() < deadline:
        app = aos.get_application(id=app_id)
        assert app.get("status") != "FAILED", f"application went FAILED: {app.get('status')!r}"
        if app.get("status") == "ACTIVE" and _configs(app) == want:
            return app
        time.sleep(2)
    got = app and (app.get("status"), _configs(app))
    raise AssertionError(f"GetApplication never settled to ACTIVE with {want!r}; last {got!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An application created with the wildcard user admin keeps it until UpdateApplication names
    only an IAM role as admin group: each update replaces the whole appConfigs set, so a key
    survives only when the update carries it again.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/application-getting-started.html
    """
    iam = ctx.client("iam")
    aos = ctx.client("opensearch")
    role_name = ctx.unique_name("sim2real-osui-admins-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = role["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole ARN has the wrong form: {role_arn!r}"
    )

    name = ctx.unique_name("sim2real-osui-")[:30].rstrip("-").lower()
    everyone = json.dumps(["*"])
    made = aos.create_application(
        name=name,
        appConfigs=[{"key": _USERS, "value": everyone}],
        tagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    app_id = made["id"]
    ctx.on_cleanup(_teardown(lambda: _remove_application(aos, app_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{3,30}", app_id), f"CreateApplication id {app_id!r}"
    assert made["name"] == name, f"CreateApplication name {made['name']!r}, sent {name!r}"
    _settles_to(aos, app_id, {_USERS: everyone}, ctx)

    # An update carrying only the groups key drops the wildcard users key.
    role_group = json.dumps([role_arn])
    answer = aos.update_application(id=app_id, appConfigs=[{"key": _GROUPS, "value": role_group}])
    assert _configs(answer) == {_GROUPS: role_group}, f"UpdateApplication appConfigs {_configs(answer)!r}"
    _settles_to(aos, app_id, {_GROUPS: role_group}, ctx)

    # Carrying both keys keeps the group and restores the wildcard users admin.
    both = [{"key": _GROUPS, "value": role_group}, {"key": _USERS, "value": everyone}]
    answer = aos.update_application(id=app_id, appConfigs=both)
    assert _configs(answer) == {_GROUPS: role_group, _USERS: everyone}, (
        f"UpdateApplication appConfigs {_configs(answer)!r}"
    )
    final = _settles_to(aos, app_id, {_GROUPS: role_group, _USERS: everyone}, ctx)
    assert final["name"] == name and final["id"] == app_id, (
        f"GetApplication identity changed: {(final['name'], final['id'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
