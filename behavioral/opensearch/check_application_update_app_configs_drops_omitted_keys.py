"""application-update-app-configs-drops-omitted-keys."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "application-update-app-configs-drops-omitted-keys"
GROUP = "configuration-replacement"
SERVICES = ["opensearch"]

_USERS = "opensearchDashboards.dashboardAdmin.users"
_GROUPS = "opensearchDashboards.dashboardAdmin.groups"


def _configs(app: dict) -> dict:
    return {c["key"]: c["value"] for c in app.get("appConfigs") or []}


def _settle(osc, app_id: str, want: dict, budget_s: float) -> dict:
    """GetApplication until the application is ACTIVE with exactly ``want``; raises on timeout."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        app = osc.get_application(id=app_id)
        seen = (app.get("status"), _configs(app))
        if seen == ("ACTIVE", want):
            return app
        if seen[0] == "FAILED":
            raise AssertionError(f"application went FAILED while settling to {want!r}: {seen!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"expected ACTIVE with appConfigs {want!r}, last read {seen!r}")
        time.sleep(2)


def _drop_application(osc, app_id: str) -> None:
    try:
        osc.delete_application(id=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApplication's appConfigs is the whole configuration: a key left out of the update is
    removed, and a key is kept only by sending it again in the same call.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/application-getting-started.html
    """
    osc = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-")
    admin_user = f"arn:aws:iam::{ctx.account}:user/{name}-admin"
    first_group = f"arn:aws:iam::{ctx.account}:role/{name}-ops"
    second_group = f"arn:aws:iam::{ctx.account}:role/{name}-audit"
    budget_s = min(600.0, (ctx.time_left() or 900.0) / 4)

    created = osc.create_application(
        name=name,
        appConfigs=[{"key": _USERS, "value": admin_user}, {"key": _GROUPS, "value": first_group}],
        tagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    app_id = created["id"]
    ctx.on_cleanup(lambda: _drop_application(osc, app_id))
    _settle(osc, app_id, {_USERS: admin_user, _GROUPS: first_group}, budget_s)

    # Only the groups key is sent: the users key must disappear, not survive as a merge would keep it.
    osc.update_application(id=app_id, appConfigs=[{"key": _GROUPS, "value": second_group}])
    after_partial = _settle(osc, app_id, {_GROUPS: second_group}, budget_s)
    assert _USERS not in _configs(after_partial), (
        f"the users key omitted from the update is still configured: {_configs(after_partial)!r}"
    )

    # Sending both keys together is how a key is kept alongside a change to the other.
    osc.update_application(
        id=app_id,
        appConfigs=[{"key": _GROUPS, "value": second_group}, {"key": _USERS, "value": admin_user}],
    )
    _settle(osc, app_id, {_USERS: admin_user, _GROUPS: second_group}, budget_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
