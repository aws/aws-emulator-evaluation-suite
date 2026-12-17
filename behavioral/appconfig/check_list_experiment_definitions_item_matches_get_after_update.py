"""list-experiment-definitions-item-matches-get-after-update."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-experiment-definitions-item-matches-get-after-update"
GROUP = "relation"
SERVICES = ["appconfig"]

_TAG = {"sim2real": "experiment-definition-relation"}
_FIELDS = (
    "ApplicationId", "ConfigurationProfileId", "CreatedAt", "EnvironmentId", "FlagKey",
    "Hypothesis", "Id", "Name", "Status", "UpdatedAt",
)
_FLAG = "checkoutbanner"


def _undo(undo):
    """Cleanup that accepts only ResourceNotFoundException as already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _item(ac, app_id: str, exp_id: str):
    """The ListExperimentDefinitions item for ``exp_id`` within the application, or None."""
    hits = []
    for page in ac.get_paginator("list_experiment_definitions").paginate(ApplicationIdentifier=app_id):
        hits.extend(i for i in page["Items"] if i["Id"] == exp_id)
    assert len(hits) <= 1, f"experiment definition listed {len(hits)} times"
    return hits[0] if hits else None


def _item_until(ac, app_id: str, exp_id: str, settled, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        item = _item(ac, app_id, exp_id)
        if item is not None and settled(item):
            return item
        if time.monotonic() > deadline:
            raise AssertionError(f"the listed item never settled within {budget_s}s: {item!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ListExperimentDefinitions item and GetExperimentDefinition agree on every summary field,
    and both move together when UpdateExperimentDefinition changes the hypothesis.
    """
    ac = ctx.client("appconfig")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60))

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-exprel-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_undo(lambda: ac.delete_application(ApplicationId=app_id)))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"application id has an unexpected form: {app_id!r}"
    env_id = ac.create_environment(ApplicationId=app_id, Name=ctx.unique_name("sim2real-ring-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_undo(lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id)))
    assert re.fullmatch(r"[a-z0-9]{4,7}", env_id), f"environment id has an unexpected form: {env_id!r}"
    prof_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-flags-"), LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_undo(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=prof_id)
    ))
    assert re.fullmatch(r"[a-z0-9]{4,7}", prof_id), f"configuration profile id has an unexpected form: {prof_id!r}"
    doc = {"version": "1", "flags": {_FLAG: {"name": "Checkout banner"}}, "values": {_FLAG: {"enabled": False}}}
    ver = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=prof_id,
        Content=json.dumps(doc).encode(), ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_undo(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=prof_id, VersionNumber=ver
    )))
    assert ver == 1, f"the first hosted version of a new profile is numbered {ver!r}, expected 1"

    name = ctx.unique_name("sim2real-banner-test-")
    first = "Showing the banner raises checkout completion"
    made = ac.create_experiment_definition(
        ApplicationIdentifier=app_id, Name=name, ConfigurationProfileIdentifier=prof_id,
        EnvironmentIdentifier=env_id, FlagKey=_FLAG, Hypothesis=first,
        AudienceRule='(eq $tier "beta")',
        Control={"Description": "banner hidden", "FlagValue": {"Enabled": False}, "Weight": 60},
        Treatments=[{"Description": "banner shown", "FlagValue": {"Enabled": True}, "Weight": 40}],
        Tags=_TAG,
    )
    exp_id = made["Id"]
    ctx.on_cleanup(_undo(lambda: ac.delete_experiment_definition(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=exp_id, DeleteType="DESTROY"
    )))
    assert re.fullmatch(r"[a-z0-9]{4,7}", exp_id), f"experiment definition id has an unexpected form: {exp_id!r}"

    expected = {"ApplicationId": app_id, "ConfigurationProfileId": prof_id, "EnvironmentId": env_id,
                "FlagKey": _FLAG, "Hypothesis": first, "Id": exp_id, "Name": name, "Status": "IDLE"}
    item = _item_until(ac, app_id, exp_id, lambda i: True, budget)
    got = ac.get_experiment_definition(ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=exp_id)
    for field in _FIELDS:
        assert item.get(field) == got.get(field), (
            f"{field} lists as {item.get(field)!r}, Get says {got.get(field)!r}"
        )
    for field, want in expected.items():
        assert got[field] == want, f"{field} is {got[field]!r}, expected {want!r}"
    created_at = got["CreatedAt"]
    updated_before = got["UpdatedAt"]
    # UpdatedAt is reported to the whole second; let the clock pass that second before updating.
    time.sleep(2)

    second = "Showing the banner lowers cart abandonment"
    ac.update_experiment_definition(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=exp_id, Hypothesis=second
    )
    expected["Hypothesis"] = second

    item = _item_until(ac, app_id, exp_id, lambda i: i.get("Hypothesis") == second, budget)
    got = ac.get_experiment_definition(ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=exp_id)
    for field in _FIELDS:
        assert item.get(field) == got.get(field), (
            f"after update, {field} lists as {item.get(field)!r}, Get says {got.get(field)!r}"
        )
    for field, want in expected.items():
        assert got[field] == want, f"after update, {field} is {got[field]!r}, expected {want!r}"
    assert got["CreatedAt"] == created_at, f"CreatedAt moved from {created_at!r} to {got['CreatedAt']!r}"
    assert got["UpdatedAt"] > updated_before, (
        f"UpdatedAt did not advance on update: {updated_before!r} before, {got['UpdatedAt']!r} after"
    )
    assert got["UpdatedAt"] >= created_at.replace(microsecond=0), (
        f"UpdatedAt {got['UpdatedAt']!r} is earlier than the second of CreatedAt {created_at!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
