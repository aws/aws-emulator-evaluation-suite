"""studio-lifecycle-config-list-filters-by-name-and-app-type."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "studio-lifecycle-config-list-filters-by-name-and-app-type"
GROUP = "studio-lifecycle-config"
SERVICES = ["sagemaker"]


def _listed(sm, **filters) -> dict:
    """Every listed configuration matching ``filters``, keyed by name, across all pages."""
    found = {}
    for page in sm.get_paginator("list_studio_lifecycle_configs").paginate(**filters):
        for item in page["StudioLifecycleConfigs"]:
            found[item["StudioLifecycleConfigName"]] = item
    return found


def _poll(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds, within the time the runner has left."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(20.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _remover(sm, name: str):
    def undo() -> None:
        try:
            sm.delete_studio_lifecycle_config(StudioLifecycleConfigName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    return undo


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """NameContains returns every configuration whose name holds the substring, AppTypeEquals narrows
    that to one app type, and a deleted configuration leaves the listing while its sibling stays.
    """
    sm = ctx.client("sagemaker")
    stem = ctx.unique_name("sim2real-slcl-")
    lab = f"{stem}-lab"
    server = f"{stem}-srv"
    arns = {}
    for name, app_type in ((lab, "JupyterLab"), (server, "JupyterServer")):
        resp = sm.create_studio_lifecycle_config(
            StudioLifecycleConfigName=name,
            StudioLifecycleConfigContent=base64.b64encode(f"#!/bin/bash\necho {app_type}\n".encode()).decode(),
            StudioLifecycleConfigAppType=app_type,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_remover(sm, name))
        arns[name] = resp["StudioLifecycleConfigArn"]
        assert arns[name].startswith("arn:aws") and arns[name].endswith(
            f":studio-lifecycle-config/{name}"
        ), f"Create returned an ARN of unexpected shape: {arns[name]!r}"

    both = _poll(
        ctx, lambda: _listed(sm, NameContains=stem), lambda v: set(v) == {lab, server},
        "NameContains listing both configurations",
    )
    for name, app_type in ((lab, "JupyterLab"), (server, "JupyterServer")):
        row = both[name]
        assert row["StudioLifecycleConfigArn"] == arns[name], (
            f"listed ARN for {name!r} is {row['StudioLifecycleConfigArn']!r}"
        )
        assert row["StudioLifecycleConfigAppType"] == app_type, (
            f"listed app type for {name!r} is {row['StudioLifecycleConfigAppType']!r}"
        )

    lab_only = _listed(sm, NameContains=stem, AppTypeEquals="JupyterLab")
    assert set(lab_only) == {lab}, (
        f"AppTypeEquals=JupyterLab listed {sorted(lab_only)!r}, expected only the JupyterLab one"
    )
    server_only = _listed(sm, NameContains=stem, AppTypeEquals="JupyterServer")
    assert set(server_only) == {server}, (
        f"AppTypeEquals=JupyterServer listed {sorted(server_only)!r}, expected only the JupyterServer one"
    )

    sm.delete_studio_lifecycle_config(StudioLifecycleConfigName=lab)
    after = _poll(
        ctx, lambda: _listed(sm, NameContains=stem), lambda v: lab not in v,
        "the deleted configuration leaving the listing",
    )
    assert set(after) == {server}, f"after deleting one, the listing held {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
