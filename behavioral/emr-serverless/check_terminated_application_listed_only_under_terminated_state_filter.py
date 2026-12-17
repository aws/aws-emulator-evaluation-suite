"""terminated-application-listed-only-under-terminated-state-filter."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminated-application-listed-only-under-terminated-state-filter"
GROUP = "application-lifecycle"
SERVICES = ["emr-serverless"]

_LABEL = "emr-7.9.0"


def _listed(emrs, **filters) -> set[str]:
    """Application ids ListApplications returns for ``filters``, every page read."""
    found: set[str] = set()
    for page in emrs.get_paginator("list_applications").paginate(**filters):
        found.update(a["id"] for a in page["applications"])
    return found


def _settle(read, done, budget_s: float):
    """Re-read every 2 s until ``done(value)``; raise with the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _retire(emrs, app_id: str) -> None:
    """Delete the application unless it already reads TERMINATED; a failed delete raises."""
    try:
        state = emrs.get_application(applicationId=app_id)["application"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state != "TERMINATED":
        emrs.delete_application(applicationId=app_id)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deleted application leaves the default ListApplications answer and the CREATED filter, yet
    a TERMINATED filter still returns it, with GetApplication reporting TERMINATED.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/applications.html
    """
    emrs = ctx.client("emr-serverless")
    name = ctx.unique_name("sim2real-emrs-tomb-")

    app_id = emrs.create_application(
        name=name, releaseLabel=_LABEL, type="SPARK",
        autoStartConfiguration={"enabled": False}, tags={"sim2real": name},
    )["applicationId"]
    ctx.on_cleanup(lambda aid=app_id: _retire(emrs, aid))
    assert re.fullmatch(r"[0-9a-z]{1,64}", app_id), f"applicationId {app_id!r} off its model pattern"

    budget = ctx.time_left()
    budget = 240.0 if budget is None else max(30.0, min(240.0, budget - 60.0))
    _settle(lambda: emrs.get_application(applicationId=app_id)["application"]["state"],
            lambda s: s == "CREATED", budget)
    live = _settle(lambda: (_listed(emrs), _listed(emrs, states=["CREATED"])),
                   lambda pair: app_id in pair[0] and app_id in pair[1], budget)
    assert app_id in live[0] and app_id in live[1], "control: the CREATED application is listed"
    before_terminated = _listed(emrs, states=["TERMINATED"])
    assert app_id not in before_terminated, (
        "a CREATED application was returned under the TERMINATED filter"
    )

    emrs.delete_application(applicationId=app_id)
    state = _settle(lambda: emrs.get_application(applicationId=app_id)["application"]["state"],
                    lambda s: s == "TERMINATED", budget)
    assert state == "TERMINATED", f"GetApplication after delete reported {state!r}"

    default_ids, created_ids, terminated_ids = _settle(
        lambda: (_listed(emrs), _listed(emrs, states=["CREATED"]),
                 _listed(emrs, states=["TERMINATED"])),
        lambda t: app_id not in t[0] and app_id not in t[1] and app_id in t[2], budget,
    )
    assert app_id not in default_ids, "the deleted application still appears in the default listing"
    assert app_id not in created_ids, "the deleted application still appears under CREATED"
    assert app_id in terminated_ids, "the deleted application is missing under the TERMINATED filter"

    row = [a for page in emrs.get_paginator("list_applications").paginate(states=["TERMINATED"])
           for a in page["applications"] if a["id"] == app_id]
    assert len(row) == 1, f"expected one TERMINATED row for the deleted application, got {len(row)}"
    assert (row[0]["name"], row[0]["state"], row[0]["releaseLabel"]) == (name, "TERMINATED", _LABEL), (
        f"TERMINATED row reads {(row[0]['name'], row[0]['state'], row[0]['releaseLabel'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
