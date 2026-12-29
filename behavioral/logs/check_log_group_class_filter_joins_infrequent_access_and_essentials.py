"""log-group-class-filter-joins-infrequent-access-and-essentials."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-group-class-filter-joins-infrequent-access-and-essentials"
GROUP = "log-classes"
SERVICES = ["logs"]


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


def _described(logs, prefix: str, **extra) -> dict:
    """``{name: logGroupClass}`` of every group under ``prefix``, paged to the end."""
    out = {}
    for page in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=prefix, **extra
    ):
        for g in page["logGroups"]:
            out[g["logGroupName"]] = g.get("logGroupClass")
    return out


def _listed(logs, token: str, **extra) -> dict:
    """``{name: logGroupClass}`` from ListLogGroups for names holding ``token``, paged to the end."""
    out, kwargs = {}, {}
    while True:
        page = logs.list_log_groups(logGroupNamePattern=token, **extra, **kwargs)
        for g in page["logGroups"]:
            out[g["logGroupName"]] = g.get("logGroupClass")
        if not page.get("nextToken"):
            return out
        kwargs = {"nextToken": page["nextToken"]}


def _until(read, want, budget_s: float) -> object:
    """Re-read until ``read()`` equals ``want``; raise quoting the last answer at the deadline."""
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"expected {want!r}, the last read was {got!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A logGroupClass filter of INFREQUENT_ACCESS or of ESSENTIALS returns the Infrequent Access and
    Essentials groups together and never the STANDARD one, on DescribeLogGroups and ListLogGroups.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeLogGroups.html
    """
    logs = ctx.client("logs")
    token = ctx.unique_name("lgc")[-12:]
    stem = f"/sim2real/{token}"
    names = {cls: f"{stem}/{cls.lower()}" for cls in ("INFREQUENT_ACCESS", "ESSENTIALS", "STANDARD")}
    for cls, name in names.items():
        logs.create_log_group(logGroupName=name, logGroupClass=cls, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=name: logs.delete_log_group(logGroupName=n),
                                 "ResourceNotFoundException"))

    ia, es, std = names["INFREQUENT_ACCESS"], names["ESSENTIALS"], names["STANDARD"]
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60))
    # Infrequent Access is being renamed Essentials; a read may carry either name for it.
    reduced = {"INFREQUENT_ACCESS", "ESSENTIALS"}
    _until(lambda: set(_described(logs, stem)), set(names.values()), budget)
    classes = _described(logs, stem)
    assert classes[std] == "STANDARD", f"the STANDARD group reads back as {classes[std]!r}"
    assert classes[es] == "ESSENTIALS", f"the ESSENTIALS group reads back as {classes[es]!r}"
    assert classes[ia] in reduced, f"the INFREQUENT_ACCESS group reads back as {classes[ia]!r}"
    joined = {ia: classes[ia], es: classes[es]}

    _until(lambda: _listed(logs, token), {**joined, std: "STANDARD"}, budget)
    want = {"INFREQUENT_ACCESS": joined, "ESSENTIALS": joined, "STANDARD": {std: "STANDARD"}}

    def filtered() -> dict:
        got = {}
        for cls in want:
            got[f"describe {cls}"] = _described(logs, stem, logGroupClass=cls)
            got[f"list {cls}"] = _listed(logs, token, logGroupClass=cls)
        return got

    # The class-filtered view can trail the unfiltered one for a new group.
    expected = {f"{api} {cls}": v for cls, v in want.items() for api in ("describe", "list")}
    _until(filtered, expected, budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
