"""list-builds-items-agree-with-describe-build-under-status-filters."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-builds-items-agree-with-describe-build-under-status-filters"
GROUP = "state"
SERVICES = ["gamelift"]

_BUILD_ID = re.compile(r"^build-[a-zA-Z0-9-]+$")
_FIELDS = (
    "BuildArn", "BuildId", "CreationTime", "Name", "OperatingSystem",
    "ServerSdkVersion", "SizeOnDisk", "Status", "Version",
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; a refusal other than the resource's own not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_once_gone(fn, budget_s: float = 60.0):
    """The (code, message) ``fn`` is refused with, reading again while a delete is still landing."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            answer = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            raise AssertionError(f"still readable {budget_s:.0f}s after its delete: {answer!r}")
        time.sleep(2.0)


def _left(ctx) -> float:
    left = ctx.time_left()
    return 600.0 if left is None else left


def _listed(ctx, gl, ids: set, **filters) -> dict:
    """Every ListBuilds item among ``ids``, paging to the last token within the check's time."""
    found, token = {}, None
    while _left(ctx) > 30.0:
        page = gl.list_builds(**filters, **({"NextToken": token} if token else {}))
        found.update({b["BuildId"]: b for b in page["Builds"] if b["BuildId"] in ids})
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"ListBuilds {filters!r} still paging when the check ran out of time")


def _view(build: dict) -> dict:
    return {k: build.get(k) for k in _FIELDS}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each build, the ListBuilds item and DescribeBuild agree on all nine Build members; a
    Status filter keeps or drops the build by its status, and a deleted build leaves both reads.
    """
    gl = ctx.client("gamelift")
    specs = [
        {"Name": ctx.unique_name("sim2real-lb-al-"), "Version": "4.1.0",
         "OperatingSystem": "AMAZON_LINUX_2023", "ServerSdkVersion": "5.2.0"},
        {"Name": ctx.unique_name("sim2real-lb-win-"), "Version": "0.9-beta",
         "OperatingSystem": "WINDOWS_2022", "ServerSdkVersion": "5.1.0"},
    ]
    ids = []
    for spec in specs:
        build = gl.create_build(Tags=[{"Key": "sim2real", "Value": CHECK}], **spec)["Build"]
        build_id = build["BuildId"]
        ctx.on_cleanup(_teardown(lambda b=build_id: gl.delete_build(BuildId=b), "NotFoundException"))
        ids.append(build_id)
        assert _BUILD_ID.match(build_id), f"CreateBuild answered a BuildId shaped {build_id!r}"
        arn_shape = rf"arn:[^:]+:gamelift:{re.escape(ctx.region)}:{ctx.account}:build/{re.escape(build_id)}"
        assert re.fullmatch(arn_shape, build["BuildArn"]), (
            f"BuildArn {build['BuildArn']!r} does not name build {build_id} in this account and Region"
        )

    described = {b: gl.describe_build(BuildId=b)["Build"] for b in ids}
    for spec, build_id in zip(specs, ids):
        sent = {k: described[build_id].get(k) for k in spec}
        assert sent == spec, f"DescribeBuild read {sent!r}, CreateBuild sent {spec!r}"
        state = (described[build_id]["Status"], described[build_id]["SizeOnDisk"])
        assert state == ("INITIALIZED", 0), f"a build with no upload reads (Status, SizeOnDisk) {state!r}"

    stop = time.monotonic() + min(60.0, _left(ctx) - 60.0)
    while True:
        initialized = _listed(ctx, gl, set(ids), Status="INITIALIZED")
        if set(initialized) == set(ids) or time.monotonic() > stop:
            break
        time.sleep(2.0)
    for build_id in ids:
        assert build_id in initialized, f"ListBuilds(Status=INITIALIZED) never listed a new build: {initialized!r}"
        assert _view(initialized[build_id]) == _view(described[build_id]), (
            f"ListBuilds item {_view(initialized[build_id])!r} differs from DescribeBuild "
            f"{_view(described[build_id])!r}"
        )

    unfiltered = _listed(ctx, gl, set(ids))
    assert {b: _view(v) for b, v in unfiltered.items()} == {b: _view(described[b]) for b in ids}, (
        f"unfiltered ListBuilds read {unfiltered!r}"
    )
    ready = _listed(ctx, gl, set(ids), Status="READY")
    assert ready == {}, f"ListBuilds(Status=READY) listed INITIALIZED builds: {sorted(ready)!r}"

    dropped, kept = ids
    gl.delete_build(BuildId=dropped)
    got = _refused_once_gone(lambda: gl.describe_build(BuildId=dropped))
    assert got == ("NotFoundException", f"Build ({dropped}) not found"), f"DescribeBuild after delete: {got!r}"
    stop = time.monotonic() + min(60.0, _left(ctx) - 60.0)
    while True:
        after = _listed(ctx, gl, set(ids), Status="INITIALIZED")
        if dropped not in after or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert sorted(after) == [kept], f"after one delete ListBuilds(Status=INITIALIZED) lists {sorted(after)!r}"
    assert _view(after[kept]) == _view(described[kept]), f"the kept build now lists as {after[kept]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
