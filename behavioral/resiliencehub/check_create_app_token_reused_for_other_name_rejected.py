"""create-app-token-reused-for-other-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-app-token-reused-for-other-name-rejected"
GROUP = "idempotency"
SERVICES = ["resiliencehub"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless the delete succeeded or the app is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn raises; a call that succeeds is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _apps_named(ctx, rh, name: str) -> list[dict]:
    """Every app summary ListApps returns for one exact name, across all pages."""
    found, token = [], None
    while (ctx.time_left() or 900.0) > 20:
        kw = {"name": name}
        if token:
            kw["nextToken"] = token
        page = rh.list_apps(**kw)
        found.extend(a for a in page["appSummaries"] if a["name"] == name)
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError(f"ListApps for {name!r} was still paging when the budget ran out")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateApp replayed with its clientToken returns the same app, while the same token on a
    different name is refused with ConflictException and creates nothing; a fresh token on the
    taken name is refused too.
    """
    rh = ctx.client("resiliencehub")
    name = ctx.unique_name("sim2real-rh-idem-")
    other = ctx.unique_name("sim2real-rh-idem-alt-")
    token = ctx.unique_name("idem-")
    labels = {"sim2real": CHECK}

    first = rh.create_app(name=name, clientToken=token, tags=labels)["app"]
    app_arn = first["appArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True),
                             "ResourceNotFoundException"))
    assert first["name"] == name, f"CreateApp answered name {first['name']!r}, sent {name!r}"
    app_form = rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/{_UUID}"
    assert re.fullmatch(app_form, app_arn), (
        f"CreateApp answered an appArn of length {len(app_arn)} outside the form app/<uuid> "
        "under this Region and account"
    )

    replay = rh.create_app(name=name, clientToken=token, tags=labels)["app"]
    assert replay["appArn"] == app_arn, (
        "replaying CreateApp with the same token and body answered a different app ARN"
    )
    assert replay["creationTime"] == first["creationTime"], (
        f"the replay reports creationTime {replay['creationTime']!r}, the original "
        f"{first['creationTime']!r}: it made a second app instead of returning the first"
    )

    # A stray success would mint an app under the other name: register its removal first.
    def _drop_other() -> None:
        for summary in _apps_named(ctx, rh, other):
            rh.delete_app(appArn=summary["appArn"], forceDelete=True)

    ctx.on_cleanup(_teardown(_drop_other, "ResourceNotFoundException"))
    got = _refusal(lambda: rh.create_app(name=other, clientToken=token, tags=labels))
    assert got == (
        "ConflictException",
        f"Got two different request with the same token: {token}, please use a different token",
    ), f"the same token on a different name answered {got!r}"

    taken = _refusal(
        lambda: rh.create_app(name=name, clientToken=ctx.unique_name("idem-"), tags=labels)
    )
    assert taken == ("ConflictException", "Resource with provided properties already exists"), (
        f"a fresh token on the existing name answered {taken!r}"
    )

    same = _apps_named(ctx, rh, name)
    for _ in range(15):  # a list read after the create converges; it is polled, not graded
        if same:
            break
        time.sleep(2)
        same = _apps_named(ctx, rh, name)
    assert [a["appArn"] for a in same] == [app_arn], (
        f"ListApps holds {len(same)} app(s) named like the original, expected exactly the one created"
    )
    # Read only once the listing shows the original app, so a lagging list cannot hide a stray.
    stray = _apps_named(ctx, rh, other)
    assert stray == [], f"the refused request still created {len(stray)} app(s) under its name"
    described = rh.describe_app(appArn=app_arn)["app"]
    assert described["name"] == name and described["status"] == "Active", (
        f"DescribeApp reads name {described['name']!r} status {described['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
