"""list-test-grid-projects-next-token-walks-every-project-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-test-grid-projects-next-token-walks-every-project-once"
GROUP = "test-grid-listing"
SERVICES = ["devicefarm"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _walk(ctx, df) -> tuple[list[str], list[dict]]:
    """Follow nextToken one project per page; returns every arn seen and each page's shape."""
    arns: list[str] = []
    pages: list[dict] = []
    token = None
    while True:
        left = ctx.time_left()
        if left is not None and left < 60:
            raise AssertionError(f"listing still had pages after {len(pages)} pages")
        kwargs = {"maxResult": 1}
        if token:
            kwargs["nextToken"] = token
        page = df.list_test_grid_projects(**kwargs)
        items = page.get("testGridProjects", [])
        token = page.get("nextToken")
        arns.extend(p["arn"] for p in items)
        pages.append({"size": len(items), "more": bool(token)})
        if not token:
            return arns, pages


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListTestGridProjects with maxResult 1 returns a nextToken that, followed, yields every
    project exactly once; a deleted project leaves the walk and reads as not found, and a forged
    token is refused.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_ListTestGridProjects.html
    """
    df = ctx.client("devicefarm")
    own: list[str] = []
    for _ in range(3):
        name = ctx.unique_name("sim2real-tgp-page-")
        arn = df.create_test_grid_project(name=name)["testGridProject"]["arn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: df.delete_test_grid_project(projectArn=a), "NotFoundException"
        ))
        shape = (
            rf"arn:aws[a-z-]*:devicefarm:{re.escape(ctx.region)}:{ctx.account}"
            rf":testgrid-project:{_UUID}"
        )
        assert re.fullmatch(shape, arn), f"CreateTestGridProject answered an arn of shape {arn!r}"
        own.append(arn)

    # A new project reaches the listing after its create returns: walk again until all show.
    deadline, pause = time.monotonic() + 45, 1.0
    while True:
        arns, pages = _walk(ctx, df)
        missing = [a for a in own if a not in arns]
        if not missing:
            break
        assert time.monotonic() < deadline, (
            f"{len(missing)} of the 3 created projects never appeared on any page within 45 s"
        )
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert all(p["size"] <= 1 for p in pages), f"a page exceeded maxResult 1: {pages!r}"
    assert pages[0]["more"], f"the first one-item page carried no nextToken: {pages[0]!r}"
    dupes = sorted({a for a in arns if arns.count(a) > 1})
    assert not dupes, f"{len(dupes)} project(s) appeared on more than one page"

    gone = own[0]
    df.delete_test_grid_project(projectArn=gone)
    deadline, pause = time.monotonic() + 45, 1.0
    while True:
        arns, _ = _walk(ctx, df)
        if gone not in arns:
            break
        assert time.monotonic() < deadline, "a deleted project was still listed after 45 s"
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert all(a in arns for a in own[1:]), "a project that was not deleted left the listing"
    deadline, pause = time.monotonic() + 30, 1.0
    while True:  # a delete can reach the read path after it leaves the listing
        try:
            df.get_test_grid_project(projectArn=gone)
        except ClientError as exc:
            dead = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < deadline, "the deleted project could still be read after 30 s"
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    missing_read = ("NotFoundException", f"The provided resource does not exist: {gone}")
    assert dead == missing_read, f"reading the deleted project gave {dead!r}"

    forged = "sim2real-forged-token"
    code, message = _refusal(lambda: df.list_test_grid_projects(maxResult=1, nextToken=forged))
    expected = (
        "ArgumentException", f"The provided nextToken is not valid for this request: {forged}"
    )
    assert (code, message) == expected, (
        f"a forged nextToken gave {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
