"""list-applications-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["codedeploy"]

_BAD_TOKEN_MESSAGE = "Invalid continuation token. The token does not correspond to a valid request."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _all_names(cd) -> list[str]:
    """Every application name, following nextToken to the end."""
    names: list[str] = []
    params: dict = {}
    while True:
        page = cd.list_applications(**params)
        names.extend(page.get("applications", []))
        token = page.get("nextToken")
        if not token:
            return names
        params = {"nextToken": token}


def _until(cond, what: str, *, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = cond()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListApplications refuses a nextToken it never issued with InvalidNextTokenException, while
    following its own tokens lists each of the caller's applications exactly once.
    """
    cd = ctx.client("codedeploy")

    names = []
    for _ in range(2):
        name = ctx.unique_name("sim2real-cdlist-")
        cd.create_application(
            applicationName=name, computePlatform="Server",
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: cd.delete_application(applicationName=n),
                      "ApplicationDoesNotExistException")
        )
        names.append(name)

    listed = _until(
        lambda: (lambda got: got if all(n in got for n in names) else None)(_all_names(cd)),
        "both applications to be listed",
    )
    for name in names:
        assert listed.count(name) == 1, (
            f"the paged listing holds {name!r} {listed.count(name)} times, expected once"
        )

    got = _refusal(lambda: cd.list_applications(nextToken="page-marker-this-caller-never-received"))
    assert got == ("InvalidNextTokenException", _BAD_TOKEN_MESSAGE), (
        f"an unissued nextToken was answered with {got!r}"
    )

    # The same listing without the forged token still serves both applications.
    relisted = _all_names(cd)
    missing = [n for n in names if n not in relisted]
    assert not missing, f"after the refusal the listing lost {missing!r}"

    cd.delete_application(applicationName=names[0])
    after = _until(
        lambda: (lambda got: got if names[0] not in got else None)(_all_names(cd)),
        "the deleted application to leave the listing",
    )
    assert names[1] in after, (
        f"deleting {names[0]!r} also dropped {names[1]!r} from the listing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
