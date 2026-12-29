"""list-activities-altered-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-activities-altered-next-token-rejected"
GROUP = "activities"
SERVICES = ["stepfunctions"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _alter(token: str) -> str:
    """The token with its middle character swapped for another of the same class."""
    mid = len(token) // 2
    ch = token[mid]
    if ch.isdigit():
        repl = "7" if ch != "7" else "3"
    elif ch.isalpha():
        repl = "Q" if ch != "Q" else "k"
    else:
        mid, repl = 0, ("B" if token[0] != "B" else "C")
    return token[:mid] + repl + token[mid + 1:]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListActivities refuses an issued nextToken with one character changed (InvalidToken), and
    the token as issued still returns the next page, holding an activity the first page did not.
    """
    sfn = ctx.client("stepfunctions")
    for i in range(2):
        name = ctx.unique_name(f"sim2real-actalt{i}-")
        arn = sfn.create_activity(name=name, tags=[{"key": "sim2real", "value": CHECK}])[
            "activityArn"
        ]
        ctx.on_cleanup(
            _teardown(lambda a=arn: sfn.delete_activity(activityArn=a), "ActivityDoesNotExist")
        )
        assert re.fullmatch(
            rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:activity:{re.escape(name)}",
            arn,
        ), f"CreateActivity returned activity ARN {arn!r}"

    # The list is eventually consistent: wait until a one-item page says more follow.
    deadline = time.monotonic() + 120
    while True:
        first = sfn.list_activities(maxResults=1)
        token = first.get("nextToken")
        if token or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(first["activities"]) == 1, f"maxResults=1 returned {len(first['activities'])} items"
    assert token, "a one-item page over at least two activities carried no nextToken"
    assert isinstance(token, str) and 1 <= len(token) <= 1024, (
        f"nextToken is not a string of 1 to 1024 characters: {type(token).__name__} {token!r:.80}"
    )

    forged = _alter(token)
    assert forged != token and len(forged) == len(token), "the altered token equals the issued one"
    got = _refusal(lambda: sfn.list_activities(maxResults=1, nextToken=forged))
    assert got == ("InvalidToken", "Invalid Token: 'Invalid token'"), (
        f"ListActivities answered an altered token with {got!r}"
    )

    second = sfn.list_activities(maxResults=1, nextToken=token)
    assert len(second["activities"]) == 1, (
        f"the issued token then returned {len(second['activities'])} activities, expected 1"
    )
    assert second["activities"][0]["activityArn"] != first["activities"][0]["activityArn"], (
        "the issued token returned the first page's activity again"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
