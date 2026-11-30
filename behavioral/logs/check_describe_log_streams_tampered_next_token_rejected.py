"""describe-log-streams-tampered-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-log-streams-tampered-next-token-rejected"
GROUP = "pagination"
SERVICES = ["logs"]

_NOT_FROM_A_LIST_CALL = (
    "InvalidParameterException",
    "Pagination token in request is invalid. Only token from previous list call or null is valid.",
)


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
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _altered(token: str) -> str:
    """The token with its middle character replaced by another token-alphabet character."""
    mid = len(token) // 2
    other = "Z" if token[mid] != "Z" else "Y"
    return token[:mid] + other + token[mid + 1:]


def _names(page) -> list:
    return [s["logStreamName"] for s in page["logStreams"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeLogStreams continues a name-ordered listing with the nextToken it returned, refuses
    that token with one character altered, and the issued token still yields the next stream.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-dls-tok-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"
    ))
    first_name, second_name = "stream-a", "stream-b"
    for name in (first_name, second_name):
        logs.create_log_stream(logGroupName=group, logStreamName=name)

    deadline = time.monotonic() + 60
    while True:
        head = logs.describe_log_streams(logGroupName=group, limit=1)
        if _names(head) == [first_name] and head.get("nextToken"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the first page never listed {first_name!r} with a token: {_names(head)!r}")
        time.sleep(1)
    token = head["nextToken"]

    def resume(tok):
        return logs.describe_log_streams(logGroupName=group, limit=1, nextToken=tok)

    control = resume(token)
    assert _names(control) == [second_name], (
        f"the issued token listed {_names(control)!r}, expected [{second_name!r}]"
    )

    got = _refusal(lambda: resume(_altered(token)))
    assert got == _NOT_FROM_A_LIST_CALL, (
        f"an altered token was refused with {got!r}, expected {_NOT_FROM_A_LIST_CALL!r}"
    )

    after = resume(token)
    assert _names(after) == [second_name], (
        f"after the refusal the issued token listed {_names(after)!r}, expected [{second_name!r}]"
    )
    assert not after.get("nextToken"), "the last stream's page should carry no further token"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
