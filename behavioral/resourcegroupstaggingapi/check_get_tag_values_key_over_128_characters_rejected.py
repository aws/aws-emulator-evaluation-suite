"""get-tag-values-key-over-128-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-tag-values-key-over-128-characters-rejected"
GROUP = "overly-permissive"
SERVICES = ["resourcegroupstaggingapi"]

# The documented maximum length of a tag key, a fixed API constant.
_KEY_MAX = 128


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _values_for(rgt, key: str) -> set[str]:
    """Every value GetTagValues reports for ``key``, across all pages."""
    values, token = set(), None
    while True:
        page = rgt.get_tag_values(Key=key, **({"PaginationToken": token} if token else {}))
        values.update(page["TagValues"])
        token = page.get("PaginationToken")
        if not token:
            return values


def _wait_for(read, done, what: str, budget_s: float):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetTagValues returns the value of a 128-character key on the check's queue, and refuses
    the 129-character key with ValidationException: 128 is the longest key it takes.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetTagValues.html
    """
    sqs = ctx.client("sqs")
    rgt = ctx.client("resourcegroupstaggingapi")

    stem = ctx.unique_name("sim2real-longkey-")
    long_key = (stem + "-" * _KEY_MAX)[:_KEY_MAX]
    assert len(long_key) == _KEY_MAX, f"built a key of {len(long_key)} characters, expected {_KEY_MAX}"
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-rgt-vals-"),
                           tags={"sim2real": CHECK, long_key: "at-the-limit"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))

    values = _wait_for(lambda: _values_for(rgt, long_key), lambda vs: vs == {"at-the-limit"},
                       f"GetTagValues for the {_KEY_MAX}-character key returning 'at-the-limit'", 180.0)
    assert values == {"at-the-limit"}, f"GetTagValues gave {sorted(values)!r}, expected ['at-the-limit']"

    too_long = long_key + "x"
    got = _refusal(lambda: rgt.get_tag_values(Key=too_long))
    expected = (
        f"1 validation error detected: Value '{too_long}' at 'key' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_KEY_MAX}"
    )
    assert got == ("ValidationException", expected), (
        f"GetTagValues with a {len(too_long)}-character key was answered {got!r}, expected "
        f"ValidationException {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
