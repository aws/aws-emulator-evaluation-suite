"""get-tag-keys-invalid-pagination-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-tag-keys-invalid-pagination-token-rejected"
GROUP = "overly-permissive"
SERVICES = ["resourcegroupstaggingapi"]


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


def _every_key(rgt) -> set[str]:
    """All tag keys GetTagKeys reports, following each token it hands back."""
    keys, token = set(), None
    while True:
        page = rgt.get_tag_keys(**({"PaginationToken": token} if token else {}))
        keys.update(page["TagKeys"])
        token = page.get("PaginationToken")
        if not token:
            return keys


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
    """GetTagKeys pages through to a key the check put on its own queue, and refuses a
    PaginationToken it never issued with InvalidParameterException naming that token.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetTagKeys.html
    """
    sqs = ctx.client("sqs")
    rgt = ctx.client("resourcegroupstaggingapi")

    key = ctx.unique_name("sim2real-keys-probe-")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-rgt-keys-"),
                           tags={"sim2real": CHECK, key: "present"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))

    keys = _wait_for(lambda: _every_key(rgt), lambda ks: key in ks,
                     f"GetTagKeys reporting the queue's key {key!r}", 180.0)
    assert key in keys, f"GetTagKeys reported {len(keys)} keys without {key!r}"

    forged = "sim2real-not-a-token"
    got = _refusal(lambda: rgt.get_tag_keys(PaginationToken=forged))
    assert got == ("InvalidParameterException", f"Pagination token is invalid={forged}"), (
        f"GetTagKeys with an unissued token was answered {got!r}, expected InvalidParameterException "
        f"'Pagination token is invalid={forged}'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
