"""get-resources-resource-arn-list-with-page-size-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resources-resource-arn-list-with-page-size-rejected"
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


def _lookup(rgt, arn: str) -> dict:
    """ARN -> tag dict GetResources returns for a one-ARN list."""
    mappings = rgt.get_resources(ResourceARNList=[arn])["ResourceTagMappingList"]
    return {m["ResourceARN"]: {t["Key"]: t["Value"] for t in m["Tags"]} for m in mappings}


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
    """GetResources answers a ResourceARNList lookup, and refuses the same lookup with
    ResourcesPerPage set with InvalidParameterException: an ARN list takes no page size.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html
    """
    sqs = ctx.client("sqs")
    rgt = ctx.client("resourcegroupstaggingapi")

    name = ctx.unique_name("sim2real-rgt-arnlist-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK, "stage": "lookup"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", queue_arn), (
        f"QueueArn {queue_arn!r} does not name queue {name!r} in this account and region"
    )

    # The legal neighbour: the identical ARN list with no page size.
    by_arn = _wait_for(lambda: _lookup(rgt, queue_arn), lambda m: queue_arn in m,
                       "GetResources over the ARN list returning the new queue", 180.0)
    assert by_arn == {queue_arn: {"sim2real": CHECK, "stage": "lookup"}}, (
        f"GetResources over the ARN list returned {by_arn!r}, expected exactly the queue with its two tags"
    )

    got = _refusal(lambda: rgt.get_resources(ResourceARNList=[queue_arn], ResourcesPerPage=10))
    assert got == ("InvalidParameterException", "Page size is not supported with ResourceARNList."), (
        f"ResourceARNList with ResourcesPerPage=10 was answered {got!r}, expected InvalidParameterException "
        f"'Page size is not supported with ResourceARNList.'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
