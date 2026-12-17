"""get-resources-duplicate-arn-in-list-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resources-duplicate-arn-in-list-rejected"
GROUP = "rejection"
SERVICES = ["resourcegroupstaggingapi"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _settle(ctx, probe, done, what: str, cap_s: float = 180.0):
    """Poll ``probe`` until ``done`` holds on its answer; raise quoting the last answer."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    last = probe()
    while not done(last):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {cap:.0f}s; last answer {last!r}")
        time.sleep(2.0)
        last = probe()
    return last


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetResources refuses a ResourceARNList naming one ARN twice with InvalidParameterException,
    while the same ARNs listed once each return both tagged queues.
    """
    sqs = ctx.client("sqs")
    rgt = ctx.client("resourcegroupstaggingapi")

    arns = []
    for prefix in ("sim2real-rgt-dupa-", "sim2real-rgt-dupb-"):
        name = ctx.unique_name(prefix)
        url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
        ctx.on_cleanup(
            _teardown(
                lambda u=url: sqs.delete_queue(QueueUrl=u),
                "AWS.SimpleQueueService.NonExistentQueue",
            )
        )
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
            "QueueArn"
        ]
        assert arn.startswith("arn:") and arn.endswith(f":{name}"), (
            f"GetQueueAttributes returned a QueueArn of unexpected shape: {arn!r}"
        )
        arns.append(arn)
    first, second = arns

    def lookup(arn_list):
        page = rgt.get_resources(ResourceARNList=arn_list)
        return {m["ResourceARN"]: m["Tags"] for m in page["ResourceTagMappingList"]}

    control = _settle(
        ctx, lambda: lookup([first, second]), lambda m: set(m) == {first, second},
        "the two queues in an ARN-list query",
    )
    assert control == {
        first: [{"Key": "sim2real", "Value": CHECK}],
        second: [{"Key": "sim2real", "Value": CHECK}],
    }, f"the ARN-list query with each queue once returned {control!r}"

    code, message, status = _refusal(
        lambda: rgt.get_resources(ResourceARNList=[first, second, first])
    )
    assert code == "InvalidParameterException", (
        f"a ResourceARNList naming {first!r} twice gave {code!r} ({message!r}), expected "
        f"InvalidParameterException"
    )
    assert message == f"{first} is a duplicate, please input unique resources.", (
        f"the duplicate-ARN refusal said {message!r}"
    )
    assert status == 400, f"the duplicate-ARN refusal came back with HTTP {status!r}, expected 400"

    again = lookup([second, first])
    assert set(again) == {first, second}, (
        f"after the refusal, the deduplicated list in another order returned {sorted(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
