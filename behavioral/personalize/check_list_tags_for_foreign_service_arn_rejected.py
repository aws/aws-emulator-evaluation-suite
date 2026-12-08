"""list-tags-for-foreign-service-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-foreign-service-arn-rejected"
GROUP = "tag-lookup"
SERVICES = ["personalize"]

_ACTIVE_WAIT_S = 300
_GONE_WAIT_S = 300
_ARN_PATTERN = r"arn:([a-z\d-]+):personalize:.*:.*:.+"


def _bounded(ctx, wanted_s: float) -> float:
    """The wait ``wanted_s`` capped by what is left of the check's budget, with a floor."""
    left = ctx.time_left()
    if left is None:
        return wanted_s
    return max(30.0, min(wanted_s, left - 20.0))


def _error(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _group_status(pz, group_arn: str) -> str:
    try:
        return pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _until(read, wanted: str, budget_s: float, label: str) -> None:
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        status = read()
        if status == wanted:
            return
        if status == "CREATE FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{label} is {status!r}, never {wanted!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _drop_group(ctx, pz, group_arn: str) -> None:
    try:
        pz.delete_dataset_group(datasetGroupArn=group_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _until(lambda: _group_status(pz, group_arn), "GONE", _bounded(ctx, _GONE_WAIT_S), "deleted dataset group")


def _tag_map(pz, arn: str) -> dict:
    return {t["tagKey"]: t["tagValue"] for t in pz.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource refuses an ARN of another service as failing the Personalize ARN
    pattern, while the call naming the caller's own dataset group lists exactly its tags.
    """
    pz = ctx.client("personalize")
    name = ctx.unique_name("sim2real-behav-pz-tagged-")
    created_with = {"owner": "ranking", "tier": "bronze"}
    group_arn = pz.create_dataset_group(
        name=name, tags=[{"tagKey": k, "tagValue": v} for k, v in created_with.items()]
    )["datasetGroupArn"]
    ctx.on_cleanup(lambda: _drop_group(ctx, pz, group_arn))
    _until(lambda: _group_status(pz, group_arn), "ACTIVE", _bounded(ctx, _ACTIVE_WAIT_S), "dataset group")

    before = _tag_map(pz, group_arn)
    assert before == created_with, f"the dataset group lists tags {before!r}, expected {created_with!r}"

    foreign = f"arn:aws:s3:::{name}"
    code, message = _error(lambda: pz.list_tags_for_resource(resourceArn=foreign))
    assert code == "ValidationException", f"an S3 ARN given to ListTagsForResource was refused with {code!r}"
    # The refusal names the member and its pattern but leaves the rejected value out.
    expected = (
        "1 validation error detected: Value at 'resourceArn' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_ARN_PATTERN}"
    )
    assert message == expected, f"unexpected refusal message {message!r}"

    after = _tag_map(pz, group_arn)
    assert after == created_with, f"after the refusal the dataset group lists tags {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
