"""untag-resource-tag-key-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-length-bounds-rejected"
GROUP = "tagging"
SERVICES = ["dynamodb"]

_SHORT_KEY = "q"
_LONG_KEY = "L" * 128


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` and wait until it is gone; not-found means already deleted."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _tag_keys(ddb, arn: str) -> set[str]:
    keys: set[str] = set()
    kwargs = {"ResourceArn": arn}
    while True:
        page = ddb.list_tags_of_resource(**kwargs)
        keys.update(t["Key"] for t in page.get("Tags", []))
        if not page.get("NextToken"):
            return keys
        kwargs["NextToken"] = page["NextToken"]


def _await_keys(ddb, arn: str, want: set[str], budget_s: float = 90.0) -> set[str]:
    """Poll ListTagsOfResource until it reports exactly ``want``; tagging converges lazily."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_keys(ddb, arn)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"tag keys settled on {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(3)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource with an empty tag key or a 129-character key is refused with
    ValidationException and removes nothing; untagging 1- and 128-character keys succeeds.
    """
    ddb = ctx.client("dynamodb")
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-untag-")
    arn = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": _SHORT_KEY, "Value": "short"},
            {"Key": _LONG_KEY, "Value": "long"},
        ],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    every = {"sim2real", _SHORT_KEY, _LONG_KEY}
    _await_keys(ddb, arn, every)

    empty = _refusal(lambda: raw.untag_resource(ResourceArn=arn, TagKeys=[""]))
    want_empty = ("ValidationException", "The Tag Key provided is invalid, Key: ")
    assert empty == want_empty, f"untagging an empty key answered {empty!r}, expected {want_empty!r}"

    over = "L" * 129
    too_long = _refusal(lambda: raw.untag_resource(ResourceArn=arn, TagKeys=[over]))
    want_long = ("ValidationException", f"The Tag Key provided is invalid, Key: {over}")
    assert too_long == want_long, (
        f"untagging a 129-char key answered {too_long!r}, expected {want_long!r}"
    )

    after_refusals = _tag_keys(ddb, arn)
    assert after_refusals == every, (
        f"the refused untags changed the tag keys to {sorted(after_refusals)!r}"
    )

    ddb.untag_resource(ResourceArn=arn, TagKeys=[_SHORT_KEY, _LONG_KEY])
    _await_keys(ddb, arn, {"sim2real"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
