"""tag-resource-reserved-aws-prefix-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-reserved-aws-prefix-key-rejected"
GROUP = "tagging-discovery"
SERVICES = ["dynamodb", "resourcegroupstaggingapi"]

_INDEX_WAIT_S = 240.0


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DynamoDB no longer describes it; a delete refused while a
    tag update is still applying is retried a bounded number of times."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"TagResource was expected to be refused, but it was accepted: {answer!r}")


def _indexed_tags(rgt, key: str, value: str) -> dict:
    """ARN -> tag map of every dynamodb:table GetResources matches for ``key=value``."""
    out = {}
    pages = rgt.get_paginator("get_resources").paginate(
        TagFilters=[{"Key": key, "Values": [value]}], ResourceTypeFilters=["dynamodb:table"]
    )
    for page in pages:
        for m in page["ResourceTagMappingList"]:
            out[m["ResourceARN"]] = {t["Key"]: t["Value"] for t in m["Tags"]}
    return out


def _poll(read, done, what: str):
    """``read()`` once ``done`` holds for it; tagging reads are eventually consistent."""
    deadline = time.monotonic() + _INDEX_WAIT_S
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what} did not settle in {_INDEX_WAIT_S}s: {value!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a key under the reserved aws: prefix and stores nothing, while the
    neighbouring key aws-<name> is accepted and reaches the tagging API's GetResources index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Tagging.html
    """
    ddb = ctx.client("dynamodb")
    rgt = ctx.client("resourcegroupstaggingapi")
    name = ctx.unique_name("sim2real-xsvc-awstag-")
    stem = name.rsplit("-", 1)[-1]

    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    legal_key = f"aws-{stem}"
    ddb.tag_resource(ResourceArn=arn, Tags=[{"Key": legal_key, "Value": name}])
    index = _poll(
        lambda: _indexed_tags(rgt, legal_key, name),
        lambda got: arn in got,
        "GetResources for the accepted key",
    )
    assert list(index) == [arn] and index[arn].get(legal_key) == name, (
        f"GetResources for {legal_key}={name} returned {len(index)} resource(s) with tags "
        f"{index.get(arn)!r}; expected the table alone carrying it"
    )

    reserved_key = f"aws:{stem}"
    code, message = _refusal(
        lambda: ddb.tag_resource(ResourceArn=arn, Tags=[{"Key": reserved_key, "Value": name}])
    )
    head, sep, named_key = message.rpartition("Key: ")
    assert (code, head + sep) == (
        "ValidationException",
        "Tag Key cannot be prefixed with aws:, Key: ",
    ), f"TagResource with an aws: prefixed key answered {code!r}: {message!r}"
    assert named_key == reserved_key, "the refusal names a key other than the one requested"

    # A tag written after the refusal bounds both reads: once it shows, a stored refused tag would too.
    marker_key = f"aws-{stem}-after"
    ddb.tag_resource(ResourceArn=arn, Tags=[{"Key": marker_key, "Value": name}])
    native = _poll(
        lambda: {t["Key"]: t["Value"] for t in ddb.list_tags_of_resource(ResourceArn=arn)["Tags"]},
        lambda got: got.get(marker_key) == name,
        "ListTagsOfResource for the tag written after the refusal",
    )
    assert reserved_key not in native, f"the refused key was stored anyway: {sorted(native)!r}"
    after = _poll(
        lambda: _indexed_tags(rgt, marker_key, name),
        lambda got: arn in got,
        "GetResources for the tag written after the refusal",
    )
    assert list(after) == [arn] and reserved_key not in after[arn], (
        f"GetResources for the later tag returned {len(after)} resource(s) with tag keys "
        f"{sorted(after.get(arn, {}))!r}; expected the table alone, without the refused key"
    )
    assert _indexed_tags(rgt, reserved_key, name) == {}, (
        "GetResources filtered on the refused key matched a table"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
