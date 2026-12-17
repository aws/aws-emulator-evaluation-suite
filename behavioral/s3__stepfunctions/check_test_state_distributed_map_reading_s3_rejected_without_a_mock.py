"""test-state-distributed-map-reading-s3-rejected-without-a-mock."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-distributed-map-reading-s3-rejected-without-a-mock"
GROUP = "test-state"
SERVICES = ["s3", "stepfunctions"]

# What a freshly created role answers until IAM has propagated its trust, grant and keys.
_ROLE_NOT_READY = (
    "AccessDenied",
    "is not authorized to assume the provided role",
    "The AWS Access Key Id you provided does not exist in our records",
)
_ITEMS = [{"sku": "a-1", "qty": 2}, {"sku": "b-7", "qty": 5}]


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


def _refusal(fn) -> tuple[str, int, str]:
    """(code, status, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"expected TestState to refuse the definition, but it returned {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-teststate-").lower()
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, bucket: str) -> str:
    """A role TestState assumes, allowed to read and write objects of the check's own bucket."""
    name = ctx.unique_name("sim2real-xsvc-teststate-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    shape = re.fullmatch(rf"arn:([\w-]+):iam::{ctx.account}:role/{re.escape(name)}", arn)
    assert shape, f"CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>: {arn!r}"
    partition = shape.group(1)
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:{partition}:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:{partition}:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="own-bucket", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-bucket"), "NoSuchEntity"))
    return arn


def _test_until_role_works(sfn, **kwargs) -> dict:
    """TestState, retried while the new role is not yet assumable or its grant not yet effective."""
    for attempt in range(10):
        try:
            got = sfn.test_state(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        else:
            detail = f"{got.get('error') or ''} {got.get('cause') or ''}"
            pending = any(marker in detail for marker in _ROLE_NOT_READY)
            if got["status"] == "SUCCEEDED" or not pending or attempt == 9:
                return got
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TestState refuses an unmocked Distributed Map with InvalidDefinition, whether it reads its
    items from an S3 object or from its input, and writes no results; a Task state reading the same
    object returns its content, and the S3-reading Map given a mock and its item data succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_TestState.html
    """
    s3 = ctx.client("s3")
    sfn = ctx.client("stepfunctions")
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="input/items.json", Body=json.dumps(_ITEMS).encode(),
                  ContentType="application/json")
    role_arn = _role(ctx, ctx.client("iam"), bucket)

    # Positive control: TestState runs a Task state against S3 itself, reading the object back.
    read_task = {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:s3:getObject",
                 "Parameters": {"Bucket": bucket, "Key": "input/items.json"},
                 "ResultSelector": {"body.$": "$.Body"}, "End": True}
    read = _test_until_role_works(sfn, definition=json.dumps(read_task), roleArn=role_arn, input="{}")
    assert read["status"] == "SUCCEEDED", f"the S3 read under TestState ended {read!r}"
    assert json.loads(json.loads(read["output"])["body"]) == _ITEMS, (
        f"TestState's S3 read returned {read.get('output')!r}, not the object the check wrote"
    )

    reader_map = {
        "Type": "Map",
        "ItemReader": {"Resource": "arn:aws:states:::s3:getObject",
                       "ReaderConfig": {"InputType": "JSON"},
                       "Parameters": {"Bucket": bucket, "Key": "input/items.json"}},
        "ItemProcessor": {"ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                          "StartAt": "Keep", "States": {"Keep": {"Type": "Pass", "End": True}}},
        "ResultWriter": {"Resource": "arn:aws:states:::s3:putObject",
                         "Parameters": {"Bucket": bucket, "Prefix": "results"}},
        "End": True,
    }
    refused = _refusal(lambda: sfn.test_state(definition=json.dumps(reader_map), roleArn=role_arn, input="{}"))
    expected = (
        "InvalidDefinition", 400,
        "TestState API does not support Map or Parallel states. Supported state types include: "
        "[Task, Wait, Pass, Succeed, Fail, Choice]",
    )
    assert refused == expected, f"TestState on the S3-reading Distributed Map gave {refused!r}, expected {expected!r}"

    written = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="results")
               for o in page.get("Contents", [])]
    assert written == [], f"the refused Map still wrote result objects: {written!r}"
    # Control: the same Distributed Map taking the items from its input instead of S3 meets the
    # same refusal, so it is the missing mock that is refused, not the S3 item source.
    inline_map = {k: v for k, v in reader_map.items() if k not in ("ItemReader", "ResultWriter")}
    inline_map["ItemsPath"] = "$.items"
    inline = _refusal(lambda: sfn.test_state(definition=json.dumps(inline_map), roleArn=role_arn,
                                             input=json.dumps({"items": _ITEMS})))
    assert inline == expected, f"TestState on the input-fed Distributed Map gave {inline!r}, expected {expected!r}"

    kept = s3.get_object(Bucket=bucket, Key="input/items.json")["Body"].read()
    assert json.loads(kept) == _ITEMS, f"the item source changed to {kept!r}"

    # The legal neighbour: the identical Map with a mocked result and the item data supplied
    # in place of the S3 read is accepted and passes the mocked result on.
    mocked = sfn.test_state(definition=json.dumps(reader_map), roleArn=role_arn, input="{}",
                            mock={"result": json.dumps({"settled": ["a-1", "b-7"]})},
                            stateConfiguration={"mapItemReaderData": json.dumps(_ITEMS)})
    assert mocked["status"] == "SUCCEEDED", f"the mocked Map ended {mocked!r}"
    assert json.loads(mocked["output"]) == {"settled": ["a-1", "b-7"]}, (
        f"the mocked Map's output was {mocked.get('output')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
