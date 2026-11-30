"""kinesis-esm-create-rejected-for-a-role-without-the-kinesis-execution-policy."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-create-rejected-for-a-role-without-the-kinesis-execution-policy"
GROUP = "execution-role"
SERVICES = ["kinesis", "lambda"]

_TAG = {"sim2real": "kinesis-esm-execution-policy"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(probe, done, *, timeout_s: float, every_s: float, what: str):
    """Poll ``probe()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {timeout_s}s, last saw {value!r}")
        time.sleep(every_s)


def _new_stream(ctx, kin, label: str, shards: int = 1) -> str:
    """A provisioned stream of the check's own with ``shards`` shards, ACTIVE; returns its ARN."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    kin.create_stream(
        StreamName=name, ShardCount=shards, StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=_TAG
    )
    ctx.on_cleanup(
        _teardown(lambda: kin.delete_stream(StreamName=name), "ResourceNotFoundException")
    )
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _create_mapping(lam, **kwargs) -> str:
    """CreateEventSourceMapping once the stream-read grant has propagated; returns its UUID."""
    for attempt in range(10):
        try:
            return lam.create_event_source_mapping(**kwargs)["UUID"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _retire_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until Lambda no longer knows it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    for _ in range(20):
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(3)
    raise AssertionError("mapping still present 60s after its delete")


def _managed_role(ctx, iam, policy_arn: str) -> str:
    """A Lambda execution role holding only the managed ``policy_arn``; returns the role name."""
    name = ctx.unique_name("sim2real-xsvc-esmrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_managed_role(iam, name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
    return name


def _drop_managed_role(iam, role: str) -> None:
    for attached in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=role, PolicyArn=attached["PolicyArn"])
    iam.delete_role(RoleName=role)


def _idle_function(ctx, lam, role_arn: str) -> str:
    """A function that is never invoked, created once its new role is assumable, then Active."""
    name = ctx.unique_name("sim2real-xsvc-esmfn-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("idle.py", "def handler(event, context):\n    return {}\n")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="idle.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, Tags=_TAG,
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 60}
    )
    return name


def _mapped_and_retired(lam, uuid: str) -> None:
    """Wait for ``uuid`` to be Enabled, then delete it and prove it gone."""
    _wait_for(lambda: lam.get_event_source_mapping(UUID=uuid)["State"], lambda s: s == "Enabled",
              timeout_s=120, every_s=5, what="mapping Enabled")
    _retire_mapping(lam, uuid)
    try:
        lam.get_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        gone = None
    assert gone == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"reading a deleted mapping gave {gone!r}"
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEventSourceMapping on a Kinesis stream is refused while the function's role holds only
    basic execution rights, and the same call succeeds once AWSLambdaKinesisExecutionRole is attached.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-kinesis-permissions.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    stream_arn = _new_stream(ctx, kin, "esm-perm")
    partition = stream_arn.split(":")[1]
    kinesis_policy = f"arn:{partition}:iam::aws:policy/service-role/AWSLambdaKinesisExecutionRole"
    basic_policy = f"arn:{partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

    granted = _managed_role(ctx, iam, kinesis_policy)
    bare = _managed_role(ctx, iam, basic_policy)
    granted_fn = _idle_function(ctx, lam, iam.get_role(RoleName=granted)["Role"]["Arn"])
    bare_fn = _idle_function(ctx, lam, iam.get_role(RoleName=bare)["Role"]["Arn"])

    # Positive control: the managed Kinesis policy is enough to map the stream.
    control = _create_mapping(lam, EventSourceArn=stream_arn, FunctionName=granted_fn,
                              StartingPosition="LATEST")
    ctx.on_cleanup(lambda u=control: _retire_mapping(lam, u))
    _mapped_and_retired(lam, control)

    request = dict(EventSourceArn=stream_arn, FunctionName=bare_fn, StartingPosition="LATEST")
    try:
        accepted = lam.create_event_source_mapping(**request)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda u=accepted["UUID"]: _retire_mapping(lam, u))
        raise AssertionError(
            f"a role with only basic execution rights was allowed to map the stream: "
            f"state {accepted.get('State')!r}"
        )
    assert refused == (
        "InvalidParameterValueException",
        f"Cannot access stream {stream_arn}. Please ensure the role can perform the GetRecords, "
        "GetShardIterator, DescribeStream, DescribeStreamSummary, ListShards, and ListStreams "
        "Actions on your stream.",
    ), f"refusal for a role without Kinesis read rights was {refused!r}"

    left = lam.list_event_source_mappings(FunctionName=bare_fn)["EventSourceMappings"]
    assert left == [], f"the refused create still left {len(left)} mapping(s) on the function"

    # Restore exactly the missing grant; the identical request now succeeds.
    iam.attach_role_policy(RoleName=bare, PolicyArn=kinesis_policy)
    restored = _create_mapping(lam, **request)
    ctx.on_cleanup(lambda u=restored: _retire_mapping(lam, u))
    listed = lam.list_event_source_mappings(FunctionName=bare_fn)["EventSourceMappings"]
    assert [m["UUID"] for m in listed] == [restored], (
        f"after attaching the policy the function lists {len(listed)} mapping(s), expected one"
    )
    assert listed[0]["EventSourceArn"] == stream_arn, "the restored mapping names another stream"
    _mapped_and_retired(lam, restored)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
