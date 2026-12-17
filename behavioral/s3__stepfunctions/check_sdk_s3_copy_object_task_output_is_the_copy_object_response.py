"""sdk-s3-copy-object-task-output-is-the-copy-object-response."""
from __future__ import annotations

import json
import base64
import re
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-s3-copy-object-task-output-is-the-copy-object-response"
GROUP = "sdk-integration"
SERVICES = ["s3", "stepfunctions"]

_COPY = "arn:aws:states:::aws-sdk:s3:copyObject"


def _gone(fn, *codes):
    """A cleanup running ``fn`` that returns only on the resource's own not-found codes."""
    def run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run


def _budget(ctx, floor_s: float = 30.0, reserve_s: float = 20.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - reserve_s)


def _role(ctx, iam, name, service, policy):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _await_deleted(ctx, sfn, arns):
    """Poll every machine in ``arns`` until it reads absent, so its role outlives it."""
    deadline = time.monotonic() + _budget(ctx, floor_s=20.0, reserve_s=10.0)
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if pending:
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(pending)} state machine(s) still present after delete")
            time.sleep(1)


def _machine(ctx, sfn, arns, scope, definition, role_arn, kind="STANDARD"):
    """CreateStateMachine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type=kind,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException" and attempt < 9:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise
        ctx.on_cleanup(_gone(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
        arns.append(arn)
        assert arn == f"{scope}:stateMachine:{name}", f"CreateStateMachine returned ARN {arn!r}"
        return arn
    raise AssertionError("unreachable")


def _terminal(ctx, sfn, execution_arn):
    deadline = time.monotonic() + _budget(ctx)
    while True:
        d = sfn.describe_execution(executionArn=execution_arn)
        if d["status"] != "RUNNING":
            return d
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {d['status']!r}")
        time.sleep(2)


def _history(sfn, execution_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for p in pages for e in p["events"]]


def _run_settled(ctx, sfn, machine_arn, payload):
    """Start an execution; restart while the brand-new role cannot yet be assumed by the service."""
    for attempt in range(10):
        start = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
        d = _terminal(ctx, sfn, start["executionArn"])
        if "not authorized to assume the provided role" in (d.get("cause") or "") and attempt < 9:
            time.sleep(min(2 ** attempt, 8))
            continue
        return start["executionArn"], d
    raise AssertionError("unreachable")


def _retire(ctx, sfn, arns):
    """Delete every machine and wait until each reads StateMachineDoesNotExist."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    _await_deleted(ctx, sfn, arns)


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-cpo-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_gone(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name

_BODY = b"copied by a task"
_STAMP = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An aws-sdk:s3:copyObject Task with no result shaping returns the CopyObject response itself:
    CopyObjectResult with the source ETag, its checksum and a second-precision LastModified.
    """
    iam, sfn, s3 = ctx.client("iam"), ctx.client("stepfunctions"), ctx.client("s3")
    account = ctx.client("sts").get_caller_identity()["Account"]
    scope = f"arn:aws:states:{ctx.region}:{account}"
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="src.txt", Body=_BODY, ChecksumAlgorithm="CRC32")
    src_etag = s3.head_object(Bucket=bucket, Key="src.txt")["ETag"]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/src.txt"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/dst.txt"}]}
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-cpo-"), "states.amazonaws.com", policy)
    arns: list = []
    ctx.on_cleanup(lambda: _await_deleted(ctx, sfn, arns))
    machine = _machine(ctx, sfn, arns, scope, {"StartAt": "Copy", "States": {"Copy": {
        "Type": "Task", "Resource": _COPY, "End": True,
        "Parameters": {"Bucket": bucket, "Key": "dst.txt", "CopySource": f"{bucket}/src.txt"}}}},
        role_arn)

    ex, d = _run_settled(ctx, sfn, machine, {})
    assert d["status"] == "SUCCEEDED", f"copy task ended {d['status']!r}: {d.get('error')!r} {d.get('cause')!r}"
    done = [e["taskSucceededEventDetails"] for e in _history(sfn, ex) if e["type"] == "TaskSucceeded"]
    assert len(done) == 1, f"expected one TaskSucceeded event, got {len(done)}"
    assert (done[0]["resourceType"], done[0]["resource"]) == ("aws-sdk:s3", "copyObject"), (
        f"TaskSucceeded resource was {done[0]['resourceType']!r} {done[0]['resource']!r}")
    out = json.loads(d["output"])
    assert json.loads(done[0]["output"]) == out, "TaskSucceeded output differs from the execution output"

    assert set(out) == {"CopyObjectResult", "ServerSideEncryption"}, (
        f"copyObject output keys were {sorted(out)!r} (an unversioned bucket returns no VersionId)")
    assert out["ServerSideEncryption"] == "AES256", f"ServerSideEncryption {out['ServerSideEncryption']!r}"
    result = out["CopyObjectResult"]
    assert set(result) == {"ChecksumCRC32", "ChecksumType", "ETag", "LastModified"}, (
        f"CopyObjectResult keys were {sorted(result)!r}")
    assert result["ETag"] == src_etag, f"copy ETag {result['ETag']!r} differs from source {src_etag!r}"
    crc = base64.b64encode(zlib.crc32(_BODY).to_bytes(4, "big")).decode()
    assert (result["ChecksumCRC32"], result["ChecksumType"]) == (crc, "FULL_OBJECT"), (
        f"checksum members were {result['ChecksumCRC32']!r} {result['ChecksumType']!r}, expected {crc!r}")
    assert re.fullmatch(_STAMP, result["LastModified"]), (
        f"LastModified {result['LastModified']!r} is not an ISO-8601 UTC second stamp")

    # The copy exists at the destination with the source bytes and the reported timestamp.
    head = s3.head_object(Bucket=bucket, Key="dst.txt")
    assert head["ETag"] == src_etag, f"destination ETag {head['ETag']!r}"
    assert head["LastModified"].strftime("%Y-%m-%dT%H:%M:%SZ") == result["LastModified"], (
        f"destination LastModified {head['LastModified']!r} vs reported {result['LastModified']!r}")
    got = s3.get_object(Bucket=bucket, Key="dst.txt")["Body"].read()
    assert got == _BODY, f"destination body was {got!r}"

    _retire(ctx, sfn, arns)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
