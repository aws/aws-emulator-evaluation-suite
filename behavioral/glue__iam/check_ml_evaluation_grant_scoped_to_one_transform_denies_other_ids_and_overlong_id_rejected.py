"""ml-evaluation-grant-scoped-to-one-transform-denies-other-ids-and-overlong-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-evaluation-grant-scoped-to-one-transform-denies-other-ids-and-overlong-id-rejected"
GROUP = "authorization"
SERVICES = ["glue", "iam"]

_GLUE_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ID_MAX = 255


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answer(fn) -> tuple[str, str]:
    """``(code, message)`` ``fn`` is refused with; it raises when ``fn`` succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused; it returned {reply!r}")


def _settled(fn, codes: tuple):
    """Retry ``fn`` while a fresh role, grant or session propagates: 10 tries, backing off."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _role(ctx, iam, prefix: str, principal: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": principal}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _inline(ctx, iam, role: str, policy: str, statement: dict) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity"))


def _delete_transform_and_wait(glue, transform_id: str) -> None:
    """Delete the transform and poll until it is gone, so its role outlives it."""
    try:
        glue.delete_ml_transform(TransformId=transform_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise
    deadline = time.monotonic() + 120.0
    while True:
        try:
            status = glue.get_ml_transform(TransformId=transform_id)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the transform still reads {status!r} after its delete")
        time.sleep(2)


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for entry in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """A StartMLEvaluationTaskRun grant on one transform ARN reaches Glue for that transform only;
    other ids, a 256-byte one included, are denied by IAM, while a covering grant meets the bound.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-mlscope-").lower()[:63]
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="vendors/part-0.csv",
                  Body=b"1,Acme Tools\n2,ACME Tools\n3,Birchwood Supply\n4,Cobalt Freight\n")

    service_role, service_arn = _role(ctx, iam, "sim2real-xsvc-mlscope-svc-",
                                      {"Service": "glue.amazonaws.com"})
    iam.attach_role_policy(RoleName=service_role, PolicyArn=_GLUE_SERVICE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=service_role, PolicyArn=_GLUE_SERVICE_POLICY),
        "NoSuchEntity"))
    _inline(ctx, iam, service_role, "read-vendors", {
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]})

    db = ctx.unique_name("sim2real_xsvc_mlscope_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": "vendors", "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "vendor_id", "Type": "int"}, {"Name": "label", "Type": "string"}],
            "Location": f"s3://{bucket}/vendors/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}}}})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name="vendors"),
                             "EntityNotFoundException"))

    own = _settled(lambda: glue.create_ml_transform(
        Name=ctx.unique_name("sim2real-xsvc-mlscope-"),
        InputRecordTables=[{"DatabaseName": db, "TableName": "vendors"}],
        Parameters={"TransformType": "FIND_MATCHES",
                    "FindMatchesParameters": {"PrimaryKeyColumnName": "vendor_id"}},
        Role=service_arn, GlueVersion="2.0", WorkerType="G.1X", NumberOfWorkers=2,
        Timeout=10, MaxRetries=0, Tags={"sim2real": CHECK}),
        ("AccessDeniedException", "InvalidInputException"))["TransformId"]
    ctx.on_cleanup(lambda: _delete_transform_and_wait(glue, own))

    arn_of = f"arn:aws:glue:{ctx.region}:{ctx.account}:mlTransform/"
    caller_role, caller_arn = _role(ctx, iam, "sim2real-xsvc-mlscope-caller-",
                                    {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    _inline(ctx, iam, caller_role, "evaluate-one", {
        "Effect": "Allow", "Resource": f"{arn_of}{own}",
        "Action": ["glue:GetMLTransform", "glue:StartMLEvaluationTaskRun"]})
    issued = _settled(lambda: sts.assume_role(
        RoleArn=caller_arn, RoleSessionName="sim2real-ml-evaluator"),
        ("AccessDenied",))["Credentials"]
    evaluator = ctx.client("glue", creds={"aws_access_key_id": issued["AccessKeyId"],
                                          "aws_secret_access_key": issued["SecretAccessKey"],
                                          "aws_session_token": issued["SessionToken"]})
    # The scoped grant is in effect before any refusal below is graded.
    seen = _settled(lambda: evaluator.get_ml_transform(TransformId=own),
                    ("AccessDeniedException", "UnrecognizedClientException"))
    assert (seen["TransformId"], seen["Status"]) == (own, "NOT_READY"), (
        f"the caller reads its transform as status {seen['Status']!r}")

    passed_iam = _answer(lambda: evaluator.start_ml_evaluation_task_run(TransformId=own))
    assert passed_iam == ("MLTransformNotReadyException",
                          "This operation can only be applied to a transform that is in a READY state"), (
        f"evaluating the granted, unlabelled transform was answered {passed_iam!r}")

    other = "tfm" + "0" * (_ID_MAX - 3)
    code, message = _answer(lambda: evaluator.start_ml_evaluation_task_run(TransformId=other))
    # The session ARN and the policy-type wording vary; the action and resource do not.
    denied = message.partition(" is not authorized to perform: ")[2].split(" because ", 1)[0]
    assert (code, denied) == ("AccessDeniedException",
                              f"glue:StartMLEvaluationTaskRun on resource: {arn_of}{other}"), (
        f"a 255-byte id outside the grant was answered {code!r}, denying {denied!r}")

    overlong = other + "0"
    code, message = _answer(lambda: evaluator.start_ml_evaluation_task_run(TransformId=overlong))
    denied = message.partition(" is not authorized to perform: ")[2].split(" because ", 1)[0]
    # For a caller the grant does not cover, authorization is answered before the length bound.
    assert (code, denied) == ("AccessDeniedException",
                              f"glue:StartMLEvaluationTaskRun on resource: {arn_of}{overlong}"), (
        f"a 256-byte id outside the grant was answered {code!r}, denying {denied!r}")

    # A caller whose grant covers every transform reaches the TransformId bound itself.
    at_limit = _answer(lambda: glue.start_ml_evaluation_task_run(TransformId=other))
    assert at_limit == ("EntityNotFoundException",
                        f"Cannot find MLTransform in account {ctx.account} with handle {other}"), (
        f"an unknown 255-byte TransformId was answered {at_limit!r}")
    rejected = _answer(lambda: glue.start_ml_evaluation_task_run(TransformId=overlong))
    assert rejected == ("ValidationException", (
        f"1 validation error detected: Value '{overlong}' at 'transformId' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_ID_MAX}")), (
        f"a 256-byte TransformId was answered {rejected[0]!r}: {rejected[1][:120]!r}")

    runs = glue.get_ml_task_runs(TransformId=own)["TaskRuns"]
    assert runs == [], f"the refused evaluations left {len(runs)} task run(s) on the transform"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
