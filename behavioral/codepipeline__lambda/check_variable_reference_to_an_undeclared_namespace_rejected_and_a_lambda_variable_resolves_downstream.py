"""variable-reference-to-an-undeclared-namespace-rejected-and-a-lambda-variable-resolves-downstream."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "variable-reference-to-an-undeclared-namespace-rejected-and-a-lambda-variable-resolves-downstream"
GROUP = "cross-service"
SERVICES = ["codepipeline", "lambda"]

_WORKER = '''
import time
import boto3
from botocore.exceptions import ClientError

pipeline = boto3.client("codepipeline")


def _settle(call, **kw):
    for attempt in range(8):
        try:
            return call(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(3)


def handler(event, context):
    job = event["CodePipeline.job"]
    seen = job["data"]["actionConfiguration"]["configuration"].get("UserParameters", "")
    _settle(pipeline.put_job_success_result, jobId=job["id"],
            outputVariables={"seen": seen, "length": str(len(seen))})
'''

_RUNNING = ("InProgress", "Stopping")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip_of(name: str, body: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, body)
    return buf.getvalue()


def _bucket(ctx, s3, prefix: str, versioned: bool) -> str:
    name = ctx.unique_name(prefix).lower()
    kw = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kw)
    ctx.on_cleanup(_teardown(lambda b=name: _drain_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _drain_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, prefix: str, principal: str, statements: list) -> str:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grant"),
                             "NoSuchEntity"))
    return arn


def _retry_on(codes: tuple, call):
    """Retry a create that a freshly made role makes fail until IAM has propagated it."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _stop_and_delete(cp, name: str) -> None:
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for ex in page["pipelineExecutionSummaries"]:
            if ex["status"] == "InProgress":
                try:
                    cp.stop_pipeline_execution(pipelineName=name,
                                               pipelineExecutionId=ex["pipelineExecutionId"],
                                               abandon=True)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                             "DuplicatedStopRequestException"):
                        raise
    cp.delete_pipeline(name=name)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _declaration(name, role, source, store, fn, token, reference_ns):
    lambda_type = {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"}
    return {
        "name": name, "roleArn": role,
        "artifactStore": {"type": "S3", "location": store},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": source, "S3ObjectKey": "in.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Tree"}]}]},
            {"name": "Mint", "actions": [{
                "name": "Emit", "runOrder": 1, "namespace": "MintVars", "actionTypeId": lambda_type,
                "configuration": {"FunctionName": fn, "UserParameters": token},
                "inputArtifacts": [{"name": "Tree"}]}]},
            {"name": "Use", "actions": [{
                "name": "Relay", "runOrder": 1, "actionTypeId": lambda_type,
                "configuration": {"FunctionName": fn,
                                  "UserParameters": f"relay:#{{{reference_ns}.seen}}"},
                "inputArtifacts": [{"name": "Tree"}]}]},
        ],
    }


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreatePipeline refuses an action configuration referencing a namespace no action declares;
    with the namespace declared, a Lambda action's output variable resolves into the next
    Lambda action's UserParameters, which that function receives verbatim.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/reference-variables.html
    """
    s3, iam = ctx.client("s3"), ctx.client("iam")
    lam, cp = ctx.client("lambda"), ctx.client("codepipeline")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left - 60.0))

    source = _bucket(ctx, s3, "sim2real-xsvc-cpsrc-", versioned=True)
    store = _bucket(ctx, s3, "sim2real-xsvc-cpart-", versioned=False)
    token = ctx.unique_name("tok")
    s3.put_object(Bucket=source, Key="in.zip", Body=_zip_of("readme.txt", b"variables"))

    worker_role = _role(ctx, iam, "sim2real-xsvc-cpl-fn-", "lambda.amazonaws.com", [{
        "Effect": "Allow", "Action": ["codepipeline:PutJobSuccessResult",
                                      "codepipeline:PutJobFailureResult"], "Resource": "*"}])
    fn = ctx.unique_name("sim2real-xsvc-cpl-")[:64]
    fn_arn = _retry_on(("InvalidParameterValueException",), lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=worker_role, Handler="index.handler",
        Code={"ZipFile": _zip_of("index.py", _WORKER.encode())}, Timeout=60,
        Tags={"sim2real": CHECK}))["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[\w-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
                        rf"{re.escape(fn)}", fn_arn), f"function ARN has an unexpected form: {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipeline_role = _role(ctx, iam, "sim2real-xsvc-cpl-pl-", "codepipeline.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation",
                                       "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{b}" for b in (source, store)]
         + [f"arn:aws:s3:::{b}/*" for b in (source, store)]},
        {"Effect": "Allow", "Action": ["lambda:InvokeFunction"], "Resource": fn_arn},
        {"Effect": "Allow", "Action": ["lambda:ListFunctions"], "Resource": "*"}])

    name = ctx.unique_name("sim2real-xsvc-cpl-")[:100]
    # Registered before the refused create, so a target that wrongly accepts it is still cleaned up.
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(cp, name), "PipelineNotFoundException"))
    broken = _declaration(name, pipeline_role, source, store, fn, token, "MintVar")
    for attempt in range(10):
        code, message = _refusal(lambda: cp.create_pipeline(
            pipeline=broken, tags=[{"key": "sim2real", "value": CHECK}]))
        # A just-made role is refused as unassumable until IAM propagates it.
        if code != "InvalidStructureException" or "perform AssumeRole" not in message:
            break
        time.sleep(min(2 * (attempt + 1), 10))
    undeclared = (
        "Valid format for a pipeline execution variable reference is a namespace and a key "
        "separated by a period (.). The following pipeline execution variables are referencing a "
        "namespace that does not exist.\nStageName=[Use], ActionName=[Relay], "
        "ActionConfigurationKey=[UserParameters], VariableReferenceText=[MintVar.seen]")
    assert (code, message) == ("InvalidActionDeclarationException", undeclared), (
        f"a reference to an undeclared namespace gave {(code, message)!r}")
    absent = _refusal(lambda: cp.get_pipeline(name=name))
    assert absent == ("PipelineNotFoundException", f"Account '{ctx.account}' does not have a "
                      f"pipeline with name '{name}'"), f"the refused create left {absent!r}"

    fixed = _declaration(name, pipeline_role, source, store, fn, token, "MintVars")
    _retry_on(("InvalidStructureException",), lambda: cp.create_pipeline(
        pipeline=fixed, tags=[{"key": "sim2real", "value": CHECK}]))

    listed = _poll(lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
                   lambda xs: len(xs) >= 1, 60.0, "the pipeline's first execution")
    execution_id = listed[-1]["pipelineExecutionId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        execution_id), f"execution id has an unexpected form: {execution_id!r}"
    final = _poll(lambda: cp.get_pipeline_execution(pipelineName=name,
                                                    pipelineExecutionId=execution_id),
                  lambda r: r["pipelineExecution"]["status"] not in _RUNNING, budget,
                  "a terminal execution status")["pipelineExecution"]
    details = cp.list_action_executions(
        pipelineName=name, filter={"pipelineExecutionId": execution_id})["actionExecutionDetails"]
    by_action = {d["actionName"]: d for d in details}
    assert final["status"] == "Succeeded", (
        f"execution ended {final['status']!r}; actions "
        f"{[(n, d['status'], d.get('output', {}).get('executionResult')) for n, d in by_action.items()]!r}")

    emitted = by_action["Emit"]["output"].get("outputVariables", {})
    assert emitted == {"seen": token, "length": str(len(token))}, f"Emit variables {emitted!r}"
    relayed = f"relay:{token}"
    resolved = by_action["Relay"]["input"].get("resolvedConfiguration", {})
    assert resolved.get("UserParameters") == relayed, (
        f"Relay resolved UserParameters {resolved.get('UserParameters')!r}, expected {relayed!r}")
    # The downstream function reports what it was handed, so the value crossed into Lambda resolved.
    received = by_action["Relay"]["output"].get("outputVariables", {})
    assert received == {"seen": relayed, "length": str(len(relayed))}, (
        f"Relay function received {received!r}, expected the resolved reference")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
