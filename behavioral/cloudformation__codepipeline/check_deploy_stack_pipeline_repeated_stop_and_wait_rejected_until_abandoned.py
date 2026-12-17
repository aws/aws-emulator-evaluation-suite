"""deploy-stack-pipeline-repeated-stop-and-wait-rejected-until-abandoned."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-pipeline-repeated-stop-and-wait-rejected-until-abandoned"
GROUP = "deploy"
SERVICES = ["cloudformation", "codepipeline"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline, waiting out a create or update first.

    Raises unless DELETE_COMPLETE, naming each failed resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` and return it; never done past the deadline fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId ``name`` resolves to; an unknown name is done."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>, its delete registered before the call so it always runs."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_SOURCE_KEY = "bundle.zip"
_GATE_STAGE = "Gate"
_GATE_ACTION = "Hold"
_RUN_BUDGET_S = 300.0  # the stack's first execution fetching the source and reaching the gate
_ROLE_WAIT_S = 120.0  # a freshly created role becoming assumable by CodePipeline
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payload.txt", "stop-and-wait subject\n")
    return buf.getvalue()


def _empty_and_drop_bucket(s3, bucket):
    """Remove every object version and delete marker, then the bucket; a vanished bucket is done."""
    try:
        for _ in range(10):
            page = s3.list_object_versions(Bucket=bucket)
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if not doomed:
                break
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects refused {len(errors)} version(s): {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role):
    try:
        for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _abandon_open_runs(cp, pipeline):
    """Stop-and-abandon every run still open, then wait until none is, before the stack goes."""
    deadline = time.monotonic() + 90.0
    try:
        while True:
            open_runs = [e["pipelineExecutionId"] for e in paginate(
                cp, "list_pipeline_executions", "pipelineExecutionSummaries",
                pipelineName=pipeline) if e["status"] in ("InProgress", "Stopping")]
            if not open_runs:
                return
            for run_id in open_runs:
                try:
                    cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id,
                                               abandon=True, reason="teardown")
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in (
                            "DuplicatedStopRequestException",
                            "PipelineExecutionNotStoppableException"):
                        raise
            if time.monotonic() > deadline:
                raise AssertionError(f"runs still open after 90s: {open_runs!r}")
            time.sleep(2)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "PipelineNotFoundException":
            raise


def _template(pipeline, role_arn, bucket):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pipeline": {"Type": "AWS::CodePipeline::Pipeline", "Properties": {
            "Name": pipeline,
            "RoleArn": role_arn,
            "PipelineType": "V2",
            "ArtifactStore": {"Type": "S3", "Location": bucket},
            "Stages": [
                {"Name": "Source", "Actions": [{
                    "Name": "Fetch",
                    "ActionTypeId": {"Category": "Source", "Owner": "AWS",
                                     "Provider": "S3", "Version": "1"},
                    "Configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                      "PollForSourceChanges": "false"},
                    "OutputArtifacts": [{"Name": "Bundle"}],
                    "RunOrder": 1,
                }]},
                {"Name": _GATE_STAGE, "Actions": [{
                    "Name": _GATE_ACTION,
                    "ActionTypeId": {"Category": "Approval", "Owner": "AWS",
                                     "Provider": "Manual", "Version": "1"},
                    "RunOrder": 1,
                }]},
            ],
        }}},
        "Outputs": {"PipelineRef": {"Value": {"Ref": "Pipeline"}}},
    })


def _deploy(ctx, cf, stack, template):
    """Create the stack; a rollback caused only by the new role not yet being assumable is retried."""
    deadline = time.monotonic() + _ROLE_WAIT_S
    while True:
        stack_id = create_stack(ctx, cf, stack, template)
        status = wait_stack(cf, stack_id)
        if status == "CREATE_COMPLETE":
            return stack_id
        events = stack_events(cf, stack_id)
        reasons = [e.get("ResourceStatusReason") or "" for e in events
                   if e["LogicalResourceId"] == "Pipeline" and e["ResourceStatus"] == "CREATE_FAILED"]
        role_not_ready = (status == "ROLLBACK_COMPLETE" and len(reasons) == 1
                          and "not authorized to perform AssumeRole" in reasons[0])
        if not role_not_ready or time.monotonic() > deadline:
            raise AssertionError(f"stack ended {status!r}: {decisive_rows(events)!r} {reasons!r}")
        delete_stack(cf, stack_id)
        time.sleep(2)


def _gate_status(cp, pipeline, run_id):
    """The gate action's latest status for ``run_id`` in GetPipelineState, or None."""
    for stage in cp.get_pipeline_state(name=pipeline)["stageStates"]:
        if stage["stageName"] != _GATE_STAGE:
            continue
        for action in stage.get("actionStates", []):
            latest = action.get("latestExecution") or {}
            if action["actionName"] == _GATE_ACTION and stage.get(
                    "latestExecution", {}).get("pipelineExecutionId") == run_id:
                return latest.get("status")
    return None


def _run_status(cp, pipeline, run_id):
    return cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=run_id)["pipelineExecution"]["status"]


@tags(
    "axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """On a stack-declared pipeline, stop-and-wait holds a pending approval in Stopping, a second
    stop-and-wait is refused as a duplicate and changes nothing, and stop-and-abandon then stops
    the run with the approval Abandoned; deleting the stack removes the pipeline.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/pipelines-stop.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-codepipeline-pipeline.html
    """
    cf = ctx.client("cloudformation")
    cp = ctx.client("codepipeline")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    pipeline = ctx.unique_name("sim2real-xsvc-stopwait-")
    role = ctx.unique_name("sim2real-xsvc-stopwait-role-")[:64]
    bucket = ctx.unique_name("sim2real-xsvc-stopwait-").lower()[:63]
    stack = ctx.unique_name("sim2real-xsvc-stopwait-stack-")

    # The role first, so it has the bucket setup's time to propagate before CodePipeline uses it.
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "codepipeline.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    partition = role_arn.split(":")[1]
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation",
                                       "s3:ListBucket"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="artifact-bucket", PolicyDocument=json.dumps(access))

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # the one Region whose CreateBucket refuses a LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_bundle())

    stack_id = _deploy(ctx, cf, stack, _template(pipeline, role_arn, bucket))
    ctx.on_cleanup(lambda: _abandon_open_runs(cp, pipeline))
    declared = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]
    assert [o["OutputValue"] for o in declared] == [pipeline], f"stack outputs {declared!r}"
    stages = [(s["name"], [a["actionTypeId"]["provider"] for a in s["actions"]])
              for s in cp.get_pipeline(name=pipeline)["pipeline"]["stages"]]
    assert stages == [("Source", ["S3"]), (_GATE_STAGE, ["Manual"])], f"GetPipeline stages {stages!r}"

    # Creating the pipeline starts its first run, which parks at the manual approval.
    runs = until(lambda: paginate(cp, "list_pipeline_executions", "pipelineExecutionSummaries",
                                  pipelineName=pipeline), lambda r: len(r) >= 1, _RUN_BUDGET_S)
    assert len(runs) == 1, f"expected the one run creation starts, listed {len(runs)}: {runs!r}"
    run_id = runs[0]["pipelineExecutionId"]
    assert _UUID.fullmatch(run_id), f"pipelineExecutionId is not a UUID ({len(run_id)} chars)"
    until(lambda: _gate_status(cp, pipeline, run_id), lambda s: s == "InProgress", _RUN_BUDGET_S)

    stopped = cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id,
                                         abandon=False, reason="wait for the gate")
    assert stopped["pipelineExecutionId"] == run_id, f"stop answered for another run: {stopped!r}"
    until(lambda: _run_status(cp, pipeline, run_id), lambda s: s == "Stopping", 60.0)
    # Stop-and-wait abandons nothing: the approval stays open, so the run cannot finish stopping.
    held = []
    # fixed-wait: three spaced reads of a held state, a freeze detector rather than a wait for one.
    for _ in range(3):
        held.append((_run_status(cp, pipeline, run_id), _gate_status(cp, pipeline, run_id)))
        time.sleep(2)
    assert held == [("Stopping", "InProgress")] * 3, f"run and gate while held: {held!r}"

    got = _refusal(lambda: cp.stop_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=run_id, abandon=False, reason="wait again"))
    lead = f"The execution with ID {run_id} in {pipeline} is already in a stopping state."
    assert got[0] == "DuplicatedStopRequestException", f"a repeated stop-and-wait answered {got!r}"
    assert (got[1] or "").startswith(lead), f"duplicate-stop message {got[1]!r}, expected to open {lead!r}"
    after = (_run_status(cp, pipeline, run_id), _gate_status(cp, pipeline, run_id))
    assert after == ("Stopping", "InProgress"), f"the refused stop changed the run: {after!r}"

    abandoned = cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id,
                                           abandon=True, reason="abandon the gate")
    assert abandoned["pipelineExecutionId"] == run_id, f"abandon answered {abandoned!r}"
    final = until(lambda: _run_status(cp, pipeline, run_id), lambda s: s != "Stopping", 120.0)
    assert final == "Stopped", f"an abandoned run ended {final!r}, expected 'Stopped'"
    gate = [(a["stageName"], a["actionName"], a["status"]) for a in paginate(
        cp, "list_action_executions", "actionExecutionDetails", pipelineName=pipeline,
        filter={"pipelineExecutionId": run_id}) if a["stageName"] == _GATE_STAGE]
    assert gate == [(_GATE_STAGE, _GATE_ACTION, "Abandoned")], f"gate action executions {gate!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: cp.get_pipeline(name=pipeline))
    gone = _refusal(lambda: cp.get_pipeline(name=pipeline))
    assert gone == ("PipelineNotFoundException",
                    f"Account '{ctx.account}' does not have a pipeline with name '{pipeline}'"), (
        f"GetPipeline after the stack delete answered code {gone[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
