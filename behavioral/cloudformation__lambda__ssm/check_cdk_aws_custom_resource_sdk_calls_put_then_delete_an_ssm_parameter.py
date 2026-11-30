"""cdk-aws-custom-resource-sdk-calls-put-then-delete-an-ssm-parameter."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cdk-aws-custom-resource-sdk-calls-put-then-delete-an-ssm-parameter"
GROUP = "custom-resources"
SERVICES = ["cloudformation", "lambda", "ssm"]

_DEPLOY_CAP_S = 600.0
_STACK_CAP_S = 600.0
_APP = "cdk_awscr_ssm"


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CDK AwsCustomResource's handler makes its onCreate PutParameter call, its response field
    resolves as a stack output, and the stack delete runs its onDelete DeleteParameter.

    Reference: https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.custom_resources.AwsCustomResource.html
    """
    require_tools("cdk", "node")
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-cdkawscr-")
    param = "/" + ctx.unique_name("sim2real-awscr-")
    value = ctx.unique_name("value-")
    work = _stage_app(ctx, _APP)
    bucket = _asset_bucket(ctx, ctx.client("s3"))
    ctx.on_cleanup(lambda: _teardown_stack(ctx, stack))
    # The onDelete call removes it; this covers a stack that never got that far.
    ctx.on_cleanup(lambda: _delete_parameter(ssm, param))

    rc, output = _cdk_deploy(ctx, work, stack, {
        "stack_name": stack, "account": ctx.account, "region": ctx.region,
        "asset_bucket": bucket, "mode": "put", "param": param, "value": value})
    described = _deployed(ctx, cfn, stack, rc, output, "CREATE_COMPLETE")
    assert rc == 0, f"`cdk deploy` exited {rc} on a stack that completed: {output[-800:]!r}"
    assert _outputs(described) == {"Version": "1"}, (
        f"the PutParameter response field Version must be '1', the outputs were "
        f"{_outputs(described)!r}"
    )
    stored = ssm.get_parameter(Name=param)["Parameter"]
    assert (stored["Value"], stored["Type"], stored["Version"]) == (value, "String", 1), (
        f"the parameter the onCreate call wrote reads back as {stored!r}"
    )

    _teardown_stack(ctx, stack)
    error = _error(lambda: ssm.get_parameter(Name=param))
    # SSM answers ParameterNotFound with no message.
    assert error == ("ParameterNotFound", ""), (
        f"after the stack delete the onDelete DeleteParameter must have removed {param!r}; "
        f"GetParameter answered {error!r}"
    )


def _delete_parameter(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _error(fn) -> tuple[str, str]:
    """The (Code, Message) ``fn`` raises. An unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stage_app(ctx, name: str) -> Path:
    """Copy `deployments/<name>` into a temp dir so `cdk.out` never lands in the repo."""
    source = Path(__file__).parent / "deployments" / name
    assert (source / "app.py").is_file() and (source / "cdk.json").is_file(), (
        f"the CDK app this check deploys is missing or incomplete at {source}"
    )
    work = Path(tempfile.mkdtemp(prefix=f"sim2real-{name}-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    staged = work / name
    shutil.copytree(source, staged, ignore=shutil.ignore_patterns("cdk.out", "__pycache__"))
    return staged


def _asset_bucket(ctx, s3) -> str:
    """The bucket the app's CliCredentialsStackSynthesizer publishes its assets to; no bootstrap."""
    name = ctx.unique_name("sim2real-cdkassets-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                      for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _cdk_deploy(ctx, work: Path, stack: str, context: dict[str, str]) -> tuple[int, str]:
    """`cdk deploy` of *stack* in *work*; returns `(returncode, output)` for the caller to judge."""
    ctx.verify_account_safety()
    cmd = ["cdk", "deploy", stack, "--require-approval", "never", "--ci", "--no-version-reporting",
           "--no-color", "--no-notices"]
    for key, value in context.items():
        cmd += ["--context", f"{key}={value}"]
    result = subprocess.run(cmd, cwd=work, env=ctx.subprocess_env(), capture_output=True,
                            text=True, timeout=_budget_s(ctx, _DEPLOY_CAP_S))
    return result.returncode, result.stdout + result.stderr


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = None if ctx is None else ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = None if ctx is None else ctx.time_left()
    return left is not None and left <= 6.0


def _settle(ctx, cfn, stack_id: str) -> dict:
    """Poll DescribeStacks until the stack leaves every *_IN_PROGRESS status."""
    timeout = _budget_s(ctx, _STACK_CAP_S)
    deadline = time.monotonic() + timeout
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {stack_id} was {stack['StackStatus']}")
            raise AssertionError(
                f"stack {stack_id} still {stack['StackStatus']!r} after {timeout:.0f}s"
            )
        time.sleep(2.0)


def _events(cfn, stack_id: str) -> list[dict]:
    """Every stack event, oldest first."""
    events: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        events.extend(page["StackEvents"])
    return list(reversed(events))


def _deployed(ctx, cfn, stack: str, rc: int, output: str, want: str) -> dict:
    """The stack after `cdk deploy`, which must have settled in status *want*."""
    try:
        described = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    except ClientError as exc:
        raise AssertionError(
            f"`cdk deploy` exited {rc} and left no stack {stack!r} ({exc}); output tail: "
            f"{output[-1500:]!r}"
        ) from exc
    described = _settle(ctx, cfn, described["StackId"])
    if described["StackStatus"] != want:
        failed = [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
                  for e in _events(cfn, described["StackId"])
                  if e["ResourceStatus"].endswith("_FAILED")]
        raise AssertionError(
            f"stack {stack!r} is {described['StackStatus']!r}, expected {want!r}; failed events "
            f"{failed!r}; `cdk deploy` exited {rc}, output tail: {output[-800:]!r}"
        )
    return described


def _outputs(stack: dict) -> dict[str, str]:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _teardown_stack(ctx, stack: str) -> None:
    """Delete *stack* if it exists, wait for DELETE_COMPLETE, then reap its functions' log groups.

    Lambda writes `/aws/lambda/<function>` outside the stack, so the group outlives the delete.
    """
    cfn = ctx.client("cloudformation")
    try:
        described = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {stack} does not exist":
            return
        raise
    stack_id = described["StackId"]
    if described["StackStatus"] != "DELETE_COMPLETE":
        if described["StackStatus"].endswith("_IN_PROGRESS"):
            _settle(None, cfn, stack_id)
        cfn.delete_stack(StackName=stack_id)
        done = _settle(None, cfn, stack_id)
        assert done["StackStatus"] == "DELETE_COMPLETE", (
            f"stack {stack!r} ended {done['StackStatus']!r} on delete"
        )
    functions = {e["PhysicalResourceId"] for e in _events(cfn, stack_id)
                 if e["ResourceType"] == "AWS::Lambda::Function" and e.get("PhysicalResourceId")}
    logs = ctx.client("logs")
    for fn in sorted(functions):
        _reap_log_group(logs, f"/aws/lambda/{fn}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group *name* until *reads* consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
