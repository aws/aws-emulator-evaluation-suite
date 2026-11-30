"""cdk-provider-framework-is-complete-error-fails-the-resource-and-rolls-back."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cdk-provider-framework-is-complete-error-fails-the-resource-and-rolls-back"
GROUP = "custom-resources"
SERVICES = ["cloudformation", "lambda", "stepfunctions"]

_DEPLOY_CAP_S = 600.0
_STACK_CAP_S = 600.0
_APP = "cdk_provider_iscomplete"


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An isComplete error behind a custom_resources.Provider fails that custom resource with the
    error's message, and the rollback deletes the sibling resource the waiter completed.

    Reference: https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.custom_resources-readme.html
    """
    require_tools("cdk", "node")
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-cdkwaitfail-")
    refusal = ctx.unique_name("refused-")
    work = _stage_app(ctx, _APP)
    bucket = _asset_bucket(ctx, ctx.client("s3"))
    ctx.on_cleanup(lambda: _teardown_stack(ctx, stack))

    rc, output = _cdk_deploy(ctx, work, stack, {
        "stack_name": stack, "account": ctx.account, "region": ctx.region,
        "asset_bucket": bucket, "mode": "fail", "refusal": refusal})
    assert rc != 0, f"`cdk deploy` of a failing custom resource exited 0: {output[-800:]!r}"
    described = _deployed(ctx, cfn, stack, rc, output, "ROLLBACK_COMPLETE")
    events = _events(cfn, described["StackId"])
    ok = [(e["ResourceStatus"], e.get("PhysicalResourceId")) for e in events
          if e["LogicalResourceId"] == "Ok" and e["ResourceStatus"].endswith("_COMPLETE")]
    assert ok == [("CREATE_COMPLETE", "ok"), ("DELETE_COMPLETE", "ok")], (
        f"the sibling must be created and then deleted by the rollback, its events were {ok!r}"
    )
    bad = [e.get("ResourceStatusReason") for e in events
           if e["LogicalResourceId"] == "Bad" and e["ResourceStatus"] == "CREATE_FAILED"]
    is_complete = [e["PhysicalResourceId"] for e in events
                   if e["ResourceType"] == "AWS::Lambda::Function"
                   and e["LogicalResourceId"].startswith("IsComplete")
                   and e["ResourceStatus"] == "CREATE_COMPLETE"]
    assert len(is_complete) == 1, f"expected one isComplete function, got {is_complete!r}"
    # The framework appends the error's stack trace, which names runtime internals.
    head = ("Received response status [FAILED] from custom resource. Message returned: "
            f"Error: {refusal}\n\nLogs: /aws/lambda/{is_complete[0]}\n\n")
    assert len(bad) == 1 and bad[0].startswith(head) and bad[0].endswith(")"), (
        f"the failing resource's CREATE_FAILED reason must start {head!r}, got {bad!r}"
    )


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
