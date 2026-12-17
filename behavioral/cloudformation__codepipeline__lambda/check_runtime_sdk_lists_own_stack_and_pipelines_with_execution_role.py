"""runtime-sdk-lists-own-stack-and-pipelines-with-execution-role."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-sdk-lists-own-stack-and-pipelines-with-execution-role"
GROUP = "execution-role"
SERVICES = ["cloudformation", "codepipeline", "lambda"]

_HANDLER = """\
import { CloudFormationClient, ListStacksCommand } from '@aws-sdk/client-cloudformation';
import { CodePipelineClient, ListPipelinesCommand } from '@aws-sdk/client-codepipeline';

const cfn = new CloudFormationClient({});
const pipes = new CodePipelineClient({});

const guarded = async (work) => {
  try {
    return await work();
  } catch (err) {
    return { error: { code: err.name, status: err.$metadata?.httpStatusCode ?? null } };
  }
};

export const handler = async (event, context) => {
  const stacks = await guarded(async () => {
    const statuses = [];
    let arrays = true;
    let found = false;
    let complete = false;
    let token;
    // Page until the stack is listed or the listing ends, stopping 10 s before the timeout.
    while (context.getRemainingTimeInMillis() > 10000) {
      const out = await cfn.send(new ListStacksCommand({
        StackStatusFilter: ['CREATE_COMPLETE'], NextToken: token }));
      statuses.push(out.$metadata.httpStatusCode);
      arrays = arrays && Array.isArray(out.StackSummaries);
      found = found || (out.StackSummaries ?? []).some((s) => s.StackName === event.stack);
      token = out.NextToken;
      if (!token) complete = true;
      if (found || complete) break;
    }
    return { statuses, arrays, found, complete };
  });
  const pipelines = await guarded(async () => {
    const out = await pipes.send(new ListPipelinesCommand({}));
    return { status: out.$metadata.httpStatusCode, isArray: Array.isArray(out.pipelines) };
  });
  return { stacks, pipelines };
};
"""

_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROLE_ARN = re.compile(r"^arn:[a-z-]+:iam::\d{12}:role/sim2real-xsvc-cfcp-[0-9a-f]{12}$")
_STACK_ID = re.compile(
    r"^arn:[a-z-]+:cloudformation:[a-z0-9-]+:\d{12}:stack/sim2real-xsvc-cfcp-[0-9a-f]{12}/"
    r"[0-9a-f-]{36}$"
)
_STACK_FAILED = {"CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "DELETE_COMPLETE",
                 "DELETE_FAILED"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _delete_stack(cfn, stack_id: str, budget_s: float = 120.0) -> None:
    """Delete the stack and poll by its id until DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + budget_s
    while True:
        status = _stack_status(cfn, stack_id)
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended at {status!r}")
        time.sleep(2)


def _code_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.mjs", _HANDLER)
    return buf.getvalue()


def _delete_function(lam, name: str, budget_s: float = 60.0) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A nodejs22.x function's runtime CloudFormation and CodePipeline clients, under a role
    granted ListStacks and ListPipelines, get HTTP 200 answers: StackSummaries pages that list
    the check's own stack, and a pipelines array (only its status and array shape are asserted).
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    cfn = ctx.client("cloudformation")

    stack = ctx.unique_name("sim2real-xsvc-cfcp-")
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(_TEMPLATE),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))
    assert _STACK_ID.match(stack_id), f"CreateStack returned an id of unexpected shape: {stack_id!r}"

    role = ctx.unique_name("sim2real-xsvc-cfcp-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert _ROLE_ARN.match(role_arn), f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    iam.put_role_policy(
        RoleName=role, PolicyName="list-reads",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["cloudformation:ListStacks", "codepipeline:ListPipelines"],
            "Resource": "*"}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="list-reads"), "NoSuchEntity"
    ))

    fn = ctx.unique_name("sim2real-xsvc-cfcp-")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _code_zip()}, MemorySize=256, Timeout=60,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # Lambda cannot assume a new role until IAM propagates it.
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    deadline = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 300) / 3))
    while True:
        status = _stack_status(cfn, stack_id)
        if status == "CREATE_COMPLETE":
            break
        assert status not in _STACK_FAILED, f"stack creation ended at {status!r}"
        assert time.monotonic() < deadline, f"stack still {status!r} at the deadline"
        time.sleep(2)

    # The inline grant applies once IAM propagates it; retry the invoke a bounded number of times.
    body: dict = {}
    for attempt in range(8):
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"stack": stack}).encode())
        raw = resp["Payload"].read()
        assert resp["StatusCode"] == 200, f"invoke status {resp['StatusCode']!r}"
        assert "FunctionError" not in resp, f"the handler failed: {raw[:400]!r}"
        body = json.loads(raw)
        denied = [k for k in ("stacks", "pipelines") if body[k].get("error", {}).get("code")
                  == "AccessDeniedException"]
        if not denied:
            break
        time.sleep(min(2 ** attempt, 10))

    stacks, pipelines = body["stacks"], body["pipelines"]
    assert "error" not in stacks, f"ListStacks failed in the function: {stacks!r}"
    assert stacks["statuses"] and set(stacks["statuses"]) == {200}, f"ListStacks statuses {stacks!r}"
    assert stacks["arrays"] is True, f"a ListStacks page had no StackSummaries array: {stacks!r}"
    assert stacks["found"] is True, (
        f"the function's ListStacks did not list the check's own stack: {stacks!r}"
    )
    assert pipelines == {"status": 200, "isArray": True}, (
        f"ListPipelines in the function answered {pipelines!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
