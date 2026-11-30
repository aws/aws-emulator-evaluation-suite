"""sam-tracing-active-attaches-the-xray-write-policy."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sam-tracing-active-attaches-the-xray-write-policy"
GROUP = "deploy-sam-transform"
SERVICES = ['cloudformation', 'iam', 'lambda', 'logs']


_TEMPLATE = """Transform: AWS::Serverless-2016-10-31
Parameters:
  FunctionName: {Type: String}
Resources:
  Fn:
    Type: AWS::Serverless::Function
    Properties:
      FunctionName: !Ref FunctionName
      Runtime: python3.12
      Handler: index.handler
      InlineCode: "def handler(event, context):\\n    return 1\\n"
      Tracing: Active
Outputs:
  Role: {Value: !Ref FnRole}
"""


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tracing: Active on a SAM function with no Role turns on X-Ray and attaches AWSXrayWriteOnlyAccess
    to the generated execution role.

    Reference: https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-resource-function.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-samxr-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    stack_id, status = _create_stack(ctx, cfn, "sim2real-samxr-", _TEMPLATE, {"FunctionName": fn})
    assert status == "CREATE_COMPLETE", f"create ended {status}: {_failures(cfn, stack_id)!r}"
    mode = lam.get_function_configuration(FunctionName=fn)["TracingConfig"]["Mode"]
    assert mode == "Active", f"function tracing mode {mode!r}"
    iam = ctx.client("iam")
    attached = sorted(p["PolicyArn"] for p in iam.list_attached_role_policies(
        RoleName=_outputs(cfn, stack_id)["Role"])["AttachedPolicies"])
    want = ["arn:aws:iam::aws:policy/AWSXrayWriteOnlyAccess",
            "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"]
    assert attached == want, f"generated role policies {attached!r}, expected {want!r}"


def _poll(probe, done, *, timeout_s: float, interval_s: float = 3.0, what: str = "condition"):
    """probe() until done(result); returns the result and raises at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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


_CAPS = ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"]


def _settle(cfn, stack_id: str) -> str:
    return _poll(lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                 lambda s: not s.endswith("_IN_PROGRESS"), timeout_s=600, interval_s=5,
                 what=f"stack {stack_id} settled")


def _delete_stack(cfn, stack_id: str) -> None:
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _settle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {final}: {_failures(cfn, stack_id)!r}")


def _create_stack(ctx, cfn, prefix: str, body: str, params: dict | None = None):
    """(stack id, terminal status) of a create; the stack is deleted at cleanup."""
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name(prefix), TemplateBody=body, Capabilities=_CAPS,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (params or {}).items()],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    return stack_id, _settle(cfn, stack_id)


def _failures(cfn, stack_id: str) -> list:
    """(logical id, reason) of every failed resource event, for a failing assert's message."""
    events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("FAILED")]


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o.get("OutputValue") for o in stack.get("Outputs", [])}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
