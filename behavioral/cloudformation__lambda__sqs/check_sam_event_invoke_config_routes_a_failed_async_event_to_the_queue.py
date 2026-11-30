"""sam-event-invoke-config-routes-a-failed-async-event-to-the-queue."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sam-event-invoke-config-routes-a-failed-async-event-to-the-queue"
GROUP = "deploy-sam-transform"
SERVICES = ['cloudformation', 'lambda', 'sqs']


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
      InlineCode: "def handler(event, context):\\n    raise ValueError('boom')\\n"
      Policies: [SQSSendMessagePolicy: {QueueName: !GetAtt Dlq.QueueName}]
      EventInvokeConfig:
        MaximumRetryAttempts: 0
        MaximumEventAgeInSeconds: 60
        DestinationConfig: {OnFailure: {Type: SQS, Destination: !GetAtt Dlq.Arn}}
  Dlq: {Type: AWS::SQS::Queue}
Outputs:
  QueueUrl: {Value: !Ref Dlq}
"""


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """EventInvokeConfig on a SAM function becomes FnEventInvokeConfig: retries 0 and an OnFailure queue,
    so one failed asynchronous invoke lands in that queue as an invocation record.

    Reference: https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-specification-generated-resources-function.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-sameic-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    stack_id, status = _create_stack(ctx, cfn, "sim2real-sameic-", _TEMPLATE, {"FunctionName": fn})
    assert status == "CREATE_COMPLETE", f"create ended {status}: {_failures(cfn, stack_id)!r}"
    resources = _processed(cfn, stack_id)["Resources"]
    types = {lid: r["Type"] for lid, r in resources.items()}
    assert types.get("FnEventInvokeConfig") == "AWS::Lambda::EventInvokeConfig", (
        f"no FnEventInvokeConfig in the processed template: {types!r}")
    config = lam.get_function_event_invoke_config(FunctionName=fn)
    assert (config.get("MaximumRetryAttempts"), config.get("MaximumEventAgeInSeconds")) == (0, 60), (
        f"event invoke config {config!r}")
    sqs = ctx.client("sqs")
    url = _outputs(cfn, stack_id)["QueueUrl"]
    out = lam.invoke(FunctionName=fn, InvocationType="Event", Payload=b'{"order": 7}')
    assert out["StatusCode"] == 202, f"async invoke status {out['StatusCode']!r}"
    msgs = _poll(lambda: sqs.receive_message(QueueUrl=url, WaitTimeSeconds=5).get("Messages", []), bool,
                 timeout_s=240, interval_s=1, what="the on-failure record in the queue")
    record = json.loads(msgs[0]["Body"])
    got = (record["requestContext"]["condition"], record["requestPayload"], record["responseContext"]["functionError"])
    assert got == ("RetriesExhausted", {"order": 7}, "Unhandled"), f"on-failure record {record!r}"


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


def _processed(cfn, stack_id: str) -> dict:
    """The stack's template after the transform ran."""
    body = cfn.get_template(StackName=stack_id, TemplateStage="Processed")["TemplateBody"]
    return json.loads(body) if isinstance(body, str) else body


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
