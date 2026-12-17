"""cloudcontrol-create-vetoed-by-failing-lambda-hook-is-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-create-vetoed-by-failing-lambda-hook-is-rejected"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation", "sqs"]

# A Lambda hook that evaluates only Cloud Control creates of SQS queues and refuses one name.
_HOOK_STACK = """
AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Alias:
    Type: String
  RefusedName:
    Type: String
Resources:
  JudgeRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: {Service: lambda.amazonaws.com}
            Action: sts:AssumeRole
  Judge:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.13
      Handler: index.handler
      Timeout: 10
      Role: !GetAtt JudgeRole.Arn
      Environment:
        Variables:
          REFUSED: !Ref RefusedName
      Code:
        ZipFile: |
          import os
          def handler(event, context):
              data = event.get("requestData") or {}
              props = (data.get("targetModel") or {}).get("resourceProperties") or {}
              reply = {"clientRequestToken": event.get("clientRequestToken")}
              if props.get("QueueName") == os.environ["REFUSED"]:
                  reply.update(hookStatus="FAILED", errorCode="NonCompliant",
                               message="queue name is on the refused list")
              else:
                  reply.update(hookStatus="SUCCESS", message="queue name accepted")
              return reply
  InvokerRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: {Service: hooks.cloudformation.amazonaws.com}
            Action: sts:AssumeRole
      Policies:
        - PolicyName: call-judge
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action: lambda:InvokeFunction
                Resource: !GetAtt Judge.Arn
  Gate:
    Type: AWS::CloudFormation::LambdaHook
    Properties:
      Alias: !Ref Alias
      LambdaFunction: !GetAtt Judge.Arn
      ExecutionRole: !GetAtt InvokerRole.Arn
      FailureMode: FAIL
      HookStatus: ENABLED
      TargetOperations: [CLOUD_CONTROL]
      TargetFilters:
        Actions: [CREATE]
        InvocationPoints: [PRE_PROVISION]
        TargetNames: [AWS::SQS::Queue]
Outputs:
  GateArn:
    Value: !GetAtt Gate.HookArn
"""

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until the stack reaches a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete the stack and wait for DELETE_COMPLETE, raising with each failed resource otherwise."""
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


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def delete_stack_named(cf, name, stack_id=None):
    """Delete the stack by id, or by name when no id was returned; a name never accepted is gone."""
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
    """Create the tagged stack, registering its delete before the call so an accepted stack is removed."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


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


def _refused(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; an answer instead of a refusal raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _settled(cc, token: str, budget_s: float = 180.0) -> dict:
    """The GetResourceRequestStatus answer once the request leaves PENDING and IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = cc.get_resource_request_status(RequestToken=token)
        if answer["ProgressEvent"]["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {answer['ProgressEvent']!r} after {budget_s}s")
        time.sleep(2)


def _create_queue(ctx, cc, sqs, name: str) -> dict:
    """Ask Cloud Control for a queue named ``name``; a cleanup for that queue is registered first."""
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=name)["QueueUrl"]),
        _NO_QUEUE))
    started = cc.create_resource(
        TypeName="AWS::SQS::Queue",
        DesiredState=json.dumps({"QueueName": name, "Tags": [{"Key": "sim2real", "Value": name}]}),
    )["ProgressEvent"]
    return _settled(cc, started["RequestToken"])


def _hook_results(cf, hooks_token: str) -> list:
    """Every ListHookResults row CloudFormation keeps for one Cloud Control hooks request."""
    rows: list = []
    kwargs = {"TargetType": "CLOUD_CONTROL", "TargetId": hooks_token}
    while True:
        page = cf.list_hook_results(**kwargs)
        rows.extend(page["HookResults"])
        if not page.get("NextToken"):
            return rows
        kwargs["NextToken"] = page["NextToken"]


def _gate_rows(answer: dict, alias: str) -> list:
    """(status, failure mode, invocation point) of each hook event the request reports for ``alias``."""
    return [(h.get("HookStatus"), h.get("FailureMode"), h.get("InvocationPoint"))
            for h in answer.get("HooksProgressEvent", []) if h.get("HookTypeName") == alias]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FAIL-mode Lambda hook targeting CLOUD_CONTROL vetoes CreateResource of the queue it refuses:
    the request ends FAILED, SQS never has the queue, and its twin is created; once the hook's stack
    is gone the refused name is created too.
    """
    cf = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")
    sqs = ctx.client("sqs")

    alias = f"Simreal::Ccgate::H{uuid.uuid4().hex[:10]}"
    accepted = ctx.unique_name("sim2real-xsvc-ccok-")
    refused = ctx.unique_name("sim2real-xsvc-ccno-")

    stack_id = create_stack(
        ctx, cf, ctx.unique_name("sim2real-xsvc-ccgate-"), _HOOK_STACK,
        Parameters=[{"ParameterKey": "Alias", "ParameterValue": alias},
                    {"ParameterKey": "RefusedName", "ParameterValue": refused}],
        Capabilities=["CAPABILITY_IAM"],
    )
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"hook stack ended {status!r}"
    gate_arn = stack_outputs(cf, stack_id)["GateArn"]
    registered = cf.describe_type(Type="HOOK", TypeName=alias)
    assert registered["Arn"] == gate_arn, (
        f"the registry reads the hook at {registered['Arn']!r}, the stack reports {gate_arn!r}")

    # Positive control: the hook runs on the accepted name and lets the create through.
    ok = _create_queue(ctx, cc, sqs, accepted)
    assert ok["ProgressEvent"]["OperationStatus"] == "SUCCESS", (
        f"the accepted queue's request ended {ok['ProgressEvent']!r}")
    assert _gate_rows(ok, alias)[-1:] == [("HOOK_COMPLETE_SUCCEEDED", "FAIL", "PRE_PROVISION")], (
        f"hook events on the accepted create: {ok.get('HooksProgressEvent')!r}")
    ok_url = sqs.get_queue_url(QueueName=accepted)["QueueUrl"]
    assert ok_url.endswith(f"/{accepted}"), f"SQS resolves the accepted queue to {ok_url!r}"

    vetoed = _create_queue(ctx, cc, sqs, refused)
    event = vetoed["ProgressEvent"]
    # A hook veto fails the request before any handler runs: no handler ErrorCode, no Identifier.
    assert (event["OperationStatus"], event.get("ErrorCode"), event.get("Identifier")) == (
        "FAILED", None, None), f"the refused queue's request ended {event!r}"
    assert _gate_rows(vetoed, alias)[-1:] == [("HOOK_COMPLETE_FAILED", "FAIL", "PRE_PROVISION")], (
        f"hook events on the refused create: {vetoed.get('HooksProgressEvent')!r}")
    results = _hook_results(cf, event["HooksRequestToken"])
    seen = [(r.get("TypeName"), r.get("Status"), r.get("FailureMode")) for r in results]
    assert seen == [(alias, "HOOK_COMPLETE_FAILED", "FAIL")], (
        f"CloudFormation's hook results for the refused request: {seen!r}")
    assert _refused(lambda: sqs.get_queue_url(QueueName=refused)) == (
        _NO_QUEUE, "The specified queue does not exist."), "the vetoed queue exists in SQS"

    # Restore: with the hook's stack deleted, the same request for the refused name is created.
    delete_stack(cf, stack_id)
    gone = _refused(lambda: cf.describe_type(Type="HOOK", TypeName=alias))
    assert gone == ("TypeNotFoundException", f"The type '{alias}' cannot be found."), (
        f"the deleted hook still reads as {gone!r}")
    # A deleted hook can keep evaluating Cloud Control requests for a short propagation window
    # (seconds) with nothing to read that shows it ended, so the create is retried, bounded by
    # attempts and the time left; every attempt that fails must be the same hook's veto.
    pause = 2.0
    for _ in range(6):
        again = _create_queue(ctx, cc, sqs, refused)
        if again["ProgressEvent"]["OperationStatus"] == "SUCCESS":
            break
        assert (again["ProgressEvent"]["OperationStatus"], _gate_rows(again, alias)[-1:]) == (
            "FAILED", [("HOOK_COMPLETE_FAILED", "FAIL", "PRE_PROVISION")]), (
            f"a create after the hook's delete ended other than its veto: {again!r}")
        if (ctx.time_left() or 900.0) < 120 + pause:
            break
        time.sleep(pause)
        pause *= 2
    assert again["ProgressEvent"]["OperationStatus"] == "SUCCESS", (
        f"the refused name is still vetoed after its hook was deleted: {again['ProgressEvent']!r}")
    assert _gate_rows(again, alias) == [], (
        f"a deleted hook still ran on the request: {again.get('HooksProgressEvent')!r}")
    url = sqs.get_queue_url(QueueName=refused)["QueueUrl"]
    assert url.endswith(f"/{refused}"), f"SQS resolves the restored queue to {url!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
