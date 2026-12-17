"""cloudcontrol-delete-hands-hook-current-model-as-resource-properties."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-delete-hands-hook-current-model-as-resource-properties"
GROUP = "cross-service"
SERVICES = ["cloudcontrol", "cloudformation"]

_TYPE = "AWS::CloudFormation::Stack"
_INNER = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Tick": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})

# A WARN-mode Lambda hook on Cloud Control creates and deletes of stacks; its message reports the
# shape of the target model it was handed.
_HOOK_TEMPLATE = """
AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  HookAlias: {Type: String}
Resources:
  ReporterRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: {Service: lambda.amazonaws.com}
            Action: sts:AssumeRole
  Reporter:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.13
      Handler: index.handler
      Timeout: 10
      Role: !GetAtt ReporterRole.Arn
      Code:
        ZipFile: |
          import json
          def handler(event, context):
              model = (event.get("requestData") or {}).get("targetModel") or {}
              def outline(value):
                  return sorted(value) if isinstance(value, dict) else value
              now = model.get("resourceProperties")
              report = {"point": event.get("actionInvocationPoint"),
                        "current": outline(now),
                        "previous": outline(model.get("previousResourceProperties")),
                        "name": now.get("StackName") if isinstance(now, dict) else None}
              return {"hookStatus": "SUCCESS", "message": json.dumps(report, sort_keys=True),
                      "clientRequestToken": event.get("clientRequestToken")}
  CallerRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: {Service: hooks.cloudformation.amazonaws.com}
            Action: sts:AssumeRole
      Policies:
        - PolicyName: call-reporter
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action: lambda:InvokeFunction
                Resource: !GetAtt Reporter.Arn
  ReportingHook:
    Type: AWS::CloudFormation::LambdaHook
    Properties:
      Alias: !Ref HookAlias
      LambdaFunction: !GetAtt Reporter.Arn
      ExecutionRole: !GetAtt CallerRole.Arn
      FailureMode: WARN
      HookStatus: ENABLED
      TargetOperations: [CLOUD_CONTROL]
      TargetFilters:
        Actions: [CREATE, DELETE]
        TargetNames: [AWS::CloudFormation::Stack]
"""


def _status_of(cfn, stack_id: str, budget_s: float = 600.0) -> str:
    """The stack's status once no operation on it is in progress."""
    limit = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"stack stayed {status!r} for {budget_s}s")
        time.sleep(2)


def _delete_named(cfn, name: str) -> None:
    """Delete the stack named ``name`` if CloudFormation holds it live, and wait for the delete."""
    try:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack["StackId"])
    status = _status_of(cfn, stack["StackId"])
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {name} delete ended {status!r}")


def _request(cc, token: str, budget_s: float = 300.0) -> dict:
    """GetResourceRequestStatus once the request is no longer pending or in progress."""
    limit = time.monotonic() + budget_s
    while True:
        answer = cc.get_resource_request_status(RequestToken=token)
        if answer["ProgressEvent"]["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return answer
        if time.monotonic() > limit:
            raise AssertionError(f"resource request stayed {answer['ProgressEvent']!r} for {budget_s}s")
        time.sleep(2)


def _report(cfn, answer: dict, alias: str) -> dict:
    """The hook's report for one request, read from CloudFormation's hook results."""
    token = answer["ProgressEvent"].get("HooksRequestToken")
    assert token, f"the request carries no hooks request token: {answer['ProgressEvent']!r}"
    rows = cfn.list_hook_results(TargetType="CLOUD_CONTROL", TargetId=token)["HookResults"]
    mine = [(r.get("Status"), r.get("HookStatusReason")) for r in rows if r.get("TypeName") == alias]
    assert len(mine) == 1 and mine[0][0] == "HOOK_COMPLETE_SUCCEEDED", f"the hook's results: {mine!r}"
    pushed = [h.get("HookStatusMessage") for h in answer.get("HooksProgressEvent", [])
              if h.get("HookTypeName") == alias and h.get("HookStatus") == "HOOK_COMPLETE_SUCCEEDED"]
    assert pushed == [mine[0][1]], f"Cloud Control reports {pushed!r}, CloudFormation {mine[0][1]!r}"
    return json.loads(mine[0][1])


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Lambda hook on a Cloud Control delete is handed the resource's current model, the keys
    Cloud Control reads for it, as resourceProperties with no previous properties; on the create it
    is handed exactly the desired state's keys.
    """
    cfn = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")
    alias = f"Simreal::Hookinput::H{uuid.uuid4().hex[:10]}"
    hook_name = ctx.unique_name("sim2real-xsvc-cchin-")
    ctx.on_cleanup(lambda n=hook_name: _delete_named(cfn, n))
    hook_stack = cfn.create_stack(
        StackName=hook_name, TemplateBody=_HOOK_TEMPLATE, Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "HookAlias", "ParameterValue": alias}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    built = _status_of(cfn, hook_stack)
    assert built == "CREATE_COMPLETE", f"the hook stack ended {built!r}"

    name = ctx.unique_name("sim2real-xsvc-cctgt-")
    ctx.on_cleanup(lambda n=name: _delete_named(cfn, n))
    desired = {"StackName": name, "TemplateBody": _INNER, "Tags": [{"Key": "sim2real", "Value": CHECK}]}
    created = _request(cc, cc.create_resource(TypeName=_TYPE, DesiredState=json.dumps(desired))[
        "ProgressEvent"]["RequestToken"])
    assert created["ProgressEvent"]["OperationStatus"] == "SUCCESS", f"create ended {created['ProgressEvent']!r}"
    on_create = _report(cfn, created, alias)
    want = {"point": "CREATE_PRE_PROVISION", "current": sorted(desired), "previous": None, "name": name}
    assert on_create == want, f"the hook saw {on_create!r} on the create, expected {want!r}"

    stack_id = created["ProgressEvent"]["Identifier"]
    model = json.loads(cc.get_resource(TypeName=_TYPE, Identifier=stack_id)["ResourceDescription"]["Properties"])
    deleted = _request(cc, cc.delete_resource(TypeName=_TYPE, Identifier=stack_id)["ProgressEvent"]["RequestToken"])
    assert deleted["ProgressEvent"]["OperationStatus"] == "SUCCESS", f"delete ended {deleted['ProgressEvent']!r}"
    on_delete = _report(cfn, deleted, alias)
    want = {"point": "DELETE_PRE_PROVISION", "current": sorted(model), "previous": None, "name": name}
    assert on_delete == want, f"the hook saw {on_delete!r} on the delete, expected {want!r}"
    final = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"the target stack reads {final!r} after the delete"

    _delete_named(cfn, hook_name)
    gone = cfn.describe_stacks(StackName=hook_stack)["Stacks"][0]["StackStatus"]
    assert gone == "DELETE_COMPLETE", f"the hook stack's delete ended {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
