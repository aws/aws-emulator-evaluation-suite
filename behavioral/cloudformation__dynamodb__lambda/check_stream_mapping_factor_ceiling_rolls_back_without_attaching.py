"""stream-mapping-factor-ceiling-rolls-back-without-attaching."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-mapping-factor-ceiling-rolls-back-without-attaching"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb", "lambda"]

_HANDLER_SOURCE = (
    "def handler(event, context):\n"
    "    return {\"seen\": len(event.get(\"Records\", []))}\n"
)

_RESOURCE_TEMPLATE = f"""AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Ledger:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      AttributeDefinitions:
        - AttributeName: Key
          AttributeType: S
      KeySchema:
        - AttributeName: Key
          KeyType: HASH
      StreamSpecification:
        StreamViewType: NEW_IMAGE
  ConsumerRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/service-role/AWSLambdaDynamoDBExecutionRole
  Consumer:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Role: !GetAtt ConsumerRole.Arn
      Timeout: 20
      Code:
        ZipFile: |
{chr(10).join('          ' + line for line in _HANDLER_SOURCE.splitlines())}
Outputs:
  StreamArn:
    Value: !GetAtt Ledger.StreamArn
  FunctionName:
    Value: !Ref Consumer
"""

_HOOK_TEMPLATE = """AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  SourceStreamArn:
    Type: String
  TargetFunctionName:
    Type: String
  Factor:
    Type: Number
Resources:
  StreamHook:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      EventSourceArn: !Ref SourceStreamArn
      FunctionName: !Ref TargetFunctionName
      StartingPosition: TRIM_HORIZON
      BatchSize: 5
      ParallelizationFactor: !Ref Factor
Outputs:
  MappingId:
    Value: !Ref StreamHook
"""

_TERMINAL_STATUSES = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _stack_gone(exc: ClientError) -> bool:
    err = exc.response.get("Error", {})
    return err.get("Code") == "ValidationError" and "does not exist" in err.get("Message", "")


def _settle(ctx, cfn, name: str, cap_s: float = 600.0, poll_s: float = 5.0) -> dict:
    """Describe ``name`` until it leaves every *_IN_PROGRESS status and return that description."""
    stop_at = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        if stack["StackStatus"] in _TERMINAL_STATUSES:
            return stack
        if time.monotonic() >= stop_at:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended with {name!r} at {stack['StackStatus']!r}")
            raise AssertionError(f"{name!r} still {stack['StackStatus']!r} after {cap_s}s")
        time.sleep(poll_s)


def _tear_down_stack(cfn, name: str, cap_s: float = 300.0, poll_s: float = 5.0) -> None:
    """Issue DeleteStack and block until the stack is gone; DELETE_FAILED or a stall raises."""
    try:
        cfn.delete_stack(StackName=name)
    except ClientError as exc:
        if _stack_gone(exc):
            return
        raise
    stop_at = time.monotonic() + cap_s
    while time.monotonic() < stop_at:
        try:
            status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if _stack_gone(exc):
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"teardown of {name!r} ended in DELETE_FAILED")
        time.sleep(poll_s)
    raise AssertionError(f"teardown of {name!r} had not finished after {cap_s}s")


def _hook_failure_reasons(cfn, stack_name: str) -> list:
    """Every ResourceStatusReason the StreamHook resource logged with CREATE_FAILED, across all pages."""
    reasons = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_name):
        reasons.extend(
            ev.get("ResourceStatusReason", "")
            for ev in page["StackEvents"]
            if (ev["LogicalResourceId"], ev["ResourceStatus"]) == ("StreamHook", "CREATE_FAILED")
        )
    return reasons


_REASON_PREFIX = (
    'Resource handler returned message: "Model validation failed '
    '(#/ParallelizationFactor: failed validation constraint for keyword [maximum])" '
    "(RequestToken: "
)
_REASON_SUFFIX = ", HandlerErrorCode: InvalidRequest)"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _assert_ceiling_reason(reasons: list) -> None:
    """Exactly one CREATE_FAILED reason, equal to the fixed text around one server-minted UUID."""
    assert len(reasons) == 1, f"StreamHook should log one CREATE_FAILED event, logged {reasons!r}"
    reason = reasons[0]
    token = reason[len(_REASON_PREFIX):-len(_REASON_SUFFIX)] if reason.endswith(_REASON_SUFFIX) else ""
    assert _UUID.fullmatch(token) and reason == _REASON_PREFIX + token + _REASON_SUFFIX, (
        f"StreamHook failure text {reason!r} is not {_REASON_PREFIX!r} + <uuid> + {_REASON_SUFFIX!r}"
    )


def _mappings_on(lam, function_name: str) -> list:
    """UUIDs of every event source mapping that targets ``function_name``."""
    return [
        m["UUID"]
        for page in lam.get_paginator("list_event_source_mappings").paginate(FunctionName=function_name)
        for m in page["EventSourceMappings"]
    ]


def _launch(ctx, cfn, template: str, params: dict, *, prefix: str, capabilities=()) -> dict:
    """Create a tagged stack, register its teardown at once, and return its settled description."""
    name = ctx.unique_name(prefix)
    cfn.create_stack(
        StackName=name,
        TemplateBody=template,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
        Capabilities=list(capabilities),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _tear_down_stack(cfn, name))
    return _settle(ctx, cfn, name)


@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:deploy", "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A Lambda::EventSourceMapping with ParallelizationFactor=11 fails to create and the
    stack rolls back to ROLLBACK_COMPLETE, leaving the target function with no mapping;
    the identical stack at ParallelizationFactor=10 creates and attaches one mapping."""
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    base = _launch(ctx, cfn, _RESOURCE_TEMPLATE, {}, prefix="sim2real-stk-res-", capabilities=["CAPABILITY_IAM"])
    assert base["StackStatus"] == "CREATE_COMPLETE", (
        f"table/function stack settled in {base['StackStatus']!r}; it has to exist before the hooks"
    )
    exported = {o["OutputKey"]: o["OutputValue"] for o in base.get("Outputs", [])}
    fn_name = exported["FunctionName"]

    def hook_params(factor: int) -> dict:
        return {
            "SourceStreamArn": exported["StreamArn"],
            "TargetFunctionName": fn_name,
            "Factor": str(factor),
        }

    over = _launch(ctx, cfn, _HOOK_TEMPLATE, hook_params(11), prefix="sim2real-stk-hook-")
    assert over["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"a factor one above the ceiling left the hook stack in {over['StackStatus']!r}, not ROLLBACK_COMPLETE"
    )
    _assert_ceiling_reason(_hook_failure_reasons(cfn, over["StackName"]))
    leftover = _mappings_on(lam, fn_name)
    assert leftover == [], f"the rolled-back hook still left mappings {leftover!r} on {fn_name!r}"

    # Positive control: the ceiling itself is accepted and attaches exactly one mapping.
    at_ceiling = _launch(ctx, cfn, _HOOK_TEMPLATE, hook_params(10), prefix="sim2real-stk-hook-")
    assert at_ceiling["StackStatus"] == "CREATE_COMPLETE", (
        f"a factor at the ceiling left the hook stack in {at_ceiling['StackStatus']!r}, not CREATE_COMPLETE"
    )
    created_uuid = {o["OutputKey"]: o["OutputValue"] for o in at_ceiling["Outputs"]}["MappingId"]
    on_function = _mappings_on(lam, fn_name)
    assert on_function == [created_uuid], (
        f"{fn_name!r} lists mappings {on_function!r}; only the stack's own {created_uuid!r} belongs there"
    )
    factor = lam.get_event_source_mapping(UUID=created_uuid)["ParallelizationFactor"]
    assert factor == 10, f"GetEventSourceMapping on the accepted hook reads factor {factor!r} instead of 10"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
