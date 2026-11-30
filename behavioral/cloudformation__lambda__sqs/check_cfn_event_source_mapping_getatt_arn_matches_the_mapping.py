"""cfn-event-source-mapping-getatt-arn-matches-the-mapping."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-event-source-mapping-getatt-arn-matches-the-mapping"
GROUP = "deploy"
SERVICES = ['cloudformation', 'lambda', 'sqs']


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt EventSourceMappingArn of an AWS::Lambda::EventSourceMapping is the ARN Lambda reports
    for the mapping whose id Ref and GetAtt Id return.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventsourcemapping.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    role = _role(ctx, iam, "sim2real-esmga-", ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                 "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])
    fn = ctx.unique_name("sim2real-esmga-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    body = json.dumps({"Resources": {
        "Queue": {"Type": "AWS::SQS::Queue"},
        "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": fn, "Runtime": "python3.12", "Handler": "index.handler", "Role": role,
            "Code": {"ZipFile": "def handler(event, context):\n    return 1\n"}}},
        "Mapping": {"Type": "AWS::Lambda::EventSourceMapping", "Properties": {
            "FunctionName": {"Ref": "Fn"}, "EventSourceArn": {"Fn::GetAtt": ["Queue", "Arn"]}, "Enabled": False}}},
        "Outputs": {"Ref": {"Value": {"Ref": "Mapping"}}, "Id": {"Value": {"Fn::GetAtt": ["Mapping", "Id"]}},
                    "Arn": {"Value": {"Fn::GetAtt": ["Mapping", "EventSourceMappingArn"]}}}})
    stack_id, status = _create_stack_retry_on_role_propagation(ctx, cfn, "sim2real-esmga-", body)
    assert status == "CREATE_COMPLETE", f"create ended {status}: {_failures(cfn, stack_id)!r}"
    out = _outputs(cfn, stack_id)
    assert out.get("Ref") and out.get("Ref") == out.get("Id"), f"Ref and GetAtt Id differ: {out!r}"
    mapping = lam.get_event_source_mapping(UUID=out["Ref"])
    want = f"arn:{mapping['FunctionArn'].split(':')[1]}:lambda:{ctx.region}:{ctx.account}:event-source-mapping:{out['Ref']}"
    assert mapping["EventSourceMappingArn"] == want, f"GetEventSourceMapping ARN {mapping['EventSourceMappingArn']!r}"
    assert out.get("Arn") == want, f"GetAtt EventSourceMappingArn {out.get('Arn')!r}, expected {want!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _role(ctx, iam, prefix: str, actions: list) -> str:
    """An execution role Lambda can assume, allowed ``actions``; deleted at cleanup."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
        "Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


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


def _create_stack_retry_on_role_propagation(ctx, cfn, prefix: str, body: str, *, budget_s: float = 180.0):
    """(stack id, terminal status) of a create, redone once the role lands if CloudFormation's
    single internal attempt beat IAM's own trust-policy propagation."""
    deadline = time.monotonic() + budget_s
    while True:
        stack_id, status = _create_stack(ctx, cfn, prefix, body)
        if status == "CREATE_COMPLETE" or time.monotonic() >= deadline:
            return stack_id, status
        if not any("cannot be assumed by Lambda" in (reason or "") for _, reason in _failures(cfn, stack_id)):
            return stack_id, status
        time.sleep(3)


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o.get("OutputValue") for o in stack.get("Outputs", [])}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
