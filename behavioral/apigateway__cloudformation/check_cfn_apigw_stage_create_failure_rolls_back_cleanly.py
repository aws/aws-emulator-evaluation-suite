"""cfn-apigw-stage-create-failure-rolls-back-cleanly."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-apigw-stage-create-failure-rolls-back-cleanly"
GROUP = "deploy"
SERVICES = ['apigateway', 'cloudformation']


def _poll(probe, predicate, description, timeout_s=150.0, interval_s=3.0):
    """Poll probe() until predicate holds (stage/permission propagation); raise on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            last = probe()
        except OSError as exc:
            last = ("connection error", repr(exc))
        else:
            if predicate(last):
                return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description}: not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _stack(ctx, template):
    """Create a stack (deleted at teardown) and wait until it leaves *_IN_PROGRESS; returns it."""
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-behav-stk-")
    cfn.create_stack(StackName=name, TemplateBody=json.dumps(template), Capabilities=["CAPABILITY_IAM"],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_stack(cfn, name))
    stack = _poll(lambda: cfn.describe_stacks(StackName=name)["Stacks"][0],
                  lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
                  f"stack {name} settling", timeout_s=600, interval_s=5)
    return stack


def _delete_stack(cfn, name):
    cfn.delete_stack(StackName=name)
    cfn.get_waiter("stack_delete_complete").wait(StackName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 300})


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Stage whose ClientCertificateId names no certificate fails to create and the stack rolls
    back to ROLLBACK_COMPLETE: the failed stage is not left behind to block the deployment's delete."""
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {"Type": "AWS::ApiGateway::RestApi",
                    "Properties": {"Name": ctx.unique_name("sim2real-behav-apigw-")}},
            "Root": {"Type": "AWS::ApiGateway::Method", "Properties": {
                "RestApiId": {"Ref": "Api"}, "ResourceId": {"Fn::GetAtt": ["Api", "RootResourceId"]},
                "HttpMethod": "GET", "AuthorizationType": "NONE",
                "Integration": {"Type": "MOCK", "RequestTemplates": {"application/json": '{"statusCode": 200}'},
                                "IntegrationResponses": [{"StatusCode": "200"}]},
                "MethodResponses": [{"StatusCode": "200"}]}},
            "Dep": {"Type": "AWS::ApiGateway::Deployment", "DependsOn": "Root",
                    "Properties": {"RestApiId": {"Ref": "Api"}}},
            "Stage": {"Type": "AWS::ApiGateway::Stage", "Properties": {
                "RestApiId": {"Ref": "Api"}, "DeploymentId": {"Ref": "Dep"}, "StageName": "live",
                "ClientCertificateId": "nosuchcert"}},
        },
    }
    stack = _stack(ctx, template)
    cfn = ctx.client("cloudformation")
    events = cfn.describe_stack_events(StackName=stack["StackName"])["StackEvents"]
    failed = {(e["LogicalResourceId"], e["ResourceStatus"]) for e in events if e["ResourceStatus"].endswith("_FAILED")}
    assert ("Stage", "CREATE_FAILED") in failed, f"expected the Stage to fail to create, failures were {failed!r}"
    assert stack["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"expected ROLLBACK_COMPLETE, got {stack['StackStatus']!r} ({stack.get('StackStatusReason')!r}); "
        f"failures {sorted(failed)!r}")
    assert not any(s == "DELETE_FAILED" for _, s in failed), f"rollback left a resource behind: {sorted(failed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
