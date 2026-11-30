"""cfn-apigw-apikey-without-name-gets-generated-name."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-apigw-apikey-without-name-gets-generated-name"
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


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An ApiKey declared without Name gets a CloudFormation-generated name built from a prefix
    of the stack name, the logical id and a random suffix, and the key's Ref is its id."""
    template = {"Resources": {"Key": {"Type": "AWS::ApiGateway::ApiKey", "Properties": {"Enabled": True}}},
                "Outputs": {"KeyId": {"Value": {"Ref": "Key"}}}}
    stack = _stack(ctx, template)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"stack ended {stack['StackStatus']!r}"
    key_id = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["KeyId"]
    key = ctx.client("apigateway").get_api_key(apiKey=key_id)
    assert key["id"] == key_id, f"Ref returned {key_id!r} but the key's id is {key['id']!r}"
    name = key.get("name")
    want_prefix = f"{stack['StackName'][:8]}-Key-"
    assert isinstance(name, str) and name.startswith(want_prefix) and len(name) == len(want_prefix) + 12, (
        f"expected a name of the form {want_prefix}<12-character suffix>, got {name!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
