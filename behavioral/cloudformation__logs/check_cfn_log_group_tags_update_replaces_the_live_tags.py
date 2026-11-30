"""cfn-log-group-tags-update-replaces-the-live-tags."""
from __future__ import annotations

import json
import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-log-group-tags-update-replaces-the-live-tags"
GROUP = "deploy"
SERVICES = ['cloudformation', 'logs']


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    """Bounded retry on an observable condition. RAISES on timeout, never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


def _stack(ctx, cfn, name: str, template: dict) -> None:
    cfn.create_stack(StackName=name, TemplateBody=json.dumps(template),
                     Tags=[{"Key": "sim2real", "Value": name}])
    ctx.on_cleanup(lambda: _delete_stack(cfn, name))
    _await_stack(cfn, name, "CREATE_COMPLETE")


def _await_stack(cfn, name: str, want: str) -> dict:
    stack = _poll_until(
        lambda: cfn.describe_stacks(StackName=name)["Stacks"][0],
        lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
        timeout_s=600.0, interval_s=3.0, description=f"stack {name} leaves *_IN_PROGRESS",
    )
    if stack["StackStatus"] != want:
        failed = [e.get("ResourceStatusReason") for e in cfn.describe_stack_events(StackName=name)["StackEvents"]
                  if e["ResourceStatus"].endswith("_FAILED")]
        raise AssertionError(f"stack {name} ended {stack['StackStatus']!r}, expected {want}: {failed!r}")
    return stack


def _delete_stack(cfn, name: str) -> None:
    try:
        cfn.delete_stack(StackName=name)
    except ClientError as exc:
        if "does not exist" in exc.response["Error"].get("Message", ""):
            return
        raise
    status = _poll_until(
        lambda: _status(cfn, name),
        lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
        timeout_s=600.0, interval_s=3.0, description=f"stack {name} deleted",
    )
    if status != "DELETE_COMPLETE":
        raise RuntimeError(f"stack {name} ended {status}")


def _status(cfn, name: str) -> str:
    """The stack's status; a stack that no longer resolves by name has finished deleting."""
    try:
        return cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in exc.response["Error"].get("Message", ""):
            return "DELETE_COMPLETE"
        raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating an AWS::Logs::LogGroup's Tags property in place replaces the tags on the live log
    group: the removed key is gone and the new key is present."""
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-cfntag-")
    group = f"/sim2real/{name}"

    def template(tags):
        return {"Resources": {"Group": {"Type": "AWS::Logs::LogGroup",
                                         "Properties": {"LogGroupName": group, "Tags": tags}}}}

    _stack(ctx, cfn, name, template([{"Key": "team", "Value": "alpha"}]))
    arn = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group][0]["logGroupArn"]
    own = lambda: {k: v for k, v in logs.list_tags_for_resource(resourceArn=arn)["tags"].items()
                   if not k.startswith(("aws:", "sim2real"))}
    assert own() == {"team": "alpha"}, f"after create the tags are {own()!r}"
    cfn.update_stack(StackName=name, TemplateBody=json.dumps(template([{"Key": "env", "Value": "beta"}])))
    _await_stack(cfn, name, "UPDATE_COMPLETE")
    assert own() == {"env": "beta"}, f"after the Tags update the live tags are {own()!r}; expected only env=beta"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
