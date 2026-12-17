"""deploy-zonal-autoshift-configuration-tags-property-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-zonal-autoshift-configuration-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["arc-zonal-shift", "cloudformation"]


def _settle(read, done, budget_s, what):
    """Poll ``read()`` every 2 s until it returns a value in ``done``; raise when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value in done:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id):
    """Delete a stack that holds only a change set and wait for DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(
        lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
        {"DELETE_COMPLETE", "DELETE_FAILED"}, 300.0, "stack delete",
    )
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _template(ctx, label, extra):
    """One ZonalAutoshiftConfiguration naming a load balancer and alarm that are never created."""
    lb = (f"arn:aws:elasticloadbalancing:{ctx.region}:{ctx.account}:loadbalancer/net/"
          f"{label[:32]}/a1b2c3d4e5f60718")
    alarm = f"arn:aws:cloudwatch:{ctx.region}:{ctx.account}:alarm:{label}"
    props = {
        "ResourceIdentifier": lb,
        "PracticeRunConfiguration": {
            "OutcomeAlarms": [{"Type": "CLOUDWATCH", "AlarmIdentifier": alarm}],
        },
        **extra,
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Autoshift": {"Type": "AWS::ARCZonalShift::ZonalAutoshiftConfiguration",
                          "Properties": props},
        },
    })


def _plan(ctx, cfn, extra):
    """Create a CREATE change set; return its status, execution status and failed validations."""
    stack = ctx.unique_name("sim2real-arctag-")
    made = cfn.create_change_set(
        StackName=stack, ChangeSetName="plan", ChangeSetType="CREATE",
        TemplateBody=_template(ctx, stack, extra), Tags=[{"Key": "sim2real", "Value": stack}],
    )
    ctx.on_cleanup(lambda sid=made["StackId"]: _drop_stack(cfn, sid))
    status = _settle(lambda: cfn.describe_change_set(ChangeSetName=made["Id"])["Status"],
                     {"CREATE_COMPLETE", "FAILED"}, 300.0, "change set")
    execution = cfn.describe_change_set(ChangeSetName=made["Id"])["ExecutionStatus"]
    events = []
    token = None
    while True:
        page = cfn.describe_events(ChangeSetName=made["Id"], **({"NextToken": token} if token else {}))
        events.extend(page["OperationEvents"])
        token = page.get("NextToken")
        if not token:
            break
    failed = sorted(
        (e["ValidationName"], e["LogicalResourceId"], e["ValidationPath"])
        for e in events
        if e.get("EventType") == "VALIDATION_ERROR" and e.get("ValidationStatus") == "FAILED"
    )
    return status, execution, failed


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ZonalAutoshiftConfiguration declaring Tags fails property validation at the Tags path and
    its change set cannot be executed, while the same template without Tags plans cleanly.
    """
    cfn = ctx.client("cloudformation")

    control = _plan(ctx, cfn, {})
    assert control == ("CREATE_COMPLETE", "AVAILABLE", []), (
        f"the template without Tags planned as {control!r}"
    )

    tagged = _plan(ctx, cfn, {"Tags": [{"Key": "team", "Value": "payments"}]})
    want = ("FAILED", "UNAVAILABLE",
            [("PROPERTY_VALIDATION", "Autoshift", "/Resources/Autoshift/Properties/Tags")])
    assert tagged == want, f"the template with Tags planned as {tagged!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
