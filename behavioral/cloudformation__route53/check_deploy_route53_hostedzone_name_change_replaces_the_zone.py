"""deploy-route53-hostedzone-name-change-replaces-the-zone."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-hostedzone-name-change-replaces-the-zone"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _budget(ctx, default_s: float) -> float:
    """Seconds a wait may take: the runner's remaining time when it has one, else ``default_s``."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left - 60.0))


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """Poll the stack by id until its status is settled; raise if it is not within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and require DELETE_COMPLETE; a stack already deleted is left alone."""
    status = _settle(cfn, stack_id, 600)
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, 600)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _body(zone_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Zone": {
                "Type": "AWS::Route53::HostedZone",
                "Properties": {"Name": zone_name,
                               "HostedZoneConfig": {"Comment": "sim2real replacement zone"}},
            },
        },
        "Outputs": {"ZoneId": {"Value": {"Ref": "Zone"}}},
    })


def _zone_id(cfn, stack_id: str) -> str:
    outs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    found = [o["OutputValue"] for o in outs if o["OutputKey"] == "ZoneId"]
    assert len(found) == 1, f"stack outputs carry no single ZoneId: {outs!r}"
    return found[0]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing Name on a deployed AWS::Route53::HostedZone replaces it: the update mints a new
    zone carrying the new name, and the zone with the old id no longer exists.
    """
    cfn = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    base = ctx.unique_name("sim2real-xsvc-hzr-")
    first_name, second_name = f"a-{base}.test.", f"b-{base}.test."

    stack_name = ctx.unique_name("sim2real-xsvc-hzr-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(first_name),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    assert stack_id.startswith("arn:aws") and ":stack/" in stack_id, f"StackId shape: {stack_id!r}"

    created = _settle(cfn, stack_id, _budget(ctx, 600))
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"
    old_id = _zone_id(cfn, stack_id)
    assert old_id.startswith("Z") and old_id.isalnum(), f"zone id shape: {old_id!r}"
    old_zone = r53.get_hosted_zone(Id=old_id)["HostedZone"]
    assert old_zone["Name"] == first_name, f"deployed zone is named {old_zone['Name']!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_body(second_name))
    updated = _settle(cfn, stack_id, _budget(ctx, 600))
    assert updated == "UPDATE_COMPLETE", f"stack update ended {updated!r}"

    new_id = _zone_id(cfn, stack_id)
    assert new_id.startswith("Z") and new_id.isalnum(), f"zone id shape: {new_id!r}"
    assert new_id != old_id, "a Name change kept the same hosted zone id instead of replacing it"
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Zone")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == new_id, (
        f"the stack resource points at {physical['StackResourceDetail']['PhysicalResourceId']!r}"
    )

    new_zone = r53.get_hosted_zone(Id=new_id)["HostedZone"]
    assert new_zone["Name"] == second_name, f"replacement zone is named {new_zone['Name']!r}"
    assert new_zone["Config"].get("Comment") == "sim2real replacement zone", (
        f"replacement zone comment is {new_zone['Config'].get('Comment')!r}"
    )

    code, message = _refusal(lambda: r53.get_hosted_zone(Id=old_id))
    assert code == "NoSuchHostedZone", f"reading the replaced zone gave {code!r}"
    assert message.replace(old_id, "<id>") == "No hosted zone found with ID: <id>", (
        f"message was {message!r}"
    )

    listed = r53.list_hosted_zones_by_name(DNSName=first_name, MaxItems="1")["HostedZones"]
    assert all(z["Name"] != first_name for z in listed), (
        f"a zone named {first_name!r} is still listed after replacement: {len(listed)} found"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
