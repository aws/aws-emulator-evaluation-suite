"""drift-flags-an-equal-but-not-identical-ipv6-ingress-source."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "drift-flags-an-equal-but-not-identical-ipv6-ingress-source"
GROUP = "drift"
SERVICES = ["cloudformation", "ec2"]

_STACK_BUDGET_S = 600.0
_DRIFT_BUDGET_S = 300.0
_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
# The same documentation prefix written two ways: EC2 keeps the lower-case canonical form.
_MIXED_CASE = "2001:DB8::/32"
_CANONICAL = "2001:db8::/32"


def _template(tag_value):
    def group(desc, cidr):
        return {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": desc,
            "VpcId": {"Ref": "Net"},
            "SecurityGroupIngress": [
                {"IpProtocol": "6", "FromPort": 443, "ToPort": 443, "CidrIpv6": cidr},
            ],
            "Tags": [{"Key": "sim2real", "Value": tag_value}],
        }}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.61.0.0/16",
                "Tags": [{"Key": "sim2real", "Value": tag_value}],
            }},
            "MixedCase": group("ingress source in mixed case", _MIXED_CASE),
            "Canonical": group("ingress source in canonical case", _CANONICAL),
        },
    })


def _stack_status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _await_stack(cf, stack_id, budget_s):
    """Poll the stack until it leaves every *_IN_PROGRESS state; return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _stack_status(cf, stack_id)
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id):
    """Delete the stack and raise unless it reaches DELETE_COMPLETE."""
    if _stack_status(cf, stack_id) == "DELETE_COMPLETE":
        return
    if _stack_status(cf, stack_id).endswith("_IN_PROGRESS"):
        _await_stack(cf, stack_id, _STACK_BUDGET_S)
    cf.delete_stack(StackName=stack_id)
    status = _await_stack(cf, stack_id, _STACK_BUDGET_S)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _physical_ids(cf, stack_id):
    rows = cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    return {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in rows}


def _ipv6_sources(ec2, group_id):
    perms = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["IpPermissions"]
    return sorted((p["IpProtocol"], p.get("FromPort"), p.get("ToPort"), r["CidrIpv6"])
                  for p in perms for r in p.get("Ipv6Ranges", []))


def _resource_drifts(cf, stack_id):
    rows = []
    kw = {"StackName": stack_id}
    while True:
        page = cf.describe_stack_resource_drifts(**kw)
        rows.extend(page["StackResourceDrifts"])
        if not page.get("NextToken"):
            return {r["LogicalResourceId"]: r for r in rows}
        kw["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Stack drift flags an ingress IPv6 source written in mixed case, which EC2 stores lower-cased.

    The twin group written in the canonical form stays IN_SYNC, and a protocol number is not drift.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-drift-case-")

    created = {}

    def _cleanup():
        if "id" in created:
            _remove_stack(cf, created["id"])

    ctx.on_cleanup(_cleanup)
    created["id"] = cf.create_stack(StackName=name, TemplateBody=_template(name),
                                    Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    stack_id = created["id"]
    arn_shape = (rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}"
                 rf":stack/{re.escape(name)}/[0-9a-f-]+")
    assert re.fullmatch(arn_shape, stack_id), "StackId is not this stack's ARN"
    status = _await_stack(cf, stack_id, _STACK_BUDGET_S)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"

    ids = _physical_ids(cf, stack_id)
    shapes = {k: bool(re.fullmatch(r"sg-[0-9a-f]+", ids.get(k, "")))
              for k in ("MixedCase", "Canonical")}
    assert shapes == {"MixedCase": True, "Canonical": True}, (
        f"group ids shaped sg-<hex>: {shapes!r}"
    )
    # EC2 holds both rules as the same canonical value: equal, but one template differs in case.
    got_mixed = _ipv6_sources(ec2, ids["MixedCase"])
    got_canon = _ipv6_sources(ec2, ids["Canonical"])
    want = [("tcp", 443, 443, _CANONICAL)]
    assert (got_mixed, got_canon) == (want, want), (
        f"EC2 rules: mixed-case group {got_mixed!r}, canonical group {got_canon!r}; want {want!r}"
    )

    detection = cf.detect_stack_drift(StackName=stack_id)["StackDriftDetectionId"]
    assert isinstance(detection, str) and detection, "StackDriftDetectionId is empty"
    deadline = time.monotonic() + _DRIFT_BUDGET_S
    while True:
        det = cf.describe_stack_drift_detection_status(StackDriftDetectionId=detection)
        if det["DetectionStatus"] != "DETECTION_IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"drift detection still running after {_DRIFT_BUDGET_S:.0f}s")
        time.sleep(2)
    summary = (det["DetectionStatus"], det.get("StackDriftStatus"),
               det.get("DriftedStackResourceCount"))
    assert summary == ("DETECTION_COMPLETE", "DRIFTED", 1), f"detection summary {summary!r}"

    drifts = _resource_drifts(cf, stack_id)
    states = {k: v["StackResourceDriftStatus"] for k, v in drifts.items()}
    assert states == {"Net": "IN_SYNC", "MixedCase": "MODIFIED", "Canonical": "IN_SYNC"}, (
        f"per-resource drift {states!r}"
    )
    diffs = sorted((d["PropertyPath"], d["ExpectedValue"], d["ActualValue"], d["DifferenceType"])
                   for d in drifts["MixedCase"]["PropertyDifferences"])
    want_diffs = [("/SecurityGroupIngress/0/CidrIpv6", _MIXED_CASE, _CANONICAL, "NOT_EQUAL")]
    assert diffs == want_diffs, f"property differences {diffs!r}, expected {want_diffs!r}"

    _remove_stack(cf, stack_id)
    try:
        left = ec2.describe_security_groups(GroupIds=[ids["MixedCase"]])["SecurityGroups"]
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        want_err = ("InvalidGroup.NotFound",
                    f"The security group '{ids['MixedCase']}' does not exist")
        assert err == want_err, f"after the stack delete the group read {err!r}"
    else:
        raise AssertionError(f"group still listed after the stack delete: {left!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
