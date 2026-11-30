"""cfn-elbv2-tags-update-in-place-reaches-load-balancer-and-target-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-elbv2-tags-update-in-place-reaches-load-balancer-and-target-group"
GROUP = "deploy"
SERVICES = ['cloudformation', 'elbv2']

# ===== helpers =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _poll_until(probe, predicate, *, timeout_s=60, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _vpc_and_subnets(ctx, num_subnets=2):
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [net.vpc_id]},
        {"Name": "subnet-id", "Values": net.subnet_ids},
    ])["Subnets"]
    per_az = {}
    for sub in sorted(subnets, key=lambda s: s["SubnetId"]):
        per_az.setdefault(sub["AvailabilityZone"], sub["SubnetId"])
    subnet_ids = [per_az[az] for az in sorted(per_az)][:num_subnets]
    assert len(subnet_ids) == num_subnets, (
        f"the run's network {net.vpc_id} exposes {len(subnet_ids)} AZ subnets, need {num_subnets}"
    )
    return net.vpc_id, subnet_ids


# ===== end helpers =====


_TEMPLATE = {
    "Parameters": {"Vpc": {"Type": "String"}, "S1": {"Type": "String"}, "S2": {"Type": "String"},
                   "Env": {"Type": "String"}},
    "Resources": {
        "Lb": {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {
            "Scheme": "internal", "Subnets": [{"Ref": "S1"}, {"Ref": "S2"}],
            "Tags": [{"Key": "env", "Value": {"Ref": "Env"}}]}},
        "Tg": {"Type": "AWS::ElasticLoadBalancingV2::TargetGroup", "Properties": {
            "Port": 80, "Protocol": "HTTP", "VpcId": {"Ref": "Vpc"},
            "Tags": [{"Key": "env", "Value": {"Ref": "Env"}}]}},
    },
    "Outputs": {"Lb": {"Value": {"Ref": "Lb"}}, "Tg": {"Value": {"Ref": "Tg"}}},
}


def _wait_stack(cf, name, want):
    stack = _poll_until(lambda: cf.describe_stacks(StackName=name)["Stacks"][0],
                        lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
                        timeout_s=900, interval_s=5, description=f"stack {name} settling")
    assert stack["StackStatus"] == want, f"stack {name} is {stack['StackStatus']}: {stack.get('StackStatusReason')}"
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stack update that changes only the Tags of a load balancer and a target group applies
    the new tag values in place: the same resources then carry env=green, not the old env=blue.
    """
    cf = ctx.client("cloudformation")
    elb = ctx.client("elbv2")
    vpc_id, subnet_ids = _vpc_and_subnets(ctx)
    name = ctx.unique_name("sim2real-behav-cfn-")[:64]

    def params(env):
        return [{"ParameterKey": "Vpc", "ParameterValue": vpc_id},
                {"ParameterKey": "S1", "ParameterValue": subnet_ids[0]},
                {"ParameterKey": "S2", "ParameterValue": subnet_ids[1]},
                {"ParameterKey": "Env", "ParameterValue": env}]

    cf.create_stack(StackName=name, TemplateBody=json.dumps(_TEMPLATE), Parameters=params("blue"),
                    Tags=list(_TAGS))

    def _stack_status():
        try:
            return cf.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in exc.response["Error"].get("Message", ""):
                return "DELETE_COMPLETE"
            raise

    def _drop_stack():
        cf.delete_stack(StackName=name)
        status = _poll_until(_stack_status, lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
                             timeout_s=900, interval_s=5, description=f"stack {name} deleted")
        assert status == "DELETE_COMPLETE", f"stack {name} ended {status}"

    ctx.on_cleanup(_drop_stack)
    first = _wait_stack(cf, name, "CREATE_COMPLETE")

    def env_tags(out):
        descs = elb.describe_tags(ResourceArns=[out["Lb"], out["Tg"]])["TagDescriptions"]
        return {d["ResourceArn"]: {t["Key"]: t["Value"] for t in d["Tags"]}.get("env") for d in descs}

    assert env_tags(first) == {first["Lb"]: "blue", first["Tg"]: "blue"}, env_tags(first)
    cf.update_stack(StackName=name, TemplateBody=json.dumps(_TEMPLATE), Parameters=params("green"))
    second = _wait_stack(cf, name, "UPDATE_COMPLETE")
    assert second == first, f"a tags-only update replaced resources: {first!r} -> {second!r}"
    got = env_tags(second)
    assert got == {first["Lb"]: "green", first["Tg"]: "green"}, (
        f"after the update to env=green the resources are tagged {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
