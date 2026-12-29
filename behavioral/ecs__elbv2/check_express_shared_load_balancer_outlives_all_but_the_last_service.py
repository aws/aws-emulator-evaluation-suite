"""express-shared-load-balancer-outlives-all-but-the-last-service."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "express-shared-load-balancer-outlives-all-but-the-last-service"
GROUP = "express-gateway"
SERVICES = ["ecs", "elbv2"]

_PROVISION_WAIT_S = 720.0
_RETIRE_WAIT_S = 420.0
_DRAIN_WAIT_S = 780.0
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"

# Permissions ECS uses, as the infrastructure role, to build and remove what fronts the service.
_INFRA_ACTIONS = {
    "elasticloadbalancing": [
        "CreateLoadBalancer", "CreateListener", "CreateRule", "CreateTargetGroup", "AddTags",
        "ModifyLoadBalancerAttributes", "ModifyListener", "ModifyRule", "ModifyTargetGroup",
        "ModifyTargetGroupAttributes", "SetRulePriorities", "AddListenerCertificates",
        "RemoveListenerCertificates", "RegisterTargets", "DeregisterTargets", "DeleteLoadBalancer",
        "DeleteListener", "DeleteRule", "DeleteTargetGroup", "Describe*",
    ],
    "ec2": [
        "CreateSecurityGroup", "DeleteSecurityGroup", "CreateTags", "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
        "Describe*",
    ],
    "acm": ["RequestCertificate", "DeleteCertificate", "AddTagsToCertificate", "DescribeCertificate"],
    "application-autoscaling": [
        "RegisterScalableTarget", "DeregisterScalableTarget", "PutScalingPolicy", "DeleteScalingPolicy",
        "TagResource", "Describe*",
    ],
    "cloudwatch": ["PutMetricAlarm", "DeleteAlarms", "DescribeAlarms", "TagResource"],
    "logs": ["CreateLogGroup", "TagResource", "DescribeLogGroups"],
}


def _infra_policy() -> str:
    actions = [f"{svc}:{a}" for svc, names in _INFRA_ACTIONS.items() for a in names]
    linked = ["elasticloadbalancing.amazonaws.com", "ecs.application-autoscaling.amazonaws.com"]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": actions, "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": "*",
             "Condition": {"StringEquals": {"iam:AWSServiceName": linked}}},
        ],
    })


def _roles(ctx, iam, prefix):
    """The infrastructure role ECS builds the front door with, and the tasks' execution role."""
    arns = []
    for label, principal in (("infra", "ecs.amazonaws.com"), ("exec", "ecs-tasks.amazonaws.com")):
        name = ctx.unique_name(f"{prefix}{label}-")
        trust = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
        arns.append(iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"])
        ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
        if label == "infra":
            iam.put_role_policy(RoleName=name, PolicyName="express-front-door", PolicyDocument=_infra_policy())
            ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="express-front-door"),
                                    "NoSuchEntity"))
        else:
            iam.attach_role_policy(RoleName=name, PolicyArn=_EXEC_POLICY)
            ctx.on_cleanup(_gone_ok(lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_EXEC_POLICY),
                                    "NoSuchEntity"))
    return arns[0], arns[1]


def _gone_ok(undo, *codes):
    """Run ``undo``; a ClientError whose code is one of ``codes`` means already deleted."""
    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_it


def _until(read, ok, *, what, cap_s, ctx):
    """Re-read until ``ok(value)`` holds, within ``cap_s`` or what the run has left."""
    left = ctx.time_left()
    cap_s = cap_s if left is None else max(30.0, min(cap_s, left - 45.0))
    stop = time.monotonic() + cap_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() + pause > stop:
            raise AssertionError(f"{what}: not reached in {cap_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, 12.0)


def _isolated_vpc(ctx, ec2):
    """A VPC with no internet route and one subnet in each of two zones."""
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"two available zones are needed, the region lists {zones!r}"
    vpc = ec2.create_vpc(
        CidrBlock="10.92.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    subnets = []
    for third, zone in ((16, zones[0]), (32, zones[1])):
        sn = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.92.{third}.0/20", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_gone_ok(lambda s=sn: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sn)
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-xlb-"), Description="sim2real express tasks", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    return vpc, subnets, group


def _left_in_vpc(ec2, elbv2, vpc):
    """Load balancers, ECS-made security groups and interfaces still inside ``vpc``."""
    held = [lb["LoadBalancerArn"] for page in elbv2.get_paginator("describe_load_balancers").paginate()
            for lb in page["LoadBalancers"] if lb.get("VpcId") == vpc]
    held += [g["GroupId"] for g in ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["SecurityGroups"]
        if g["GroupName"] != "default" and not g["GroupName"].startswith("sim2real-")]
    held += [n["NetworkInterfaceId"] for n in ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]]
    return held


def _status(ecs, arn):
    try:
        return ecs.describe_express_gateway_service(serviceArn=arn)["service"]["status"]["statusCode"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "INACTIVE"
        raise


def _retire(ctx, ecs, arn):
    """Delete the Express service unless it already reads INACTIVE, then wait until it does."""
    if _status(ecs, arn) == "INACTIVE":
        return
    try:
        ecs.delete_express_gateway_service(serviceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ServiceNotActiveException":
            raise
    _until(lambda: _status(ecs, arn), lambda s: s == "INACTIVE",
           what="Express service deletion", cap_s=_RETIRE_WAIT_S, ctx=ctx)


def _family_revisions(ecs, family, status):
    pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status=status)
    return [a for page in pages for a in page["taskDefinitionArns"] if a.split("/")[-1].rsplit(":", 1)[0] == family]


def _forget_families(ecs, families):
    """Deregister, then delete, every revision of each family ECS registered for an Express service."""
    for family in families:
        for arn in _family_revisions(ecs, family, "ACTIVE"):
            ecs.deregister_task_definition(taskDefinition=arn)
        retired = _family_revisions(ecs, family, "INACTIVE")
        for start in range(0, len(retired), 10):
            out = ecs.delete_task_definitions(taskDefinitions=retired[start:start + 10])
            assert not out.get("failures"), f"task definition delete failed: {out['failures']!r}"

def _drop_log_groups(logs, names):
    for name in names:
        _gone_ok(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()


def _launch(ctx, ecs, **request):
    """CreateExpressGatewayService, retried a few times while the new roles reach ECS."""
    pause = 2.0
    for attempt in range(8):
        try:
            return ecs.create_express_gateway_service(**request)["service"]
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "").lower()
            # A role not yet usable is named, or shows as credentials ECS cannot validate yet.
            propagating = "role" in text or "validate the provided access credentials" in text
            if attempt == 7 or not propagating:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _ingress(ecs, revision_arn):
    revs = ecs.describe_service_revisions(serviceRevisionArns=[revision_arn])["serviceRevisions"]
    if not revs:
        return {}
    paths = (revs[0].get("ecsManagedResources") or {}).get("ingressPaths") or []
    return paths[0] if paths else {}


def _ready(path):
    lb = path.get("loadBalancer") or {}
    groups = path.get("targetGroups") or []
    return lb.get("status") == "ACTIVE" and bool(groups) and all(g.get("status") == "ACTIVE" for g in groups)


def _readable(read, missing_code):
    """True while ``read`` succeeds, False once it is refused with ``missing_code``."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing_code:
            return False
        raise
    return True


def _refusal(read):
    """``(code, message)`` of the refusal ``read`` gets; a success raises."""
    try:
        answer = read()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a not-found refusal, the read succeeded: {answer!r}")


def _rule_arns(elbv2, listener):
    found, marker = set(), None
    while True:
        page = elbv2.describe_rules(ListenerArn=listener, **({"Marker": marker} if marker else {}))
        found |= {r["RuleArn"] for r in page["Rules"]}
        marker = page.get("NextMarker")
        if not marker:
            return found


@tags(
    "axis:happy-path", "cap:c3", "concern:representation", "plane:control",
    "depends:aws-managed-policy:AmazonECSTaskExecutionRolePolicy",
)
def run(ctx) -> None:
    """Express services on the same subnets share one load balancer: deleting one removes only its rule
    and target group while the balancer keeps serving the other, and the last delete removes it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/express-service-delete-task.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/express-service-work.html
    """
    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    logs = ctx.client("logs")

    infra_arn, exec_arn = _roles(ctx, iam, "sim2real-xsvc-xlb-")

    vpc, subnets, group = _isolated_vpc(ctx, ec2)

    repo = ctx.unique_name("sim2real-xsvc-xlb-").lower()
    repo_uri = ecr.create_repository(repositoryName=repo, tags=_TAG)["repository"]["repositoryUri"]
    ctx.on_cleanup(_gone_ok(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                            "RepositoryNotFoundException"))

    cluster = ctx.unique_name("sim2real-xsvc-xlb-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    ctx.on_cleanup(lambda: _until(lambda: _left_in_vpc(ec2, elbv2, vpc), lambda held: held == [],
                                  what="ECS-made load balancer, groups and interfaces leaving the VPC",
                                  cap_s=_DRAIN_WAIT_S, ctx=ctx), holds_earlier=True)
    families, log_groups = [], []
    ctx.on_cleanup(lambda: _forget_families(ecs, families))
    ctx.on_cleanup(lambda: _drop_log_groups(logs, log_groups))

    fronts = []
    for label in ("one", "two"):
        name = ctx.unique_name(f"sim2real-xsvc-xlb-{label}-")
        families.append(f"{cluster}-{name}")
        created = _launch(
            ctx, ecs, cluster=cluster, serviceName=name,
            infrastructureRoleArn=infra_arn, executionRoleArn=exec_arn,
            primaryContainer={"image": f"{repo_uri}:{label}", "containerPort": 8000},
            networkConfiguration={"subnets": subnets, "securityGroups": [group]},
            scalingTarget={"minTaskCount": 0, "maxTaskCount": 1},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        arn = created["serviceArn"]
        ctx.on_cleanup(lambda a=arn: _retire(ctx, ecs, a))
        svc = _until(lambda a=arn: ecs.describe_express_gateway_service(serviceArn=a)["service"],
                     lambda s: s["status"]["statusCode"] == "ACTIVE" and bool(s.get("activeConfigurations")),
                     what=f"Express service {label} ACTIVE", cap_s=_PROVISION_WAIT_S, ctx=ctx)
        config = svc["activeConfigurations"][0]
        path = _until(lambda r=config["serviceRevisionArn"]: _ingress(ecs, r), _ready,
                      what=f"service {label}'s load balancer and target group ACTIVE",
                      cap_s=_PROVISION_WAIT_S, ctx=ctx)
        revision = ecs.describe_service_revisions(serviceRevisionArns=[config["serviceRevisionArn"]])
        for lg in (revision["serviceRevisions"][0].get("ecsManagedResources") or {}).get("logGroups") or []:
            log_groups.append(lg["logGroupName"])
        fronts.append((arn, path))

    (one_arn, one), (two_arn, two) = fronts
    lb = one["loadBalancer"]["arn"]
    partition = one_arn.split(":")[1]
    assert lb.startswith(f"arn:{partition}:elasticloadbalancing:{ctx.region}:{ctx.account}:loadbalancer/app/"), (
        f"managed load balancer ARN has an unexpected form: {lb.split(':')[:5]!r}"
    )
    assert two["loadBalancer"]["arn"] == lb, "the second service on the same subnets did not share the load balancer"
    listener = one["listener"]["arn"]
    assert two["listener"]["arn"] == listener, "the two services' rules sit on different listeners"
    rule_one, rule_two = one["rule"]["arn"], two["rule"]["arn"]
    tgs_one = [g["arn"] for g in one["targetGroups"]]
    tgs_two = [g["arn"] for g in two["targetGroups"]]
    assert rule_one != rule_two and not set(tgs_one) & set(tgs_two), (
        "the two services share a listener rule or target group"
    )
    rules = _until(lambda: _rule_arns(elbv2, listener), lambda got: {rule_one, rule_two} <= got,
                   what="both services' rules on the shared listener", cap_s=120.0, ctx=ctx)
    assert {rule_one, rule_two} <= rules, f"the listener holds {len(rules)} rules, not both services' rules"

    _retire(ctx, ecs, one_arn)
    for tg in tgs_one:
        _until(lambda t=tg: _readable(lambda: elbv2.describe_target_groups(TargetGroupArns=[t]), "TargetGroupNotFound"),
               lambda r: r is False, what="each of the deleted service's target groups removed",
               cap_s=_RETIRE_WAIT_S, ctx=ctx)
        gone = _refusal(lambda t=tg: elbv2.describe_target_groups(TargetGroupArns=[t]))
        assert gone == ("TargetGroupNotFound", "One or more target groups not found"), (
            f"reading one of the deleted service's target groups gave {gone!r}"
        )
    rules = _until(lambda: _rule_arns(elbv2, listener), lambda got: rule_one not in got,
                   what="the deleted service's rule removed from the shared listener", cap_s=_RETIRE_WAIT_S, ctx=ctx)
    assert rule_two in rules, "the surviving service's rule left the shared listener with the deleted one"
    held = elbv2.describe_load_balancers(LoadBalancerArns=[lb])["LoadBalancers"]
    assert [b["State"]["Code"] for b in held] == ["active"], (
        f"the shared load balancer reads {[b['State'] for b in held]!r} after one of its services was deleted"
    )
    kept = elbv2.describe_target_groups(TargetGroupArns=tgs_two)["TargetGroups"]
    attached = sorted((t["TargetGroupArn"], lb in t.get("LoadBalancerArns", [])) for t in kept)
    assert attached == sorted((t, True) for t in tgs_two), (
        "a target group of the surviving service is no longer attached to the shared load balancer"
    )
    assert _status(ecs, two_arn) == "ACTIVE", "the surviving Express service is no longer ACTIVE"

    _retire(ctx, ecs, two_arn)
    _until(lambda: _readable(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[lb]), "LoadBalancerNotFound"),
           lambda r: r is False, what="the load balancer removed with its last service", cap_s=_RETIRE_WAIT_S, ctx=ctx)
    last = _refusal(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[lb]))
    assert last == ("LoadBalancerNotFound", "One or more load balancers not found"), (
        f"reading the load balancer after its last service was deleted gave {last!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
