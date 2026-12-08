"""update-ecs-deployment-group-malformed-target-group-pair-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ecs-deployment-group-malformed-target-group-pair-rejected"
GROUP = "deployment-group-validation"
SERVICES = ["codedeploy"]

# An AWS-published base image; the service runs no task (desiredCount 0), so it is never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PAIR_COUNT_MSG = "Target group pair must have exactly two target groups"
_NO_PROD_MSG = "Target group pair must have production traffic route"
_ONE_PAIR_MSG = "The list of target group pairs must have exactly one pair"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an acceptance raises, naming the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected UpdateDeploymentGroup to be refused, it returned {result!r}")


def _attempts(ctx, delay_s: float, floor_s: float = 60.0) -> int:
    left = ctx.time_left()
    budget = floor_s if left is None else max(floor_s, left - 20.0)
    return max(1, int(budget // delay_s))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ECS blue/green group refuses a pair without exactly two target groups or a production
    route, and a list of more than one pair, with InvalidTargetGroupPairException; it keeps its pair.
    """
    cd = ctx.client("codedeploy")
    ecs = ctx.client("ecs")
    elb = ctx.client("elbv2")
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-cdtgp-")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    ecs_marker = [{"key": "sim2real", "value": CHECK}]

    net = ctx.network()
    vpc = net.vpc_id
    subnets = list(net.subnet_ids)[:2]
    assert len(subnets) == 2, f"an ALB needs subnets in two zones; the network has {subnets!r}"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=stem, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=marker)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=stem), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{stem}", f"role ARN {role_arn!r}"
    # Only the reads CodeDeploy makes to validate an ECS group; no deployment ever runs.
    iam.put_role_policy(RoleName=stem, PolicyName="validate-ecs-group", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "ecs:DescribeServices",
            "elasticloadbalancing:DescribeTargetGroups",
            "elasticloadbalancing:DescribeListeners",
            "elasticloadbalancing:DescribeRules",
            "elasticloadbalancing:DescribeLoadBalancers",
        ]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=stem, PolicyName="validate-ecs-group"),
        "NoSuchEntity"))

    blue, green = f"{stem}-b", f"{stem}-g"
    tg_arns = {}
    for tg in (blue, green):
        arn = elb.create_target_group(Name=tg, Protocol="HTTP", Port=80, VpcId=vpc,
                                      TargetType="ip", Tags=marker)["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: elb.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        assert arn.startswith(f"arn:aws:elasticloadbalancing:{ctx.region}:{ctx.account}:"
                              f"targetgroup/{tg}/"), f"target group ARN {arn!r}"
        tg_arns[tg] = arn

    lb_arn = elb.create_load_balancer(Name=stem, Subnets=subnets, Scheme="internal",
                                      Type="application", Tags=marker)["LoadBalancers"][0]["LoadBalancerArn"]

    def _delete_lb(arn=lb_arn) -> None:
        elb.delete_load_balancer(LoadBalancerArn=arn)
        elb.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": _attempts(ctx, 2)})

    ctx.on_cleanup(_teardown(_delete_lb, "LoadBalancerNotFound"))
    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80, Tags=marker,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arns[blue]}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener_arn),
                             "ListenerNotFound"))
    assert ":listener/app/" in listener_arn, f"listener ARN {listener_arn!r}"

    ecs.create_cluster(clusterName=stem, tags=ecs_marker)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=stem), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=stem, networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256",
        memory="512", tags=ecs_marker,
        containerDefinitions=[{"name": "web", "image": _IMAGE, "essential": True,
                               "portMappings": [{"containerPort": 80}]}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _delete_td(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_delete_td)
    ecs.create_service(
        cluster=stem, serviceName=stem, taskDefinition=td_arn, desiredCount=0,
        launchType="FARGATE", deploymentController={"type": "CODE_DEPLOY"}, tags=ecs_marker,
        networkConfiguration={"awsvpcConfiguration": {"subnets": subnets,
                                                      "assignPublicIp": "DISABLED"}},
        loadBalancers=[{"targetGroupArn": tg_arns[blue], "containerName": "web",
                        "containerPort": 80}],
    )

    def _delete_service() -> None:
        ecs.delete_service(cluster=stem, service=stem, force=True)
        ecs.get_waiter("services_inactive").wait(
            cluster=stem, services=[stem],
            WaiterConfig={"Delay": 2, "MaxAttempts": _attempts(ctx, 2)})

    ctx.on_cleanup(_teardown(_delete_service, "ServiceNotFoundException"))

    cd.create_application(applicationName=stem, computePlatform="ECS", tags=marker)
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=stem),
                             "ApplicationDoesNotExistException"))
    group = f"{stem}-dg"
    good_pair = {"targetGroups": [{"name": blue}, {"name": green}],
                 "prodTrafficRoute": {"listenerArns": [listener_arn]}}
    create = dict(
        applicationName=stem, deploymentGroupName=group, serviceRoleArn=role_arn,
        deploymentConfigName="CodeDeployDefault.ECSAllAtOnce",
        deploymentStyle={"deploymentType": "BLUE_GREEN", "deploymentOption": "WITH_TRAFFIC_CONTROL"},
        blueGreenDeploymentConfiguration={
            "terminateBlueInstancesOnDeploymentSuccess": {
                "action": "TERMINATE", "terminationWaitTimeInMinutes": 0},
            "deploymentReadyOption": {"actionOnTimeout": "CONTINUE_DEPLOYMENT"}},
        ecsServices=[{"clusterName": stem, "serviceName": stem}],
        loadBalancerInfo={"targetGroupPairInfoList": [good_pair]},
    )
    # A new role becomes assumable by CodeDeploy only once IAM propagates it.
    for attempt in range(10):
        try:
            group_id = cd.create_deployment_group(**create)["deploymentGroupId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=stem, deploymentGroupName=group),
        "DeploymentGroupDoesNotExistException"))
    assert len(group_id) == 36 and group_id.count("-") == 4, f"deploymentGroupId {group_id!r}"

    def _update(pairs):
        return cd.update_deployment_group(
            applicationName=stem, currentDeploymentGroupName=group,
            loadBalancerInfo={"targetGroupPairInfoList": pairs})

    def _stored_pair() -> dict:
        info = cd.get_deployment_group(applicationName=stem, deploymentGroupName=group)
        pairs = info["deploymentGroupInfo"]["loadBalancerInfo"]["targetGroupPairInfoList"]
        assert len(pairs) == 1, f"the group holds {len(pairs)} target group pairs: {pairs!r}"
        return pairs[0]

    one = _refusal(lambda: _update([{"targetGroups": [{"name": blue}],
                                     "prodTrafficRoute": {"listenerArns": [listener_arn]}}]))
    assert one == ("InvalidTargetGroupPairException", _PAIR_COUNT_MSG), (
        f"a pair naming one target group was refused with {one!r}")

    three = _refusal(lambda: _update([{
        "targetGroups": [{"name": blue}, {"name": green}, {"name": f"{stem}-x"}],
        "prodTrafficRoute": {"listenerArns": [listener_arn]}}]))
    assert three == ("InvalidTargetGroupPairException", _PAIR_COUNT_MSG), (
        f"a pair naming three target groups was refused with {three!r}")

    no_prod = _refusal(lambda: _update([{"targetGroups": [{"name": blue}, {"name": green}]}]))
    assert no_prod == ("InvalidTargetGroupPairException", _NO_PROD_MSG), (
        f"a pair with no production traffic route was refused with {no_prod!r}")

    two_pairs = _refusal(lambda: _update([good_pair, good_pair]))
    assert two_pairs == ("InvalidTargetGroupPairException", _ONE_PAIR_MSG), (
        f"a list of two target group pairs was refused with {two_pairs!r}")

    kept = _stored_pair()
    assert [t["name"] for t in kept["targetGroups"]] == [blue, green], (
        f"after the refusals the group's target groups are {kept['targetGroups']!r}")
    assert kept["prodTrafficRoute"]["listenerArns"] == [listener_arn], (
        f"after the refusals the production route is {kept['prodTrafficRoute']!r}")

    # The legal neighbour: exactly two target groups in the reverse order, one production route.
    swapped = {"targetGroups": [{"name": green}, {"name": blue}],
               "prodTrafficRoute": {"listenerArns": [listener_arn]}}
    accepted = _update([swapped])
    assert accepted.get("hooksNotCleanedUp", []) == [], f"the valid update answered {accepted!r}"
    stored = _stored_pair()
    assert [t["name"] for t in stored["targetGroups"]] == [green, blue], (
        f"the accepted two-group pair reads back as {stored['targetGroups']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
