"""gateway-association-leaves-existing-service-deployments-unchanged."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-association-leaves-existing-service-deployments-unchanged"
GROUP = "gateway"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_MARK = [{"key": "sim2real", "value": "gw-assoc-quiet"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, span: float = 240.0):
    """Poll ``read()`` until ``done`` holds; raise naming ``what`` and the last value."""
    left = ctx.time_left()
    deadline = time.monotonic() + (span if left is None else max(5.0, min(span, left - 10.0)))
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last read {last!r}")
        time.sleep(2)


def _infra_policy() -> str:
    """Inline permissions for a host-shared load-balancer gateway's infrastructure role."""
    managed = {"aws:ResourceTag/AmazonECSManaged": "true"}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": ["elasticloadbalancing:Describe*", "ec2:Describe*"]},
            {"Effect": "Allow", "Resource": "*",
             "Action": ["elasticloadbalancing:CreateLoadBalancer", "elasticloadbalancing:CreateListener",
                        "elasticloadbalancing:CreateRule", "elasticloadbalancing:CreateTargetGroup",
                        "elasticloadbalancing:AddTags", "ec2:CreateSecurityGroup", "ec2:CreateTags"],
             "Condition": {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}},
            {"Effect": "Allow", "Resource": "*",
             "Action": ["elasticloadbalancing:Delete*", "elasticloadbalancing:Modify*",
                        "elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets",
                        "elasticloadbalancing:SetSecurityGroups", "elasticloadbalancing:SetRulePriorities",
                        "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
                        "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress",
                        "ec2:DeleteSecurityGroup"],
             "Condition": {"StringEquals": managed}},
        ],
    })


def _deployment_ids(ecs, cluster: str, service: str) -> set:
    svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    return {d["id"] for d in svc["deployments"]}


def _service_deployment_arns(ecs, cluster: str, service: str) -> set:
    arns, token = set(), None
    while True:
        kw = {"cluster": cluster, "service": service}
        if token:
            kw["nextToken"] = token
        page = ecs.list_service_deployments(**kw)
        arns |= {d["serviceDeploymentArn"] for d in page["serviceDeployments"]}
        token = page.get("nextToken")
        if not token:
            return arns


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Associating a gateway with a cluster starts no deployment of a service already in it and
    leaves the service's definition unchanged, while a forced deployment of the same service shows
    up at once.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_AssociateGatewayWithCluster.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()

    role_name = ctx.unique_name("sim2real-gw-quiet-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "gw-assoc-quiet"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="gateway-infra", PolicyDocument=_infra_policy())
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="gateway-infra"), "NoSuchEntity"))

    cluster = ctx.unique_name("sim2real-gw-quiet-")
    cluster_arn = ecs.create_cluster(clusterName=cluster, tags=_MARK)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-gw-quiet-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        containerDefinitions=[{"name": "web", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "300"],
                               "portMappings": [{"containerPort": 8080, "protocol": "tcp", "name": "web"}]}],
        tags=_MARK,
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_retire)

    service = ctx.unique_name("sim2real-gw-quiet-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=td_arn, desiredCount=0,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": net.subnet_ids[:2], "securityGroups": [net.security_group_id],
            "assignPublicIp": "DISABLED"}},
        tags=_MARK,
    )

    def _drop_service() -> None:
        ecs.delete_service(cluster=cluster, service=service, force=True)
        _wait(ctx, lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
              lambda s: not s or s[0]["status"] == "INACTIVE", "the deleted service reaching INACTIVE",
              span=120.0)

    ctx.on_cleanup(_teardown(_drop_service, "ServiceNotFoundException", "ClusterNotFoundException"))

    # The control: a forced deployment is visible to DescribeServices, and how fast sets the window.
    first = _deployment_ids(ecs, cluster, service)
    ecs.update_service(cluster=cluster, service=service, forceNewDeployment=True)
    started = time.monotonic()
    _wait(ctx, lambda: _deployment_ids(ecs, cluster, service) - first, bool,
          "a forced deployment appearing in DescribeServices")
    latency = time.monotonic() - started

    before_ids = _wait(ctx, lambda: _deployment_ids(ecs, cluster, service), lambda ids: len(ids) == 1,
                       "the forced deployment becoming the only one")
    before_arns = _wait(ctx, lambda: _service_deployment_arns(ecs, cluster, service),
                        bool, "ListServiceDeployments listing the service's deployment")
    before_svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]

    gw_name = ctx.unique_name("sim2real-gw-quiet-")
    gateway = None
    for attempt in range(10):
        try:
            gateway = ecs.create_gateway(
                name=gw_name, infrastructureRoleArn=role_arn, deletionProtection=False,
                clientToken=str(uuid.uuid4()),
                configuration={"hostSharedAlb": {"scheme": "internal",
                                                 "networkConfiguration": {"subnets": net.subnet_ids[:2]}}},
                tags=_MARK,
            )
            break
        except ClientError as exc:
            # A role created moments ago becomes assumable only once IAM has propagated it.
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ClientException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    gw_arn = gateway["gatewayArn"]

    def _drop_gateway() -> None:
        ecs.delete_gateway(gateway=gw_arn)
        _wait(ctx, lambda: ecs.list_gateways(names=[gw_name])["gateways"], lambda g: not g,
              "the deleted gateway leaving ListGateways", span=120.0)

    ctx.on_cleanup(_teardown(_drop_gateway, "GatewayNotFoundException"))

    assoc = ecs.associate_gateway_with_cluster(gateway=gw_arn, cluster=cluster)
    ctx.on_cleanup(_teardown(
        lambda: ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=cluster),
        "GatewayNotFoundException", "ClusterNotFoundException"))
    assert (assoc["status"], assoc["clusterArn"]) == ("ACTIVE", cluster_arn), (
        f"AssociateGatewayWithCluster answered {assoc['status']!r} for {assoc['clusterArn']!r}"
    )
    listed = _wait(
        ctx, lambda: [a for a in ecs.list_gateway_cluster_associations(gateway=gw_arn)["gatewayClusterAssociations"]
                      if a["clusterArn"] == cluster_arn],
        bool, "the association appearing in ListGatewayClusterAssociations")
    assert [a["status"] for a in listed] == ["ACTIVE"], f"association listed as {listed!r}"

    # Hold the service under watch for three times the control's latency (at least 10 s).
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    new_ids: set = set()
    while True:
        new_ids |= _deployment_ids(ecs, cluster, service) - before_ids
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert new_ids == set(), f"the association started {len(new_ids)} new deployment(s) of the service"
    after_arns = _service_deployment_arns(ecs, cluster, service)
    assert after_arns == before_arns, (
        f"ListServiceDeployments went from {len(before_arns)} to {len(after_arns)} entries"
    )
    after_svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    for field in ("taskDefinition", "desiredCount", "launchType", "networkConfiguration"):
        assert after_svc[field] == before_svc[field], (
            f"service {field} changed from {before_svc[field]!r} to {after_svc[field]!r}"
        )
    assert after_svc["loadBalancers"] == before_svc["loadBalancers"] == [], (
        f"service load balancers are now {after_svc['loadBalancers']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
