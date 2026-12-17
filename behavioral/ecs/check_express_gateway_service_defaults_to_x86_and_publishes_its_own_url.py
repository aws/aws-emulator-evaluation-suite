"""express-gateway-service-defaults-to-x86-and-publishes-its-own-url."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "express-gateway-service-defaults-to-x86-and-publishes-its-own-url"
GROUP = "express-mode"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux:2023"
    "@sha256:3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_HEX = "0123456789abcdef"
_MANAGED = {"Name": "tag:AmazonECSManaged", "Values": ["true"]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _infra_policy() -> str:
    """What the infrastructure role needs to run the load balancer, scaling and alarms it manages."""
    managed = {"StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}
    on_create = {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": "*",
             "Condition": {"StringEquals": {"iam:AWSServiceName": [
                 "ecs.application-autoscaling.amazonaws.com",
                 "elasticloadbalancing.amazonaws.com"]}}},
            {"Effect": "Allow", "Action": "elasticloadbalancing:*", "Resource": "*",
             "Condition": managed},
            {"Effect": "Allow", "Action": "elasticloadbalancing:Create*", "Resource": "*",
             "Condition": on_create},
            {"Effect": "Allow", "Action": "elasticloadbalancing:AddTags", "Resource": "*"},
            {"Effect": "Allow", "Action": "elasticloadbalancing:Describe*", "Resource": "*"},
            {"Effect": "Allow", "Action": "ec2:CreateSecurityGroup",
             "Resource": "arn:aws:ec2:*:*:vpc/*"},
            {"Effect": "Allow",
             "Action": ["ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupEgress",
                        "ec2:AuthorizeSecurityGroupIngress", "ec2:CreateTags"],
             "Resource": "*", "Condition": on_create},
            {"Effect": "Allow",
             "Action": ["ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
                        "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
                        "ec2:DeleteSecurityGroup"],
             "Resource": "*", "Condition": managed},
            {"Effect": "Allow", "Action": "ec2:CreateTags",
             "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
             "Condition": {"StringEquals": {"ec2:CreateAction": [
                 "CreateSecurityGroup", "AuthorizeSecurityGroupIngress",
                 "AuthorizeSecurityGroupEgress"]}}},
            {"Effect": "Allow",
             "Action": ["ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                        "ec2:DescribeRouteTables", "ec2:DescribeVpcs"],
             "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["acm:RequestCertificate", "acm:AddTagsToCertificate",
                        "acm:DeleteCertificate", "acm:DescribeCertificate"],
             "Resource": "*", "Condition": managed},
            {"Effect": "Allow",
             "Action": ["application-autoscaling:RegisterScalableTarget",
                        "application-autoscaling:TagResource",
                        "application-autoscaling:DeregisterScalableTarget"],
             "Resource": "*", "Condition": managed},
            {"Effect": "Allow",
             "Action": ["application-autoscaling:PutScalingPolicy",
                        "application-autoscaling:DeleteScalingPolicy"],
             "Resource": "*",
             "Condition": {"StringEquals": {"application-autoscaling:service-namespace": "ecs"}}},
            {"Effect": "Allow", "Action": "application-autoscaling:Describe*", "Resource": "*"},
            {"Effect": "Allow", "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"],
             "Resource": "*", "Condition": on_create},
            {"Effect": "Allow", "Action": ["cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms"],
             "Resource": "*", "Condition": managed},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:TagResource"],
             "Resource": "*", "Condition": on_create},
            {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"},
        ],
    })


def _status(ecs, arn: str) -> str:
    return ecs.describe_express_gateway_service(serviceArn=arn)["service"]["status"]["statusCode"]


def _drop_express(ecs, arn: str, task_definitions: list) -> None:
    """Delete the Express service, wait until it reads INACTIVE or is not found, then delete the
    task definition it was given, which outlives the service."""
    _delete_service(ecs, arn)
    for td in task_definitions:
        ecs.deregister_task_definition(taskDefinition=td)
        failed = ecs.delete_task_definitions(taskDefinitions=[td])["failures"]
        assert failed == [], f"could not delete the service's task definition: {failed!r}"


def _delete_service(ecs, arn: str) -> None:
    try:
        ecs.delete_express_gateway_service(serviceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ServiceNotFoundException",
                                                  "ServiceNotActiveException"):
            raise
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        try:
            if _status(ecs, arn) == "INACTIVE":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("Express service did not reach INACTIVE within 600 s")


def _await_managed_network_gone(ec2, vpc_id: str) -> None:
    """Wait until the load balancer interfaces and security groups ECS manages in the VPC are gone,
    so the infrastructure role outlives its own deprovisioning."""
    deadline = time.monotonic() + 900
    vpc = {"Name": "vpc-id", "Values": [vpc_id]}
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[vpc, {"Name": "description", "Values": ["ELB app/*"]}]
        )["NetworkInterfaces"]
        groups = ec2.describe_security_groups(Filters=[vpc, _MANAGED])["SecurityGroups"]
        if not enis and not groups:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(enis)} load balancer interface(s) and {len(groups)} managed security "
                "group(s) still present 900 s after the Express services were deleted"
            )
        time.sleep(5)  # poll-interval: deprovisioning a load balancer takes minutes


def _await_active(ecs, arn: str) -> dict:
    deadline = time.monotonic() + 900
    while True:
        svc = ecs.describe_express_gateway_service(serviceArn=arn)["service"]
        code = svc["status"]["statusCode"]
        if code == "ACTIVE" and svc.get("activeConfigurations"):
            return svc
        if code == "INACTIVE" or time.monotonic() > deadline:
            raise AssertionError(f"Express service settled at {code!r}, expected ACTIVE")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonECSTaskExecutionRolePolicy")
def run(ctx) -> None:
    """An Express service's task definition runs on X86_64 unless ARM64 is chosen; each service,
    named or given a generated name, publishes its own host <2 name chars>-<32 hex>.ecs.<region>.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateExpressGatewayService.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/express-service-getting-started.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/express-service-work.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    net = ctx.network(private=True)
    subnets = list(net.private_subnet_ids)
    assert len(subnets) >= 2, f"an internal load balancer needs two zones; got {len(subnets)} subnet(s)"

    cluster = ctx.unique_name("sim2real-egarch-")
    exec_role = ctx.unique_name("sim2real-egarch-exec-")
    infra_role = ctx.unique_name("sim2real-egarch-infra-")
    log_group = ctx.unique_name("/sim2real/egarch-")
    # The default service is created with no serviceName and no cpuArchitecture: ECS picks both.
    names = {"default": None, "arm": ctx.unique_name("sim2real-ega-")}
    iam_tags = [{"Key": "sim2real", "Value": CHECK}]
    ecs_tags = [{"key": "sim2real", "value": CHECK}]

    exec_arn = iam.create_role(
        RoleName=exec_role, AssumeRolePolicyDocument=_trust("ecs-tasks.amazonaws.com"), Tags=iam_tags
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=exec_role, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=exec_role, PolicyArn=_EXEC_POLICY), "NoSuchEntity"
    ))

    infra_arn = iam.create_role(
        RoleName=infra_role, AssumeRolePolicyDocument=_trust("ecs.amazonaws.com"), Tags=iam_tags
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=infra_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=infra_role, PolicyName="express", PolicyDocument=_infra_policy())
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=infra_role, PolicyName="express"), "NoSuchEntity"
    ))

    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=log_group), "ResourceNotFoundException"
    ))
    ecs.create_cluster(clusterName=cluster, tags=ecs_tags)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    # Runs after every Express service is gone: the infrastructure role must outlive the
    # load balancer and security groups ECS deprovisions with it.
    ctx.on_cleanup(lambda: _await_managed_network_gone(ec2, net.vpc_id))

    # IAM exposes no readiness signal for a new role; ECS assumes the infrastructure role at once.
    time.sleep(10)  # fixed-wait: IAM propagation of the just-created roles

    arns = {}
    generated: dict[str, list] = {}
    for kind, name in names.items():
        extra = {"cpuArchitecture": "ARM64", "serviceName": name} if kind == "arm" else {}
        made = ecs.create_express_gateway_service(
            cluster=cluster,
            executionRoleArn=exec_arn,
            infrastructureRoleArn=infra_arn,
            primaryContainer={
                "image": _IMAGE,
                "containerPort": 80,
                "command": ["sleep", "3600"],
                "awsLogsConfiguration": {"logGroup": log_group, "logStreamPrefix": kind},
            },
            networkConfiguration={"subnets": subnets},
            scalingTarget={"minTaskCount": 0, "maxTaskCount": 1},
            tags=ecs_tags,
            **extra,
        )["service"]
        generated[kind] = []
        ctx.on_cleanup(lambda a=made["serviceArn"], t=generated[kind]: _drop_express(ecs, a, t))
        arns[kind] = made["serviceArn"]
        if kind == "arm":
            assert made["serviceName"] == name, f"named service came back as {made['serviceName']!r}"
        else:
            names[kind] = made["serviceName"]
            assert names[kind], "an unnamed Express service was given no generated serviceName"

    hosts = {}
    for kind in names:
        svc = _await_active(ecs, arns[kind])
        conf = svc["activeConfigurations"][0]
        generated[kind].append(conf["taskDefinitionArn"])
        want_arch = "ARM64" if kind == "arm" else "X86_64"
        assert conf["cpuArchitecture"] == want_arch, (
            f"{kind} Express service reports cpuArchitecture {conf['cpuArchitecture']!r}, "
            f"expected {want_arch!r}"
        )
        td = ecs.describe_task_definition(taskDefinition=conf["taskDefinitionArn"])["taskDefinition"]
        got_arch = td.get("runtimePlatform", {}).get("cpuArchitecture")
        assert got_arch == want_arch, (
            f"{kind} service's task definition runs on {got_arch!r}, expected {want_arch!r}"
        )
        assert td["requiresCompatibilities"] == ["FARGATE"], (
            f"generated task definition targets {td['requiresCompatibilities']!r}"
        )

        paths = conf["ingressPaths"]
        assert len(paths) == 1, f"{kind} service has {len(paths)} ingress paths, expected one"
        assert paths[0]["accessType"] == "PRIVATE", (
            f"a service on subnets with no internet route published a {paths[0]['accessType']!r} path"
        )
        endpoint = paths[0]["endpoint"]
        host = urlparse(endpoint).hostname if "://" in endpoint else endpoint.split("/")[0]
        labels = host.split(".")
        assert labels[1:3] == ["ecs", ctx.region], (
            f"{kind} service's endpoint host continues {labels[1:3]!r}, expected ['ecs', {ctx.region!r}]"
        )
        hosts[kind] = host

    for kind, name in names.items():
        label = hosts[kind].split(".")[0]
        head, _, digest = label.partition("-")
        assert head == name[:2] and len(digest) == 32 and set(digest) <= set(_HEX), (
            f"service {name!r} publishes host label {label!r}, expected {name[:2]!r}-<32 hex>"
        )
    assert hosts["default"] != hosts["arm"], f"two Express services share one host {hosts['default']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
