"""fsx-credentials-parameter-bare-name-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fsx-credentials-parameter-bare-name-rejected"
GROUP = "fsx-credentials"
SERVICES = ["ecs", "ssm"]

_LABEL = "fsx-credentials-name"
_LEAF = "/builder-credentials"


def _tolerate_missing(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refused_with(fn):
    """The refusal ``fn`` raises as ``(code, message)``; raises AssertionError if it succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _task_definition(family, role_arn, credentials):
    share = {
        "fileSystemId": "fs-0fedcba9876543210",
        "rootDirectory": "builds",
        "authorizationConfig": {"credentialsParameter": credentials, "domain": "ad.example.com"},
    }
    return {
        "family": family,
        "executionRoleArn": role_arn,
        "requiresCompatibilities": ["EC2"],
        "containerDefinitions": [{
            "name": "builder",
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "memory": 128,
            "essential": True,
            "mountPoints": [{"sourceVolume": "builds", "containerPath": "D:\\builds"}],
        }],
        "volumes": [{"name": "builds", "fsxWindowsFileServerVolumeConfiguration": share}],
        "tags": [{"key": "sim2real", "value": _LABEL}],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The FSx credentials parameter must be the parameter's ARN: its bare Parameter Store name is
    refused, while the ARN of the same parameter registers.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/wfsx-volumes.html
    """
    ecs, ssm, iam = ctx.client("ecs"), ctx.client("ssm"), ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": _LABEL}]

    name = ctx.unique_name("/sim2real-xsvc-fsxname-") + _LEAF
    ssm.put_parameter(Name=name, Type="SecureString", Tags=tag,
                      Value=json.dumps({"username": "builder", "password": "placeholder"}))
    ctx.on_cleanup(_tolerate_missing(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]

    role = ctx.unique_name("sim2real-xsvc-fsxname-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_tolerate_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    family = ctx.unique_name("sim2real-xsvc-fsxname-")
    got = _refused_with(lambda: ecs.register_task_definition(
        **_task_definition(family, role_arn, name)))
    code, message = got
    assert code == "ClientException", f"the bare parameter name was answered {code!r}"
    assert message.startswith("ARNs must start with 'arn:': /") and message.endswith(
        "/builder-credentials"), (
        f"the bare parameter name was refused with {message!r}, expected the ARN-prefix refusal "
        "quoting the name")
    families = ecs.list_task_definition_families(familyPrefix=family, status="ALL")["families"]
    assert family not in families, "the refused registration created the task definition family"

    revision = ecs.register_task_definition(
        **_task_definition(family, role_arn, arn))["taskDefinition"]["taskDefinitionArn"]

    def _remove(rev=revision):
        ecs.deregister_task_definition(taskDefinition=rev)
        ecs.delete_task_definitions(taskDefinitions=[rev])

    ctx.on_cleanup(_remove)
    described = ecs.describe_task_definition(taskDefinition=revision)["taskDefinition"]
    assert described["revision"] == 1, (
        f"the first accepted registration is revision {described['revision']!r}, expected 1")
    config = described["volumes"][0]["fsxWindowsFileServerVolumeConfiguration"]
    assert config["authorizationConfig"]["credentialsParameter"] == arn, (
        "the registered volume does not carry the parameter ARN")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
