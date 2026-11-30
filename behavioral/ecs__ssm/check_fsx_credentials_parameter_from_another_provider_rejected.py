"""fsx-credentials-parameter-from-another-provider-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fsx-credentials-parameter-from-another-provider-rejected"
GROUP = "fsx-credentials"
SERVICES = ["ecs", "ssm"]

_TAGS = [{"Key": "sim2real", "Value": "fsx-credentials-provider"}]


def _deleted_or_absent(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the registration was accepted: {result.get('taskDefinition', result)!r}")


def _register(ecs, family, role_arn, credentials):
    return ecs.register_task_definition(
        family=family,
        executionRoleArn=role_arn,
        requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": "reader",
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "memory": 128,
            "essential": True,
            "mountPoints": [{"sourceVolume": "reports", "containerPath": "C:\\reports"}],
        }],
        volumes=[{
            "name": "reports",
            "fsxWindowsFileServerVolumeConfiguration": {
                "fileSystemId": "fs-0123456789abcdef0",
                "rootDirectory": "reports",
                "authorizationConfig": {
                    "credentialsParameter": credentials,
                    "domain": "corp.example.com",
                },
            },
        }],
        tags=[{"key": "sim2real", "value": "fsx-credentials-provider"}],
    )


def _families_revisions(ecs, family):
    pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family)
    return [arn for page in pages for arn in page["taskDefinitionArns"]
            if arn.split("/")[-1].rsplit(":", 1)[0] == family]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An FSx for Windows File Server volume takes its domain credentials from a Parameter Store or
    Secrets Manager ARN; an ARN of any other service is refused and registers nothing.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_FSxWindowsFileServerAuthorizationConfig.html
    """
    ecs, ssm, iam = ctx.client("ecs"), ctx.client("ssm"), ctx.client("iam")

    name = ctx.unique_name("/sim2real-xsvc-fsxcred/")
    ssm.put_parameter(Name=name, Type="SecureString", Tags=_TAGS,
                      Value=json.dumps({"username": "svc-reader", "password": "not-a-secret"}))
    ctx.on_cleanup(_deleted_or_absent(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    parameter_arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]

    role = ctx.unique_name("sim2real-xsvc-fsxcred-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_deleted_or_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    accepted_family = ctx.unique_name("sim2real-xsvc-fsxcred-ok-")
    created = _register(ecs, accepted_family, role_arn, parameter_arn)["taskDefinition"]
    revision = created["taskDefinitionArn"]

    def _retire(arn=revision):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_retire)
    stored = ecs.describe_task_definition(taskDefinition=revision)["taskDefinition"]
    auth = stored["volumes"][0]["fsxWindowsFileServerVolumeConfiguration"]["authorizationConfig"]
    assert auth["credentialsParameter"] == parameter_arn, (
        "the registered volume does not reference the Parameter Store ARN it was given")

    refused_family = ctx.unique_name("sim2real-xsvc-fsxcred-no-")
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{refused_family}"
    got = _refusal(lambda: _register(ecs, refused_family, role_arn, queue_arn))
    assert got == ("ClientException",
                   "The credentialsParameter ARN has an unsupported provider. It should either be "
                   "a Systems Manager ARN or a Secrets Manager ARN."), (
        f"an SQS ARN as the credentials parameter was answered {got!r}")
    leaked = _families_revisions(ecs, refused_family)
    assert leaked == [], f"the refused registration created {len(leaked)} revision(s)"
    assert _families_revisions(ecs, accepted_family) == [revision], (
        "the accepted family does not list exactly its one revision")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
