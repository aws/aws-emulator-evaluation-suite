"""create-image-pipeline-token-reused-with-a-changed-description-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-image-pipeline-token-reused-with-a-changed-description-rejected"
GROUP = "idempotency"
SERVICES = ["imagebuilder"]

# Codes Image Builder answers while a just-created IAM role or instance profile propagates.
_NOT_YET_VISIBLE = ("InvalidParameterValueException", "InvalidRequestException")


def _gone(undo, *missing_codes):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _run


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a success fails the check with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded with {answer!r}")


def _build_profile(ctx) -> str:
    """An instance profile whose role EC2 may assume; nothing is ever launched with it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ibpl-prof-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    marker = [{"Key": "sim2real", "Value": CHECK}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=marker)
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=marker)
    ctx.on_cleanup(_gone(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _gone(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
              "NoSuchEntity")
    )
    return name


def _infrastructure(ctx, ib, profile: str) -> str:
    # The new instance profile is visible to Image Builder only after IAM propagates it.
    name = ctx.unique_name("sim2real-ibpl-infra-")
    for attempt in range(10):
        try:
            arn = ib.create_infrastructure_configuration(
                name=name,
                instanceProfileName=profile,
                clientToken=str(uuid.uuid4()),
                tags={"sim2real": CHECK},
            )["infrastructureConfigurationArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET_VISIBLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _gone(lambda: ib.delete_infrastructure_configuration(infrastructureConfigurationArn=arn),
              "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:"
        rf"infrastructure-configuration/{re.escape(name.lower())}",
        arn,
    ), f"infrastructure configuration ARN has an unexpected form: {arn!r}"
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateImagePipeline replayed with its clientToken and identical parameters returns the same
    pipeline; the token reused with a changed description is refused with
    IdempotentParameterMismatchException and the stored pipeline keeps its first description.
    """
    ib = ctx.client("imagebuilder")
    infra_arn = _infrastructure(ctx, ib, _build_profile(ctx))

    recipe_name = ctx.unique_name("sim2real-ibpl-recipe-")
    recipe_arn = ib.create_image_recipe(
        name=recipe_name,
        semanticVersion="1.0.0",
        parentImage=f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2023-x86/x.x.x",
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["imageRecipeArn"]
    ctx.on_cleanup(
        _gone(lambda: ib.delete_image_recipe(imageRecipeArn=recipe_arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:"
        rf"image-recipe/{re.escape(recipe_name.lower())}/1\.0\.0",
        recipe_arn,
    ), f"image recipe ARN has an unexpected form: {recipe_arn!r}"

    name = ctx.unique_name("sim2real-ibpl-")
    token = str(uuid.uuid4())
    # No schedule and DISABLED: the pipeline never starts a build.
    request = dict(
        name=name,
        description="original pipeline",
        imageRecipeArn=recipe_arn,
        infrastructureConfigurationArn=infra_arn,
        status="DISABLED",
        clientToken=token,
        tags={"sim2real": CHECK},
    )
    created = ib.create_image_pipeline(**request)
    pipeline_arn = created["imagePipelineArn"]
    ctx.on_cleanup(
        _gone(lambda: ib.delete_image_pipeline(imagePipelineArn=pipeline_arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:image-pipeline/{re.escape(name.lower())}",
        pipeline_arn,
    ), f"image pipeline ARN has an unexpected form: {pipeline_arn!r}"
    assert created["clientToken"] == token, f"create echoed clientToken {created.get('clientToken')!r}"

    replay = ib.create_image_pipeline(**request)
    assert replay["imagePipelineArn"] == pipeline_arn, (
        f"an identical replay returned {replay.get('imagePipelineArn')!r}, not the pipeline first created"
    )
    assert replay["clientToken"] == token, f"the replay echoed clientToken {replay.get('clientToken')!r}"

    changed = dict(request, description="changed pipeline")
    code, message = _refusal(lambda: ib.create_image_pipeline(**changed))
    assert (code, message) == (
        "IdempotentParameterMismatchException",
        "The request parameters do not match those in the original idempotent request.",
    ), f"reusing the token with a changed description answered {(code, message)!r}"

    stored = ib.get_image_pipeline(imagePipelineArn=pipeline_arn)["imagePipeline"]
    assert (stored["description"], stored["status"]) == ("original pipeline", "DISABLED"), (
        f"after the refused request the pipeline reads {(stored.get('description'), stored.get('status'))!r}"
    )
    listed = [
        item["arn"]
        for page in ib.get_paginator("list_image_pipelines").paginate(filters=[{"name": "name", "values": [name]}])
        for item in page["imagePipelineList"]
    ]
    assert listed == [pipeline_arn], f"a name-filtered listing returned {listed!r}, expected the one pipeline"

    again = ib.create_image_pipeline(**request)
    assert again["imagePipelineArn"] == pipeline_arn, (
        f"the identical request after the refusal returned {again.get('imagePipelineArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
