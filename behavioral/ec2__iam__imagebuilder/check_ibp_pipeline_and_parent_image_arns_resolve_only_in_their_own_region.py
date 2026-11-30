"""ibp-pipeline-and-parent-image-arns-resolve-only-in-their-own-region."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-pipeline-and-parent-image-arns-resolve-only-in-their-own-region"
GROUP = "pipeline-references"
SERVICES = ["ec2", "iam", "imagebuilder"]

# region-pinned: the task builds its pipeline in us-east-1.
HOME = "us-east-1"
# region-pinned: the task distributes the pipeline's AMI to us-east-2.
DIST = "us-east-2"

#: A fresh instance profile is not visible to Image Builder at once (seconds).
_PROFILE_DEADLINE_S = 180.0
_TAGS = {"sim2real:managed": "true"}
_PARENT = "arn:aws:imagebuilder:{region}:aws:image/amazon-linux-2-x86/x.x.x"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A us-east-2 parent image resolves only in us-east-2, so a us-east-1 recipe naming it is
    refused while the us-east-1 parent is accepted; the us-east-1 pipeline and its resources are
    not found in us-east-2, exactly like a deleted pipeline, and us-east-2 lists it no images.
    """
    ib = {r: ctx.client("imagebuilder", region=r) for r in (HOME, DIST)}
    ec2 = {r: ctx.client("ec2", region=r) for r in (HOME, DIST)}
    tok = ctx.unique_name("sim2real-ibr-")
    home_parent, far_parent = _PARENT.format(region=HOME), _PARENT.format(region=DIST)

    # Control: the us-east-2 parent resolves in us-east-2, to an AMI only us-east-2 knows.
    img = ib[DIST].get_image(imageBuildVersionArn=far_parent)["image"]
    prefix = f"arn:aws:imagebuilder:{DIST}:aws:image/amazon-linux-2-x86/"
    assert img["arn"].startswith(prefix) and img["state"]["status"] == "AVAILABLE", (
        f"the {DIST} parent resolved to {img['arn']!r} in state {img['state']!r}"
    )
    amis = img["outputResources"]["amis"]
    assert [a["region"] for a in amis] == [DIST], (
        f"the {DIST} parent's AMIs by Region {[a['region'] for a in amis]!r}, expected [{DIST!r}]"
    )
    parent_ami = amis[0]["image"]
    described = ec2[DIST].describe_images(ImageIds=[parent_ami])["Images"]
    assert [i["ImageId"] for i in described] == [parent_ami], (
        f"{DIST} DescribeImages for its parent AMI answered {[i['ImageId'] for i in described]!r}"
    )
    got = _refusal(lambda: ec2[HOME].describe_images(ImageIds=[parent_ami]))
    want = ("InvalidAMIID.NotFound", f"The image id '[{parent_ami}]' does not exist")
    assert got == want, f"the {DIST} parent AMI described in {HOME}: expected {want!r}, got {got!r}"
    got = _refusal(lambda: ib[HOME].get_image(imageBuildVersionArn=far_parent))
    want = ("ResourceNotFoundException",
            f"The following required resource 'Image' cannot be found: '{far_parent}'.")
    assert got == want, f"the {DIST} parent looked up in {HOME}: expected {want!r}, got {got!r}"

    # A us-east-1 recipe naming the us-east-2 parent is refused and leaves no recipe; the same
    # recipe naming the us-east-1 parent is created.
    component = _component(ctx, tok)
    name = f"{tok}-recipe"
    recipe_arn = f"arn:aws:imagebuilder:{HOME}:{ctx.account}:image-recipe/{name}/1.0.0"

    def _create_recipe(parent: str) -> str:
        return ib[HOME].create_image_recipe(
            name=name, semanticVersion="1.0.0", components=[{"componentArn": component}],
            parentImage=parent, tags=_TAGS)["imageRecipeArn"]

    ctx.on_cleanup(_teardown(lambda: ib[HOME].delete_image_recipe(imageRecipeArn=recipe_arn),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: _create_recipe(far_parent))
    want = ("ResourceNotFoundException",
            f"The following required resource 'Image' cannot be found: '{far_parent}'.")
    assert got == want, f"a {HOME} recipe on the {DIST} parent: expected {want!r}, got {got!r}"
    got = _refusal(lambda: ib[HOME].get_image_recipe(imageRecipeArn=recipe_arn))
    want = _typed_not_found("ImageRecipe", recipe_arn)
    assert got == want, f"the refused recipe resolves (got {got!r}, expected {want!r})"
    assert _create_recipe(home_parent) == recipe_arn, f"the recipe ARN is not {recipe_arn!r}"
    stored = ib[HOME].get_image_recipe(imageRecipeArn=recipe_arn)["imageRecipe"]["parentImage"]
    assert stored == home_parent, f"the recipe stores parentImage {stored!r}, not {home_parent!r}"

    # The pipeline and everything it references answer in us-east-1, by value.
    infra = _infra(ctx, tok, _profile(ctx, tok))
    dist = _distribution(ctx, tok)
    pname = f"{tok}-pipeline"
    pipeline = _pipeline(ctx, pname, recipe_arn, infra, dist)
    assert pipeline == f"arn:aws:imagebuilder:{HOME}:{ctx.account}:image-pipeline/{pname}", (
        f"the pipeline ARN {pipeline!r} does not name {HOME}, the account and {pname!r}"
    )
    doc = ib[HOME].get_image_pipeline(imagePipelineArn=pipeline)["imagePipeline"]
    got = {k: doc.get(k) for k in ("arn", "name", "imageRecipeArn",
                                   "infrastructureConfigurationArn",
                                   "distributionConfigurationArn", "status")}
    want = {"arn": pipeline, "name": pname, "imageRecipeArn": recipe_arn,
            "infrastructureConfigurationArn": infra, "distributionConfigurationArn": dist,
            "status": "DISABLED"}
    assert got == want, f"{HOME} GetImagePipeline {got!r}, expected {want!r}"
    images = ib[HOME].list_image_pipeline_images(imagePipelineArn=pipeline)["imageSummaryList"]
    assert images == [], f"a never-run pipeline lists images {images!r}"
    regions = [d["region"] for d in ib[HOME].get_distribution_configuration(
        distributionConfigurationArn=dist)["distributionConfiguration"]["distributions"]]
    assert regions == [DIST], f"the distribution targets {regions!r}, expected [{DIST!r}]"

    # Sent to us-east-2, every one of those ARNs is not found; the endpoint itself answers.
    listed = ib[DIST].list_image_pipelines(
        filters=[{"name": "name", "values": [pname]}])["imagePipelineList"]
    assert listed == [], f"{DIST} lists a pipeline named {pname!r}: {listed!r}"
    # ListImagePipelineImages is not a lookup of the pipeline: sent to us-east-2 it answers an
    # empty list for the us-east-1 ARN rather than refusing it.
    far_images = ib[DIST].list_image_pipeline_images(imagePipelineArn=pipeline)
    assert far_images["imageSummaryList"] == [] and "nextToken" not in far_images, (
        f"{DIST} ListImagePipelineImages for the {HOME} pipeline answered {far_images!r}"
    )
    far = {
        "GetImagePipeline": (lambda: ib[DIST].get_image_pipeline(imagePipelineArn=pipeline),
                             _typed_not_found("ImagePipeline", pipeline)),
        "GetImageRecipe": (lambda: ib[DIST].get_image_recipe(imageRecipeArn=recipe_arn),
                           _typed_not_found("ImageRecipe", recipe_arn)),
        "GetComponent": (lambda: ib[DIST].get_component(componentBuildVersionArn=component),
                         _typed_not_found("Component", component)),
        "GetDistributionConfiguration": (
            lambda: ib[DIST].get_distribution_configuration(distributionConfigurationArn=dist),
            _arn_not_found(dist)),
        "GetInfrastructureConfiguration": (
            lambda: ib[DIST].get_infrastructure_configuration(
                infrastructureConfigurationArn=infra),
            _arn_not_found(infra)),
    }
    got = {op: _refusal(call) for op, (call, _want) in far.items()}
    want = {op: w for op, (_call, w) in far.items()}
    assert got == want, f"{HOME} ARNs sent to {DIST}: got {got!r}, expected {want!r}"

    # Deleted in us-east-1, the pipeline answers there exactly as us-east-2 answered for it live.
    ib[HOME].delete_image_pipeline(imagePipelineArn=pipeline)
    got = _refusal(lambda: ib[HOME].get_image_pipeline(imagePipelineArn=pipeline))
    assert got == want["GetImagePipeline"], (
        f"the deleted pipeline in {HOME}: got {got!r}, expected {want['GetImagePipeline']!r}"
    )


def _typed_not_found(kind: str, arn: str) -> tuple[str, str]:
    return ("ResourceNotFoundException",
            f"The following required resource '{kind}' cannot be found: '{arn}'.")


def _arn_not_found(arn: str) -> tuple[str, str]:
    return "ResourceNotFoundException", f"The resource ARN '{arn}' was not found."


def _refusal(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; a success fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {resp!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


_DOC = (
    "name: sim2real-echo\n"
    "schemaVersion: 1.0\n"
    "phases:\n"
    "  - name: build\n"
    "    steps:\n"
    "      - name: Echo\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo build\n"
)


def _component(ctx, tok: str) -> str:
    ib = ctx.client("imagebuilder", region=HOME)
    arn = ib.create_component(name=f"{tok}-echo", semanticVersion="1.0.0", platform="Linux",
                              data=_DOC, tags=_TAGS)["componentBuildVersionArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_component(componentBuildVersionArn=arn),
                             "ResourceNotFoundException"))
    return arn


def _profile(ctx, tok: str) -> str:
    """An instance profile with no role: Image Builder accepts it for a configuration never run."""
    iam = ctx.client("iam")
    name = f"{tok}-profile"
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])
    return name


def _infra(ctx, tok: str, profile: str) -> str:
    """create_infrastructure_configuration, retrying only the fresh-profile transient."""
    ib = ctx.client("imagebuilder", region=HOME)
    deadline = time.monotonic() + _PROFILE_DEADLINE_S
    while True:
        try:
            arn = ib.create_infrastructure_configuration(
                name=f"{tok}-infra", instanceProfileName=profile, tags=_TAGS,
            )["infrastructureConfigurationArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "instance profile does not exist" not in msg or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)
    ctx.on_cleanup(_teardown(lambda: ib.delete_infrastructure_configuration(
        infrastructureConfigurationArn=arn), "ResourceNotFoundException"))
    return arn


def _distribution(ctx, tok: str) -> str:
    ib = ctx.client("imagebuilder", region=HOME)
    arn = ib.create_distribution_configuration(
        name=f"{tok}-dist", tags=_TAGS,
        distributions=[{"region": DIST, "amiDistributionConfiguration": {
            "name": f"{tok}-{{{{ imagebuilder:buildDate }}}}",
            "amiTags": {"Name": tok}}}])["distributionConfigurationArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_distribution_configuration(
        distributionConfigurationArn=arn), "ResourceNotFoundException"))
    return arn


def _pipeline(ctx, name: str, recipe: str, infra: str, dist: str) -> str:
    ib = ctx.client("imagebuilder", region=HOME)
    arn = ib.create_image_pipeline(
        name=name, imageRecipeArn=recipe, infrastructureConfigurationArn=infra,
        distributionConfigurationArn=dist, imageTestsConfiguration={"imageTestsEnabled": False},
        status="DISABLED", tags=_TAGS)["imagePipelineArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_image_pipeline(imagePipelineArn=arn),
                             "ResourceNotFoundException"))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
