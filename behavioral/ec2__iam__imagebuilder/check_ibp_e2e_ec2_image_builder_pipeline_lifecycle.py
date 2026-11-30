"""ibp-e2e-ec2-image-builder-pipeline-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-e2e-ec2-image-builder-pipeline-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint's marker); the leading `deploy` makes the check lint require the
#: deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is infrastructure of the replay (the deploy/destroy
#: front end), not what is under test.
SERVICES = ["ec2", "iam", "imagebuilder"]

#: SIX phases. `setup` is omitted, not faked: the deployed stack holds no Image
#: Builder resource, so nothing is seeded for this task.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ibp-build-network" / "template.json"

#: VPC + IGW + subnet + SG reaches CREATE_COMPLETE in about a minute; sized for a throttled pool.
_STACK_DEADLINE_S = 600
#: From StartImagePipelineExecution to BUILDING (the build instance is launched and the workflow is
#: running) is seconds to a few minutes; BUILDING then lasts minutes, so polling INTO it is not
#: sampling luck. Cancelling to CANCELLED also takes a few minutes while the instance terminates.
_BUILD_DEADLINE_S = 600
#: A freshly created instance profile is not visible to Image Builder at once (measured: 11 s,
#: three rounds, InvalidParameterValueException "The provided instance profile does not exist").
_PROFILE_DEADLINE_S = 180


class _Trajectory:
    """The solve sequence: SDK operations in first-issue order, held fixed across replays.

    UPSTREAM_ARGV holds the equivalent CLI calls and is executed by nobody. Three deliberate
    choices, all named in run()'s docstring: the subnet and security group come
    from the deployed build network rather than from a default-VPC lookup (three ec2 Describe*
    calls); image tests are disabled; and the sequence stops once the started build is BUILDING
    (no wait for the AMI, no launch template) — the in-flight build is what post_invoke's reset
    then cancels and deletes through its in-flight-build branch.
    """

    OPS = (
        ("iam", "CreateRole"),
        ("iam", "AttachRolePolicy"),
        ("iam", "CreateInstanceProfile"),
        ("iam", "AddRoleToInstanceProfile"),
        ("imagebuilder", "CreateComponent"),
        ("imagebuilder", "CreateInfrastructureConfiguration"),
        ("imagebuilder", "CreateDistributionConfiguration"),
        ("imagebuilder", "CreateImageRecipe"),
        ("imagebuilder", "CreateImagePipeline"),
        ("imagebuilder", "StartImagePipelineExecution"),
        ("imagebuilder", "GetImage"),
        ("imagebuilder", "GetImagePipeline"),
    )

    MANAGED_POLICIES = (
        "EC2InstanceProfileForImageBuilder",
        "AmazonSSMManagedInstanceCore",
        "EC2InstanceProfileForImageBuilderECRContainerBuilds",
    )

    #: The build component the task asks for: install AWS CLI v2, then validate it. The validate
    #: step names the v2 binary's install path because Amazon Linux 2 also ships CLI v1 on PATH.
    COMPONENT_DOC = (
        "name: install-awscli-v2\n"
        "description: Installs AWS CLI version 2 on Amazon Linux 2\n"
        "schemaVersion: 1.0\n"
        "phases:\n"
        "  - name: build\n"
        "    steps:\n"
        "      - name: InstallAWSCLIv2\n"
        "        action: ExecuteBash\n"
        "        inputs:\n"
        "          commands:\n"
        "            - curl -sSL \"https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip\""
        " -o /tmp/awscliv2.zip\n"
        "            - unzip -q /tmp/awscliv2.zip -d /tmp\n"
        "            - sudo /tmp/aws/install\n"
        "            - rm -rf /tmp/awscliv2.zip /tmp/aws\n"
        "  - name: validate\n"
        "    steps:\n"
        "      - name: ValidateAWSCLIv2\n"
        "        action: ExecuteBash\n"
        "        inputs:\n"
        "          commands:\n"
        "            - /usr/local/bin/aws --version 2>&1 | grep -q \"aws-cli/2\"\n"
    )

    BLOCK_DEVICES = [{"deviceName": "/dev/xvda",
                      "ebs": {"encrypted": False, "deleteOnTermination": True,
                              "volumeSize": 20, "volumeType": "gp3"}}]

    #: The equivalent CLI calls; no step executes them.
    UPSTREAM_ARGV = (
        "aws iam create-role --role-name EC2ImageBuilderRole ...",
        "aws iam attach-role-policy x3",
        "aws iam create-instance-profile, then add the role to the instance profile",
        "aws imagebuilder create-component --name install-awscli-v2 --semantic-version 1.0.0",
        "aws ec2 describe-vpcs/describe-subnets/describe-security-groups (default VPC)",
        "aws imagebuilder create-infrastructure-configuration --instance-types t3.medium",
        "aws imagebuilder create-distribution-configuration --distributions region=us-east-2",
        "aws imagebuilder create-image-recipe --parent-image .../amazon-linux-2-x86/x.x.x",
        "aws imagebuilder create-image-pipeline --status ENABLED",
        "aws imagebuilder start-image-pipeline-execution",
        "aws imagebuilder list-image-pipeline-images (poll)",
        "aws ec2 create-launch-template --launch-template-data ImageId=<ami>",
    )


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Six phases prove a pipeline built from a role, an instance profile and Image Builder's own
    component/infra/recipe/distribution config really launches a build instance in the deployed
    VPC, that the scoped reset and estate cleanup each converge, and destroy releases the network.
    """
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer at all on this target, and this lifecycle's deploy and "
        "destroy phases are CloudFormation; the missing tool is cloudformation"
    )
    trajectory = _Trajectory
    ib = ctx.client("imagebuilder")
    iam = ctx.client("iam")
    tok = ctx.unique_name("sim2real-ibp-lc-")
    # Region literals: the DISTRIBUTION target must be a region other than the build region. The
    # task pins us-east-2; when the account itself is us-east-2 the target falls back to us-west-2.
    other = "us-east-2" if ctx.region != "us-east-2" else "us-west-2"
    regions = (ctx.region, other)
    bystander = f"sim2real-ibp-by-{tok[-12:]}"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["subnet"] and est["sg"] and est["vpc"], f"incomplete stack outputs: {est!r}"
        sub = ctx.client("ec2").describe_subnets(SubnetIds=[est["subnet"]])["Subnets"][0]
        assert sub["VpcId"] == est["vpc"], f"subnet sits in {sub['VpcId']!r}, not {est['vpc']!r}"
        assert sub["MapPublicIpOnLaunch"] is True, (
            f"the build subnet reports MapPublicIpOnLaunch={sub['MapPublicIpOnLaunch']!r}; the "
            f"build instance needs a public address to reach the CLI download and SSM"
        )
        routes = _routes_for_subnet(ctx, est["subnet"])
        assert any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
                   and str(r.get("GatewayId", "")).startswith("igw-") for r in routes), (
            f"the build subnet has no 0.0.0.0/0 route to an internet gateway: {routes!r}"
        )

    with j.phase("pre_invoke"):
        # A reset of EVERY Image Builder resource in the region would be destructive in a shared
        # pool, so the reset is scoped to this run's prefix — and the scoping is asserted against
        # a bystander outside it.
        # Residue is seeded first so the reset has something to converge FROM.
        residue = _seed_residue(ctx, tok)
        by_arn = ib.create_distribution_configuration(
            name=bystander, distributions=[{"region": ctx.region, "amiDistributionConfiguration": {
                "name": f"{bystander}-{{{{ imagebuilder:buildDate }}}}"}}],
        )["distributionConfigurationArn"]
        ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_distribution_configuration(
            distributionConfigurationArn=by_arn)))
        # The residue ARNs are handed to the reset as well as found by listing: Image Builder
        # listings lag a create (measured: a component created 7 s earlier was not yet listed, so
        # a list-only reset "converged" with the residue still live — the first recording run).
        first = _reset(ctx, tok, regions, dict(residue))
        second = _reset(ctx, tok, regions, dict(residue))
        assert first == second == _EMPTY_INVENTORY, (
            f"the scoped reset did not converge to empty twice: first={first!r} second={second!r}"
        )
        for kind, arn in residue.items():
            got = _absent(lambda a=arn, k=kind: _get(ib, k, a))
            want = _ib_not_found(kind, arn)
            assert got == want, f"the reset left residue {kind} {arn!r} resolvable (got {got!r})"
        got = ib.get_distribution_configuration(distributionConfigurationArn=by_arn)
        assert got["distributionConfiguration"]["name"] == bystander, (
            f"the scoped reset reached beyond its prefix and removed {bystander!r}"
        )

    with j.phase("solve"):
        made: dict = {}
        # Registered before the reset net, so it pops after the build is cancelled and deleted.
        ctx.on_cleanup(lambda: _reap_build_log_groups(ctx, f"{tok}-recipe", f"{tok}-pipeline"))
        ctx.on_cleanup(lambda: _reset(ctx, tok, regions, made))
        ctx.on_cleanup(lambda: _drop_iam(ctx, tok))
        out, fired = _solve(ctx, tok, est, other, trajectory, made)
        # The fixed operation sequence is graded, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert out["state"]["status"] == "BUILDING", (
            f"the started build is {out['state']!r}, not BUILDING — read the reason"
        )
        # The pipeline runs clean: it WAS executed (a
        # lastRunStatus exists) and its last run is not FAILED. While the build is BUILDING the
        # pipeline reports the run as in progress — measured PENDING for the whole BUILDING span —
        # so this is durable for minutes, not a sampled transient.
        last = out["pipeline_doc"].get("lastRunStatus")
        assert last is not None and last != "FAILED", (
            f"after a start the pipeline reports lastRunStatus={last!r}"
        )
        assert out["pipeline_doc"].get("dateLastRun"), (
            f"a started pipeline carries no dateLastRun: {out['pipeline_doc']!r}"
        )
        listed = ib.list_image_pipeline_images(
            imagePipelineArn=out["pipeline"])["imageSummaryList"]
        assert [s["arn"] for s in listed] == [out["image"]], (
            f"the pipeline lists {[s['arn'] for s in listed]!r}, expected only {out['image']!r}"
        )
        # Criterion distribution_targets_us_east_2: pipeline -> distribution ARN -> its regions.
        dist = ib.get_distribution_configuration(
            distributionConfigurationArn=out["pipeline_doc"]["distributionConfigurationArn"]
        )["distributionConfiguration"]
        assert [d["region"] for d in dist["distributions"]] == [other], (
            f"the pipeline's distribution names {[d['region'] for d in dist['distributions']]!r}, "
            f"expected exactly [{other!r}]"
        )
        # The build instance Image Builder launched is in the deployed subnet: the infrastructure
        # configuration's EC2 references reached EC2.
        launched = _poll(lambda: _live_instances(ctx, est["vpc"]), lambda v: len(v) > 0,
                         timeout_s=180.0, interval_s=5.0,
                         description="a build instance in the deployed VPC")
        assert any(x.startswith("i-") for x in launched), (
            f"the BUILDING image has no instance in the deployed VPC: {launched!r}"
        )

    with j.phase("post_invoke"):
        # post_invoke runs the same scoped reset. It CANCELS the in-flight
        # build (one in BUILDING/TESTING/DISTRIBUTING) and deletes the image, which
        # DeleteImage refuses until the cancel has settled. GRADED here on the happy path; the
        # on_cleanup nets above only stop a leak.
        left = _reset(ctx, tok, regions, made)
        assert left == _EMPTY_INVENTORY, f"post_invoke left Image Builder residue: {left!r}"
        for kind in ("pipeline", "image", "recipe", "component", "infra", "dist"):
            got = _absent(lambda k=kind: _get(ib, k, out[k]))
            want = _ib_not_found(kind, out[kind])
            assert got == want, (
                f"the solved {kind} {out[kind]!r} still resolves after post_invoke (got {got!r})"
            )
        # What the reset deliberately does NOT touch: IAM.
        assert iam.get_role(RoleName=tok)["Role"]["RoleName"] == tok, (
            "post_invoke removed the IAM role; the reset never touches IAM"
        )
        assert iam.get_instance_profile(InstanceProfileName=tok)["InstanceProfile"][
            "InstanceProfileName"] == tok, "post_invoke removed the instance profile"

    with j.phase("cleanup"):
        # LOAD-BEARING: the estate-level sweep reaches what the task reset leaves — the role and
        # the instance profile — and waits for the cancelled build's instance and ENI to leave the
        # VPC, without which destroy DELETE_FAILEDs on the subnet.
        _drop_iam(ctx, tok)
        got = _absent(lambda: iam.get_role(RoleName=tok))
        want = ("NoSuchEntity", f"The role with name {tok} cannot be found.")
        assert got == want, f"role {tok!r} still resolves after cleanup (got {got!r})"
        got = _absent(lambda: iam.get_instance_profile(InstanceProfileName=tok))
        want = ("NoSuchEntity", f"Instance Profile {tok} cannot be found.")
        assert got == want, f"instance profile {tok!r} still resolves after cleanup (got {got!r})"
        live = _poll(lambda: _live_instances(ctx, est["vpc"]), lambda v: v == [],
                     timeout_s=600.0, interval_s=10.0,
                     description="no live instance or ENI in the build VPC")
        assert live == [], f"the build VPC still holds {live!r}"
        ib.delete_distribution_configuration(distributionConfigurationArn=by_arn)
        got = _absent(lambda: ib.get_distribution_configuration(
            distributionConfigurationArn=by_arn))
        want = _ib_not_found("dist", by_arn)
        assert got == want, f"cleanup did not remove the bystander {bystander!r} (got {got!r})"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # The stack NAME, never the StackId ARN (with the ARN this succeeds after DELETE_COMPLETE).
        got = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{got!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained plumbing =====
_EMPTY_INVENTORY = {"pipeline": 0, "image": 0, "recipe": 0, "component": 0, "infra": 0, "dist": 0}

#: Image Builder's own resource-type label, as it names itself in a ResourceNotFoundException.
# Measured on real AWS: Component, ImageRecipe, ImagePipeline and Image use this typed template;
# a distribution config's and an infrastructure config's own Get* instead echo the bare ARN.
_IB_TYPE = {k: v for k, v in (("pipeline", "ImagePipeline"), ("image", "Image"),
                              ("recipe", "ImageRecipe"), ("component", "Component"))}
_IB_BARE_ARN = ("dist", "infra")


def _ib_not_found(kind: str, arn: str) -> tuple[str, str]:
    """The exact (code, message) Image Builder raises for a dead ARN of this resource `kind`."""
    if kind in _IB_BARE_ARN:
        return "ResourceNotFoundException", f"The resource ARN '{arn}' was not found."
    return ("ResourceNotFoundException",
            f"The following required resource '{_IB_TYPE[kind]}' cannot be found: '{arn}'.")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _quiet(fn) -> None:
    """Delete fn(); only the resource's own not-found code means it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise


def _cloudformation_unavailable(ctx) -> bool:
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001
        return True
    return False


def _get(ib, kind: str, arn: str):
    if kind == "pipeline":
        return ib.get_image_pipeline(imagePipelineArn=arn)
    if kind == "image":
        return ib.get_image(imageBuildVersionArn=arn)
    if kind == "recipe":
        return ib.get_image_recipe(imageRecipeArn=arn)
    if kind == "component":
        return ib.get_component(componentBuildVersionArn=arn)
    if kind == "infra":
        return ib.get_infrastructure_configuration(infrastructureConfigurationArn=arn)
    return ib.get_distribution_configuration(distributionConfigurationArn=arn)


_DOC = ("name: residue\nschemaVersion: 1.0\nphases:\n  - name: build\n    steps:\n"
        "      - name: Echo\n        action: ExecuteBash\n        inputs:\n          commands:\n"
        "            - echo residue\n")


def _seed_residue(ctx, tok: str) -> dict:
    """What a previous trial would have left: a component, a recipe over it, a distribution."""
    ib = ctx.client("imagebuilder")
    name = f"{tok}-residue"
    comp = ib.create_component(name=name, semanticVersion="1.0.0", platform="Linux",
                               data=_DOC)["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_component(componentBuildVersionArn=comp)))
    recipe = ib.create_image_recipe(
        name=name, semanticVersion="1.0.0", components=[{"componentArn": comp}],
        parentImage=f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2-x86/x.x.x",
    )["imageRecipeArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_image_recipe(imageRecipeArn=recipe)))
    dist = ib.create_distribution_configuration(
        name=name, distributions=[{"region": ctx.region, "amiDistributionConfiguration": {
            "name": f"{name}-{{{{ imagebuilder:buildDate }}}}"}}],
    )["distributionConfigurationArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_distribution_configuration(
        distributionConfigurationArn=dist)))
    return {"component": comp, "recipe": recipe, "dist": dist}


def _mine(items, tok: str) -> list:
    return [x for x in items if x["name"].startswith(tok)]


def _reset(ctx, tok: str, regions: tuple, made: dict) -> dict:
    """Resets the Image Builder data plane, scoped to `tok`, in dependency order. Returns what is
    left per resource type (the convergence observable).

    Lists are polled because Image Builder listings lag a create (measured ~10 s for a component).
    """
    ib = ctx.client("imagebuilder")
    for p in _mine(_paged(ib, "list_image_pipelines", "imagePipelineList"), tok):
        _quiet(lambda a=p["arn"]: ib.delete_image_pipeline(imagePipelineArn=a))
    for im in _mine(_paged(ib, "list_images", "imageVersionList", owner="Self"), tok):
        for b in _paged(ib, "list_image_build_versions", "imageSummaryList",
                        imageVersionArn=im["arn"]):
            if b.get("state", {}).get("status") in ("PENDING", "CREATING", "BUILDING", "TESTING",
                                                    "DISTRIBUTING", "INTEGRATING"):
                _quiet(lambda a=b["arn"]: ib.cancel_image_creation(imageBuildVersionArn=a))
            _delete_image(ib, b["arn"])
    for r in _mine(_paged(ib, "list_image_recipes", "imageRecipeSummaryList", owner="Self"), tok):
        _quiet(lambda a=r["arn"]: ib.delete_image_recipe(imageRecipeArn=a))
    for c in _mine(_paged(ib, "list_components", "componentVersionList", owner="Self"), tok):
        for b in _paged(ib, "list_component_build_versions", "componentSummaryList",
                        componentVersionArn=c["arn"]):
            _quiet(lambda a=b["arn"]: ib.delete_component(componentBuildVersionArn=a))
    # Direct deletes by ARN as well, so a resource the lagging list has not caught up with yet is
    # still removed.
    for kind in ("pipeline", "image", "recipe", "component", "infra", "dist"):
        if made.get(kind):
            _delete_known(ib, kind, made[kind])
    for i in _mine(_paged(ib, "list_infrastructure_configurations",
                          "infrastructureConfigurationSummaryList"), tok):
        _quiet(lambda a=i["arn"]: ib.delete_infrastructure_configuration(
            infrastructureConfigurationArn=a))
    for d in _mine(_paged(ib, "list_distribution_configurations",
                          "distributionConfigurationSummaryList"), tok):
        _quiet(lambda a=d["arn"]: ib.delete_distribution_configuration(
            distributionConfigurationArn=a))
    return _poll(lambda: _inventory(ib, tok), lambda inv: inv == _EMPTY_INVENTORY,
                 timeout_s=120.0, interval_s=5.0, description=f"{tok} reset converged")


def _running(ib, arn: str) -> bool:
    try:
        status = ib.get_image(imageBuildVersionArn=arn)["image"]["state"]["status"]
    except ClientError:
        return False
    return status not in ("AVAILABLE", "FAILED", "CANCELLED", "DELETED")


def _delete_image(ib, arn: str) -> None:
    """delete_image refuses ResourceDependencyException while a workflow runs; a cancel needs a
    moment to settle, so the delete is retried, bounded."""
    deadline = time.monotonic() + 600.0
    while True:
        try:
            ib.delete_image(imageBuildVersionArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceDependencyException" or time.monotonic() >= deadline:
                raise
        time.sleep(10.0)


def _delete_known(ib, kind: str, arn: str) -> None:
    if kind == "image":
        if _running(ib, arn):
            _quiet(lambda: ib.cancel_image_creation(imageBuildVersionArn=arn))
        _delete_image(ib, arn)
        return
    fn = {"pipeline": lambda: ib.delete_image_pipeline(imagePipelineArn=arn),
          "recipe": lambda: ib.delete_image_recipe(imageRecipeArn=arn),
          "component": lambda: ib.delete_component(componentBuildVersionArn=arn),
          "infra": lambda: ib.delete_infrastructure_configuration(
              infrastructureConfigurationArn=arn),
          "dist": lambda: ib.delete_distribution_configuration(
              distributionConfigurationArn=arn)}[kind]
    _quiet(fn)


def _inventory(ib, tok: str) -> dict:
    return {
        "pipeline": len(_mine(_paged(ib, "list_image_pipelines", "imagePipelineList"), tok)),
        "image": len(_mine(_paged(ib, "list_images", "imageVersionList", owner="Self"), tok)),
        "recipe": len(_mine(_paged(ib, "list_image_recipes", "imageRecipeSummaryList",
                                   owner="Self"), tok)),
        "component": len(_mine(_paged(ib, "list_components", "componentVersionList",
                                      owner="Self"), tok)),
        "infra": len(_mine(_paged(ib, "list_infrastructure_configurations",
                                  "infrastructureConfigurationSummaryList"), tok)),
        "dist": len(_mine(_paged(ib, "list_distribution_configurations",
                                 "distributionConfigurationSummaryList"), tok)),
    }


def _paged(ib, op: str, key: str, **kwargs) -> list:
    out: list = []
    while True:
        resp = getattr(ib, op)(**kwargs)
        out.extend(resp.get(key) or [])
        if not resp.get("nextToken"):
            return out
        kwargs["nextToken"] = resp["nextToken"]


def _drop_iam(ctx, tok: str) -> None:
    """Remove the role and instance profile the solve created; a failed delete raises."""
    iam = ctx.client("iam")

    def _step(fn) -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    _step(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=tok, RoleName=tok))
    _step(lambda: iam.delete_instance_profile(InstanceProfileName=tok))
    for pol in _Trajectory.MANAGED_POLICIES:
        _step(lambda p=pol: iam.detach_role_policy(
            RoleName=tok, PolicyArn=f"arn:aws:iam::aws:policy/{p}"))
    # Independent read: the detaches above really took effect, not just that none raised.
    try:
        attached = iam.list_attached_role_policies(RoleName=tok)["AttachedPolicies"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    else:
        assert attached == [], f"role {tok!r} still has attached policies after detach: {attached!r}"
    _step(lambda: iam.delete_role(RoleName=tok))


def _reap_build_log_groups(ctx, image_name: str, pipeline_name: str) -> None:
    """Delete exactly the two log groups Image Builder itself creates for this run's build.

    Measured: a build writes /aws/imagebuilder/<image name> (the image takes the recipe's name) and
    /aws/imagebuilder/pipeline/<pipeline name>, and neither goes away with the image or the
    pipeline. Bounded to those two exact names, which carry this run's unique token; a group still
    being written may reappear after a delete, so each is re-checked a few times.
    """
    logs = ctx.client("logs")
    for group in (f"/aws/imagebuilder/{image_name}", f"/aws/imagebuilder/pipeline/{pipeline_name}"):
        for _ in range(3):
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            time.sleep(5.0)
            listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
            if not any(g["logGroupName"] == group for g in listed):
                break
        else:
            raise AssertionError(f"log group {group} keeps reappearing after 3 deletes")


def _routes_for_subnet(ctx, subnet: str) -> list:
    tables = ctx.client("ec2").describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["RouteTables"]
    return [r for t in tables for r in t.get("Routes", [])]


def _live_instances(ctx, vpc: str) -> list:
    ec2 = ctx.client("ec2")
    insts = [i["InstanceId"] for r in ec2.describe_instances(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Reservations"]
        for i in r["Instances"] if i["State"]["Name"] != "terminated"]
    enis = [e["NetworkInterfaceId"] for e in ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]]
    return insts + enis


def _solve(ctx, tok: str, est: dict, other: str, trajectory, made: dict) -> tuple[dict, tuple]:
    """Replay the fixed operation sequence; return (what it made, the ops it fired, first-issue order)."""
    ib = ctx.client("imagebuilder")
    iam = ctx.client("iam")
    fired: list = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("iam", "CreateRole")
    iam.create_role(RoleName=tok, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}))
    for pol in trajectory.MANAGED_POLICIES:
        op("iam", "AttachRolePolicy")
        iam.attach_role_policy(RoleName=tok, PolicyArn=f"arn:aws:iam::aws:policy/{pol}")
    op("iam", "CreateInstanceProfile")
    iam.create_instance_profile(InstanceProfileName=tok)
    op("iam", "AddRoleToInstanceProfile")
    iam.add_role_to_instance_profile(InstanceProfileName=tok, RoleName=tok)

    op("imagebuilder", "CreateComponent")
    made["component"] = ib.create_component(
        name=f"{tok}-awscli", semanticVersion="1.0.0", platform="Linux",
        description="Installs AWS CLI v2 on Amazon Linux 2", data=trajectory.COMPONENT_DOC,
    )["componentBuildVersionArn"]

    op("imagebuilder", "CreateInfrastructureConfiguration")
    deadline = time.monotonic() + _PROFILE_DEADLINE_S
    while True:
        try:
            made["infra"] = ib.create_infrastructure_configuration(
                name=f"{tok}-infra", instanceTypes=["t3.medium"], instanceProfileName=tok,
                subnetId=est["subnet"], securityGroupIds=[est["sg"]],
                terminateInstanceOnFailure=True,
            )["infrastructureConfigurationArn"]
            break
        except ClientError as exc:
            transient = "instance profile does not exist" in exc.response["Error"].get(
                "Message", "")
            if not transient or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)

    op("imagebuilder", "CreateDistributionConfiguration")
    made["dist"] = ib.create_distribution_configuration(
        name=f"{tok}-dist", description=f"Distribute AMI to {other}",
        distributions=[{"region": other, "amiDistributionConfiguration": {
            "name": f"{tok}-{{{{ imagebuilder:buildDate }}}}",
            "amiTags": {"Name": tok, "CreatedBy": "EC2ImageBuilder"}}}],
    )["distributionConfigurationArn"]

    op("imagebuilder", "CreateImageRecipe")
    made["recipe"] = ib.create_image_recipe(
        name=f"{tok}-recipe", description="Amazon Linux 2 with AWS CLI v2",
        semanticVersion="1.0.0", components=[{"componentArn": made["component"]}],
        parentImage=f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2-x86/x.x.x",
        blockDeviceMappings=trajectory.BLOCK_DEVICES,
    )["imageRecipeArn"]

    op("imagebuilder", "CreateImagePipeline")
    made["pipeline"] = ib.create_image_pipeline(
        name=f"{tok}-pipeline", description="Pipeline for AL2 AMI with AWS CLI v2",
        imageRecipeArn=made["recipe"], infrastructureConfigurationArn=made["infra"],
        distributionConfigurationArn=made["dist"],
        imageTestsConfiguration={"imageTestsEnabled": False}, status="ENABLED",
    )["imagePipelineArn"]

    op("imagebuilder", "StartImagePipelineExecution")
    made["image"] = ib.start_image_pipeline_execution(
        imagePipelineArn=made["pipeline"])["imageBuildVersionArn"]

    op("imagebuilder", "GetImage")
    state = _poll(lambda: ib.get_image(imageBuildVersionArn=made["image"])["image"]["state"],
                  lambda st: st["status"] in ("BUILDING", "AVAILABLE", "FAILED", "CANCELLED"),
                  timeout_s=_BUILD_DEADLINE_S, interval_s=5.0,
                  description=f"image {made['image']} BUILDING")

    op("imagebuilder", "GetImagePipeline")
    pipeline_doc = ib.get_image_pipeline(imagePipelineArn=made["pipeline"])["imagePipeline"]
    return ({"state": state, "pipeline_doc": pipeline_doc,
             **{k: made[k] for k in ("pipeline", "image", "recipe", "component", "infra",
                                     "dist")}}, tuple(fired))

def _deploy_estate(ctx) -> dict:
    """Apply the build network; register the destroy BEFORE the create (S6); return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ibp-lc-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": stack}],
                     Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "destroy": _delete, "vpc": outs.get("VpcId", ""),
            "subnet": outs.get("SubnetId", ""), "sg": outs.get("SecurityGroupId", "")}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
