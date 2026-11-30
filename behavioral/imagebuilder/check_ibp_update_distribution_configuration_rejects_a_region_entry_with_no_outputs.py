"""ibp-update-distribution-configuration-rejects-a-region-entry-with-no-outputs."""

from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-update-distribution-configuration-rejects-a-region-entry-with-no-outputs"
GROUP = "distribution-validation"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDistributionConfiguration rejects a region entry with no output the same way create
    does, and leaves the stored configuration exactly as it was before the attempt.
    """
    ib = ctx.client("imagebuilder")
    other = _other_region(ctx)
    name = ctx.unique_name("sim2real-ibp-")
    arn = _dist(ctx, other, name=name)

    before = ib.get_distribution_configuration(distributionConfigurationArn=arn)[
        "distributionConfiguration"]["distributions"]

    code, message = _error_code(lambda: ib.update_distribution_configuration(
        distributionConfigurationArn=arn, distributions=[{"region": other}],
        clientToken=str(uuid.uuid4())))
    assert code == "InvalidParameterValueException", f"output-less entry raised {code!r}"
    assert message == (
        "The value supplied for parameter 'distributions[0]' is not valid. One or more outputs "
        "should be provided for each region in a distribution configuration."
    ), f"unexpected message {message!r}"

    after_rejected = ib.get_distribution_configuration(distributionConfigurationArn=arn)[
        "distributionConfiguration"]["distributions"]
    assert after_rejected == before, (
        f"rejected update changed stored distributions: {before!r} -> {after_rejected!r}")

    new_ami = _ami_dist(name)
    new_ami["amiTags"]["sim2real-updated"] = "true"
    ib.update_distribution_configuration(
        distributionConfigurationArn=arn,
        distributions=[{"region": other, "amiDistributionConfiguration": new_ami}],
        clientToken=str(uuid.uuid4()))
    after_restored = ib.get_distribution_configuration(distributionConfigurationArn=arn)[
        "distributionConfiguration"]["distributions"]
    assert after_restored[0]["amiDistributionConfiguration"]["amiTags"].get(
        "sim2real-updated") == "true", f"restored update did not persist: {after_restored!r}"

# ===== helpers =====


def _other_region(ctx) -> str:
    # Region literals: a DISTRIBUTION target must differ from the build region. us-east-2 and
    # us-west-2 are both ordinary, non-global regions; the pair just needs to differ from ctx.region.
    return "us-east-2" if ctx.region != "us-east-2" else "us-west-2"


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) ClientError fn() raises; raises AssertionError when fn() succeeds."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _ami_dist(name: str) -> dict:
    return {"name": f"{name}-{{{{ imagebuilder:buildDate }}}}",
            "amiTags": {"Name": name, "CreatedBy": "EC2ImageBuilder"}}


def _dist(ctx, region, name=None, **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_distribution_configuration(
        name=name, distributions=[{"region": region, "amiDistributionConfiguration":
                                   _ami_dist(name)}], **kw)["distributionConfigurationArn"]
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_distribution_configuration(distributionConfigurationArn=arn),
        "ResourceNotFoundException"))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
