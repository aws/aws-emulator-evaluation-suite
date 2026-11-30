"""ibp-update-distribution-configuration-rejects-an-unknown-region."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-update-distribution-configuration-rejects-an-unknown-region"
GROUP = "distribution-validation"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDistributionConfiguration rejects a distribution entry naming a region that does not
    exist, with the exact InvalidParameterCombinationException message; the rejected update leaves
    the stored distributions list unchanged, and a later update naming a real region persists.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibp-")
    home = _other_region(ctx)
    arn = _dist(ctx, home, name=name)
    before = _regions(ib, arn)
    assert before == [home], f"control create stored regions {before!r}"

    expected = (
        "InvalidParameterCombinationException",
        "The value supplied for parameter 'distributions[0].amiDistributionConfiguration' is not "
        "valid. AMI Distribution is not available in 'us-nowhere-1'.",
    )
    got = _error(lambda: ib.update_distribution_configuration(
        distributionConfigurationArn=arn,
        distributions=[{"region": "us-nowhere-1", "amiDistributionConfiguration": _ami_dist(name)}]))
    assert got == expected, f"unknown-region update: expected {expected!r}, got {got!r}"
    unchanged = _regions(ib, arn)
    assert unchanged == before, f"rejected update changed stored regions: {before!r} -> {unchanged!r}"

    ib.update_distribution_configuration(
        distributionConfigurationArn=arn,
        distributions=[{"region": ctx.region, "amiDistributionConfiguration": _ami_dist(name)}])
    after = _regions(ib, arn)
    assert after == [ctx.region], f"control update stored regions {after!r}"

# ===== self-contained helpers =====


def _other_region(ctx) -> str:
    # Region literals: a DISTRIBUTION target must differ from the build region. The task pins
    # us-east-2; a lease that is itself in us-east-2 falls back to us-west-2.
    return "us-east-2" if ctx.region != "us-east-2" else "us-west-2"


def _error(fn):
    """fn()'s botocore (code, message). Raises when the call SUCCEEDS, so an accepted call real AWS
    rejects cannot masquerade as a code mismatch."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _regions(ib, arn) -> list:
    got = ib.get_distribution_configuration(distributionConfigurationArn=arn)["distributionConfiguration"]
    return sorted(d["region"] for d in got["distributions"])


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine; any other failure is raised."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise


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
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_distribution_configuration(
        distributionConfigurationArn=arn)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
