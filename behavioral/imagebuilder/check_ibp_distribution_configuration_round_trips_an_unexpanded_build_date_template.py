"""ibp-distribution-configuration-round-trips-an-unexpanded-build-date-template."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-distribution-configuration-round-trips-an-unexpanded-build-date-template"
GROUP = "distribution-round-trip"
SERVICES = ['imagebuilder']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cross-region distribution configuration round-trips its target region, the AMI name
    template with '{{ imagebuilder:buildDate }}' left UNEXPANDED (it expands only at build time),
    and the AMI tags; undeclared fields (launch templates, kmsKeyId, target accounts) stay absent.
    """
    ib = ctx.client("imagebuilder")
    other = _other_region(ctx)
    name = ctx.unique_name("sim2real-ibp-")
    arn = _dist(ctx, other, name=name, description=f"Distribute AMI to {other}")
    got = ib.get_distribution_configuration(
        distributionConfigurationArn=arn)["distributionConfiguration"]
    assert got["name"] == name and got["description"] == f"Distribute AMI to {other}", (
        f"name/description {got['name']!r}/{got['description']!r}")
    dists = got["distributions"]
    assert len(dists) == 1, f"expected one distribution, got {dists!r}"
    assert dists[0]["region"] == other, f"target region {dists[0]['region']!r}, expected {other!r}"
    ami = dists[0]["amiDistributionConfiguration"]
    assert ami == _ami_dist(name), f"amiDistributionConfiguration {ami!r} != {_ami_dist(name)!r}"
    for absent in ("launchTemplateConfigurations", "licenseConfigurationArns",
                   "containerDistributionConfiguration"):
        assert absent not in dists[0], f"undeclared {absent!r} present: {dists[0][absent]!r}"
    for absent in ("kmsKeyId", "targetAccountIds", "launchPermission"):
        assert absent not in ami, f"undeclared {absent!r} present: {ami[absent]!r}"

#: A minimal valid component document, shaped like the task's install-awscli-v2 component.


def _other_region(ctx) -> str:
    # Region literals: a DISTRIBUTION target must differ from the build region. The task pins
    # us-east-2; a lease that is itself in us-east-2 falls back to us-west-2.
    return "us-east-2" if ctx.region != "us-east-2" else "us-west-2"


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine; anything else re-raises."""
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
