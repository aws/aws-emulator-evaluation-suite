"""ibp-create-distribution-configuration-rejects-a-region-listed-twice."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-create-distribution-configuration-rejects-a-region-listed-twice"
GROUP = "distribution-validation"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A distribution configuration naming the same region twice is rejected
    InvalidParameterValueException with the exact message — a request-wide uniqueness rule
    invisible in the model; the region named once is accepted.
    """
    ib = ctx.client("imagebuilder")
    other = _other_region(ctx)
    name = ctx.unique_name("sim2real-ibp-")
    entry = {"region": other, "amiDistributionConfiguration": _ami_dist(name)}
    got = _error(lambda: ib.create_distribution_configuration(
        name=name, distributions=[entry, dict(entry)]), _undo_dist(ctx))
    want = ("InvalidParameterValueException",
            "The value supplied for parameter 'distributions' is not valid. A region may appear "
            "in a distribution configuration at most once.")
    assert got == want, f"duplicate region raised {got!r}, want {want!r}"
    arn = _dist(ctx, other, name=name)
    got_rt = ib.get_distribution_configuration(distributionConfigurationArn=arn)
    regions = [d["region"] for d in got_rt["distributionConfiguration"]["distributions"]]
    assert regions == [other], f"control stored regions {regions!r}"

#: A minimal valid component document.


def _other_region(ctx) -> str:
    # Region literals: a DISTRIBUTION target must differ from the build region, so a lease that is
    # itself in us-east-2 falls back to us-west-2.
    return "us-east-2" if ctx.region != "us-east-2" else "us-west-2"


def _error(fn, undo=None) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS — after handing the response
    to `undo`, so an accepted create real AWS rejects does not leak."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    if undo is not None:
        undo(resp)
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` codes mean
    the resource is already gone."""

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
    ctx.on_cleanup(_teardown(lambda: ib.delete_distribution_configuration(
        distributionConfigurationArn=arn), "ResourceNotFoundException"))
    return arn


def _undo_dist(ctx):
    ib = ctx.client("imagebuilder")
    return lambda r: ctx.on_cleanup(_teardown(lambda: ib.delete_distribution_configuration(
        distributionConfigurationArn=r["distributionConfigurationArn"]), "ResourceNotFoundException"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
