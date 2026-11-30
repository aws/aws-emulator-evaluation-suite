"""ibp-distribution-configuration-accepts-an-empty-distribution-list."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-distribution-configuration-accepts-an-empty-distribution-list"
GROUP = "distribution-round-trip"
SERVICES = ['imagebuilder']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDistributionConfiguration accepts an empty distributions list, and
    GetDistributionConfiguration reports it back as empty — the per-entry output rule does not
    imply an at-least-one-entry rule.
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibp-")
    arn = ib.create_distribution_configuration(name=name, distributions=[],
                                               tags={"sim2real": CHECK})[
        "distributionConfigurationArn"]
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_distribution_configuration(distributionConfigurationArn=arn),
        "ResourceNotFoundException"))
    got = ib.get_distribution_configuration(
        distributionConfigurationArn=arn)["distributionConfiguration"]
    assert got["name"] == name, f"stored name {got['name']!r}"
    assert got.get("distributions", "ABSENT") == [], (
        f"an empty distributions list came back as {got.get('distributions', 'ABSENT')!r}")


def _teardown(undo, *not_found: str):
    """Teardown wrapper: an already-absent resource is fine, anything else raises."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
