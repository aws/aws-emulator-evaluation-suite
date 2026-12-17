"""create-repository-creation-template-unknown-applied-for-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-creation-template-unknown-applied-for-value-rejected"
GROUP = "repository-creation-template"
SERVICES = ["ecr"]

_ALL_WORKFLOWS = ["PULL_THROUGH_CACHE", "CREATE_ON_PUSH", "REPLICATION"]


def _refusal(call):
    """(code, message) of the refused ``call``; a success raises, naming what came back."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {out!r}")


def _drop_template(ecr, prefix):
    def undo():
        try:
            ecr.delete_repository_creation_template(prefix=prefix)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateNotFoundException":
                raise

    return undo


def _templates_for(ecr, prefix):
    """Every template DescribeRepositoryCreationTemplates returns for ``prefix``, across pages."""
    found = []
    token = None
    while True:
        kwargs = {"prefixes": [prefix]}
        if token:
            kwargs["nextToken"] = token
        try:
            page = ecr.describe_repository_creation_templates(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "TemplateNotFoundException":
                return found
            raise
        found.extend(page["repositoryCreationTemplates"])
        token = page.get("nextToken")
        if not token:
            return found


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A creation template accepts all three appliedFor workflows together and reads them back,
    while a workflow name outside that set refuses the whole create and leaves no template.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-creation-templates-create.html
    """
    ecr = ctx.client("ecr")
    good_prefix = ctx.unique_name("sim2real-rctaf-ok")
    bad_prefix = ctx.unique_name("sim2real-rctaf-bad")

    ctx.on_cleanup(_drop_template(ecr, good_prefix))
    created = ecr.create_repository_creation_template(
        prefix=good_prefix,
        description="sim2real template applied to every workflow",
        appliedFor=list(_ALL_WORKFLOWS),
        resourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )["repositoryCreationTemplate"]
    assert sorted(created["appliedFor"]) == sorted(_ALL_WORKFLOWS), (
        f"create answered appliedFor {created['appliedFor']!r}, expected {sorted(_ALL_WORKFLOWS)!r}"
    )

    listed = _templates_for(ecr, good_prefix)
    assert [t["prefix"] for t in listed] == [good_prefix], (
        f"describing prefix {good_prefix!r} returned prefixes {[t['prefix'] for t in listed]!r}"
    )
    assert sorted(listed[0]["appliedFor"]) == sorted(_ALL_WORKFLOWS), (
        f"the stored template applies to {listed[0]['appliedFor']!r}, "
        f"expected {sorted(_ALL_WORKFLOWS)!r}"
    )

    ctx.on_cleanup(_drop_template(ecr, bad_prefix))
    got = _refusal(
        lambda: ecr.create_repository_creation_template(
            prefix=bad_prefix,
            appliedFor=["CREATE_ON_PUSH", "CREATE_ON_PULL"],
            resourceTags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    expected_msg = (
        "Invalid parameter at 'appliedFor' failed to satisfy constraint: 'Member must satisfy "
        "constraint: [Member must satisfy enum value set: "
        "[REPLICATION, PULL_THROUGH_CACHE, CREATE_ON_PUSH]]'"
    )
    assert got == ("InvalidParameterException", expected_msg), (
        f"an unknown appliedFor value gave {got!r}, "
        f"expected {('InvalidParameterException', expected_msg)!r}"
    )
    left = _templates_for(ecr, bad_prefix)
    assert left == [], f"the refused create still left a template under {bad_prefix!r}: {left!r}"

    neighbour = ecr.create_repository_creation_template(
        prefix=bad_prefix,
        appliedFor=["CREATE_ON_PUSH"],
        resourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )["repositoryCreationTemplate"]
    assert neighbour["appliedFor"] == ["CREATE_ON_PUSH"], (
        f"the legal neighbour was stored with appliedFor {neighbour['appliedFor']!r}"
    )
    stored = _templates_for(ecr, bad_prefix)
    assert [t["appliedFor"] for t in stored] == [["CREATE_ON_PUSH"]], (
        f"describing {bad_prefix!r} after the legal create returned {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
