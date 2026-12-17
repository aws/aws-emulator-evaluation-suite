"""repository-creation-template-kms-dsse-encryption-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-creation-template-kms-dsse-encryption-rejected"
GROUP = "repository-creation-templates"
SERVICES = ["ecr"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _template_prefixes(ecr, prefixes: list[str]) -> set[str]:
    pages = ecr.get_paginator("describe_repository_creation_templates").paginate(prefixes=prefixes)
    return {t["prefix"] for page in pages for t in page["repositoryCreationTemplates"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A repository creation template takes only AES256 or KMS encryption: KMS_DSSE, an enum value
    of the request shape, is refused with InvalidParameterException and stores nothing.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-creation-templates-create.html
    """
    ecr = ctx.client("ecr")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    kept = ctx.unique_name("sim2real-rctk-")
    refused = ctx.unique_name("sim2real-rctd-")

    ecr.create_repository_creation_template(
        prefix=kept, appliedFor=["PULL_THROUGH_CACHE"],
        encryptionConfiguration={"encryptionType": "KMS"}, resourceTags=tag)
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository_creation_template(prefix=kept),
                             "TemplateNotFoundException"))
    stored = ecr.describe_repository_creation_templates(prefixes=[kept])
    configs = [t["encryptionConfiguration"] for t in stored["repositoryCreationTemplates"]]
    assert configs == [{"encryptionType": "KMS"}], (
        f"the KMS template should read back as encryptionType KMS, got {configs!r}"
    )

    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository_creation_template(prefix=refused),
                             "TemplateNotFoundException"))
    got = _refusal(lambda: ecr.create_repository_creation_template(
        prefix=refused, appliedFor=["PULL_THROUGH_CACHE"],
        encryptionConfiguration={"encryptionType": "KMS_DSSE"}, resourceTags=tag))
    expected = (
        "InvalidParameterException",
        "Invalid parameter at 'encryptionConfiguration' failed to satisfy constraint: "
        "'Invalid encryption configuration: KMS_DSSE encryption is not supported.'",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"
    listed = _template_prefixes(ecr, [kept, refused])
    assert listed == {kept}, f"only the KMS template should exist, templates listed: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
