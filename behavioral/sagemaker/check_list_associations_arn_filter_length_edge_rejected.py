"""list-associations-arn-filter-length-edge-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-associations-arn-filter-length-edge-rejected'
GROUP = 'lineage'
SERVICES = ['sagemaker']

_ARN_MAX = 256


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _padded(prefix: str, length: int) -> str:
    """A context ARN under ``prefix`` that is exactly ``length`` characters long."""
    pad = length - len(prefix)
    assert pad > 0, f"context ARN prefix is already {len(prefix)} characters: {prefix!r}"
    return prefix + "e" * pad


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A SourceArn or DestinationArn filter of 257 characters is refused as too long, while the
    256-character neighbour passes validation and is refused only because no such entity exists.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListAssociations.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-behav-smla-")

    created = sm.create_context(
        ContextName=name,
        ContextType="DatasetVersion",
        Source={"SourceUri": "dataset-revision-1"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_context(ContextName=n), "ResourceNotFound"))
    context_arn = created["ContextArn"]
    assert context_arn.startswith("arn:") and context_arn.endswith(f":context/{name}"), (
        f"CreateContext returned ContextArn {context_arn!r}, not a context ARN ending in the name"
    )

    # Positive control: the filter accepts the ARN of a context that exists and has no edges.
    for member in ("SourceArn", "DestinationArn"):
        listed = sm.list_associations(**{member: context_arn})
        assert listed["AssociationSummaries"] == [], (
            f"{member} filter on a context with no associations listed "
            f"{listed['AssociationSummaries']!r}"
        )

    prefix = context_arn[: -len(name)]
    at_max = _padded(prefix, _ARN_MAX)
    past_max = _padded(prefix, _ARN_MAX + 1)

    for member, field in (("SourceArn", "sourceArn"), ("DestinationArn", "destinationArn")):
        code, message = _refusal(lambda m=member: sm.list_associations(**{m: past_max}))
        assert (
            code == "ValidationException"
            and message.startswith("1 validation error detected: Value 'arn:")
            and message.endswith(
                f"' at '{field}' failed to satisfy constraint: "
                f"Member must have length less than or equal to {_ARN_MAX}"
            )
        ), f"{member} of {len(past_max)} characters was refused with {(code, message)!r}"

        code, message = _refusal(lambda m=member: sm.list_associations(**{m: at_max}))
        assert (
            code == "ResourceNotFound"
            and message.startswith("Resource 'arn:")
            and message.endswith("' does not exist.")
        ), f"{member} of {len(at_max)} characters naming no entity was refused: {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
