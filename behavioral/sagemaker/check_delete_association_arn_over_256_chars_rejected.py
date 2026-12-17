"""delete-association-arn-over-256-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-association-arn-over-256-chars-rejected"
GROUP = "constraint-edges"
SERVICES = ["sagemaker"]

_ARN_MAX = 256


def _entity_arn(ctx, kind: str, stem: str, total: int) -> str:
    """A lineage entity ARN of ``kind`` in the caller's account and Region, exactly ``total`` long."""
    head = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:{kind}/{stem}-"
    filler = total - len(head)
    assert filler > 0, f"ARN head is already {len(head)} characters, past {total}"
    arn = head + "y" * filler
    assert len(arn) == total, f"built an ARN of {len(arn)} characters, wanted {total}"
    return arn


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


_VALUE_HEAD = "1 validation error detected: Value '"


_SOURCE_TAIL = (
    "' at 'sourceArn' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_ARN_MAX}"
)
_DESTINATION_TAIL = (
    "' at 'destinationArn' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_ARN_MAX}"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAssociation refuses a SourceArn, and separately a DestinationArn, of 257 characters as
    a validation error, while two well-formed ARNs of exactly 256 characters pass validation and
    the call succeeds, echoing both ARNs, though no such association exists.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_DeleteAssociation.html
    """
    sm = ctx.client("sagemaker")
    src_stem = ctx.unique_name("sim2real-behav-sm-src-")
    dst_stem = ctx.unique_name("sim2real-behav-sm-dst-")
    src_max = _entity_arn(ctx, "artifact", src_stem, _ARN_MAX)
    dst_max = _entity_arn(ctx, "context", dst_stem, _ARN_MAX)
    src_over = _entity_arn(ctx, "artifact", src_stem, _ARN_MAX + 1)
    dst_over = _entity_arn(ctx, "context", dst_stem, _ARN_MAX + 1)

    code, message = _refusal(
        lambda: sm.delete_association(SourceArn=src_over, DestinationArn=dst_max)
    )
    assert code == "ValidationException", (
        f"a {_ARN_MAX + 1}-character SourceArn gave code {code!r}, expected ValidationException"
    )
    assert message.startswith(_VALUE_HEAD) and message.endswith(_SOURCE_TAIL), (
        f"a {_ARN_MAX + 1}-character SourceArn gave message {message!r}, "
        "expected the length-constraint template on 'sourceArn'"
    )

    code, message = _refusal(
        lambda: sm.delete_association(SourceArn=src_max, DestinationArn=dst_over)
    )
    assert code == "ValidationException", (
        f"a {_ARN_MAX + 1}-character DestinationArn gave code {code!r}, "
        "expected ValidationException"
    )
    assert message.startswith(_VALUE_HEAD) and message.endswith(_DESTINATION_TAIL), (
        f"a {_ARN_MAX + 1}-character DestinationArn gave message {message!r}, "
        "expected the length-constraint template on 'destinationArn'"
    )

    # An association that was never added is still answered with success.
    out = sm.delete_association(SourceArn=src_max, DestinationArn=dst_max)
    echoed = (out.get("SourceArn"), out.get("DestinationArn"))
    assert echoed == (src_max, dst_max), (
        f"two {_ARN_MAX}-character ARNs echoed {echoed!r}, expected the ARNs that were sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
