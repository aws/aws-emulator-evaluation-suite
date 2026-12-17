"""describe-algorithm-name-length-edge."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-algorithm-name-length-edge'
GROUP = 'validation'
SERVICES = ['sagemaker']

_MAX_LEN = 170
_ARN_RULE = r"^arn:aws[a-z\-]*:sagemaker:[a-z0-9\-]{9,16}:[0-9]{12}:algorithm/[\S]{1,2048}$"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AlgorithmName one past 170 characters fails the length rule; at exactly 170 the value
    clears it and is judged by the ARN rule, and a well-formed ARN reaches the lookup.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_DescribeAlgorithm.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-behav-algo-")
    head = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:"
    # The pattern lets the resource-type segment run long, so it pads the value to the edge.
    pad = _MAX_LEN - len(head) - len("/") - len(name)
    assert pad > 0, f"a {len(name)}-character name leaves no room under {_MAX_LEN}: {pad!r}"
    at_max = f"{head}{'a' * pad}/{name}"
    past_max = f"{head}{'a' * (pad + 1)}/{name}"
    assert (len(at_max), len(past_max)) == (_MAX_LEN, _MAX_LEN + 1), (len(at_max), len(past_max))

    code, msg = _refusal(lambda: sm.describe_algorithm(AlgorithmName=past_max))
    assert code == "ValidationException", f"a {len(past_max)}-character name gave {code!r}"
    assert msg.startswith("1 validation error detected: Value '") and msg.endswith(
        "' at 'algorithmName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_LEN}"
    ), f"the length refusal read {msg!r}"

    code, msg = _refusal(lambda: sm.describe_algorithm(AlgorithmName=at_max))
    assert code == "ValidationException", f"a {len(at_max)}-character name gave {code!r}"
    assert msg.startswith("1 validation error detected: Value '") and msg.endswith(
        "' at 'algorithmArn' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_ARN_RULE}"
    ), f"at the maximum length the value was refused with {msg!r}, not by the ARN rule"

    well_formed = f"{head}algorithm/{name}"
    code, msg = _refusal(lambda: sm.describe_algorithm(AlgorithmName=well_formed))
    assert code == "ValidationException", f"the ARN of an algorithm never created gave {code!r}"
    assert msg.startswith("Algorithm arn:aws") and msg.endswith(" does not exist."), (
        f"the lookup answered {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
