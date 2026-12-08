"""resource-config-history-unordered-time-window-rejected."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-config-history-unordered-time-window-rejected"
GROUP = "validation"
SERVICES = ["config"]

_TYPE = "AWS::S3::Bucket"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` is refused with; an accepted call raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A history window whose earlier bound is after its later bound is refused as
    InvalidTimeRangeException with no message, ahead of the resource lookup an ordered window reaches.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_GetResourceConfigHistory.html
    """
    cfg = ctx.client("config")
    never_discovered = ctx.unique_name("sim2real-behav-cfg-bucket-")
    later = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=1)
    earlier = later - timedelta(days=2)

    def history(start, end):
        return cfg.get_resource_config_history(
            resourceType=_TYPE, resourceId=never_discovered, earlierTime=start, laterTime=end
        )

    reversed_window = _refusal(lambda: history(later, earlier))
    assert reversed_window == ("InvalidTimeRangeException", ""), (
        f"a window whose earlier bound follows its later bound answered {reversed_window!r}"
    )

    control = _refusal(lambda: history(earlier, later))
    expected = (
        "ResourceNotDiscoveredException",
        f"Resource {never_discovered} of resourceType:{_TYPE} is unknown or has not been discovered",
    )
    assert control == expected, f"the same request with an ordered window answered {control!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
