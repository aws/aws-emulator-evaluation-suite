"""allowed-images-deprecation-days-out-of-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "allowed-images-deprecation-days-out-of-range-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

# Client-side validation would stop a value under the model minimum before it is sent.
_UNVALIDATED = Config(parameter_validation=False)

_OUT_OF_RANGE = ("The specified value for MaximumDaysSinceDeprecated is not valid. "
                 "MaximumDaysSinceDeprecated must be between 0 and 2147483647.")
_REQUEST_KEYS = ("ImageProviders", "MarketplaceProductCodes", "ImageNames", "DeprecationTimeCondition",
                 "CreationDateCondition", "ImageWatermarks", "ScanResultCondition")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _criteria(ec2) -> list:
    return ec2.get_allowed_images_settings().get("ImageCriteria", [])


def _restore(ec2, prior: list) -> None:
    """Put the Region's image criteria back to ``prior`` if a call replaced them."""
    if _criteria(ec2) == prior:
        return
    ec2.replace_image_criteria_in_allowed_images_settings(
        ImageCriteria=[{k: c[k] for k in _REQUEST_KEYS if k in c} for c in prior]
    )


def _days(value: int) -> list[dict]:
    return [{"DeprecationTimeCondition": {"MaximumDaysSinceDeprecated": value}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:ec2-allowed-images-settings")
def run(ctx) -> None:
    """ReplaceImageCriteriaInAllowedImagesSettings refuses a MaximumDaysSinceDeprecated below 0 or
    above 2147483647, and the Region's Allowed AMIs criteria stay what they were.
    """
    ec2 = ctx.client("ec2", config=_UNVALIDATED)
    prior = _criteria(ec2)
    ctx.on_cleanup(lambda: _restore(ec2, prior))

    # Positive control without changing the setting: DryRun answers before anything is stored.
    code, message = _refusal(
        lambda: ec2.replace_image_criteria_in_allowed_images_settings(ImageCriteria=_days(0), DryRun=True)
    )
    assert (code, message) == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"a DryRun with MaximumDaysSinceDeprecated 0 gave {code!r}: {message!r}"
    )

    code, message = _refusal(lambda: ec2.replace_image_criteria_in_allowed_images_settings(ImageCriteria=_days(-1)))
    assert (code, message) == ("InvalidParameterValue", _OUT_OF_RANGE), f"-1 days gave {code!r}: {message!r}"

    code, message = _refusal(
        lambda: ec2.replace_image_criteria_in_allowed_images_settings(ImageCriteria=_days(2147483648))
    )
    assert (code, message) == ("InvalidParameterValue", "Invalid integer value 2147483648"), (
        f"2147483648 days gave {code!r}: {message!r}"
    )

    after = _criteria(ec2)
    assert after == prior, f"the refused calls replaced the criteria {prior!r} with {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
