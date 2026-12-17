"""describe-retention-configuration-unknown-name-beside-live-one-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-retention-configuration-unknown-name-beside-live-one-rejected"
GROUP = "retention-configuration"
SERVICES = ["config"]

_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException")


def _call(fn):
    """Run ``fn``, backing off on throttling for at most six attempts."""
    for attempt in range(6):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _THROTTLE_CODES or attempt == 5:
                raise
            time.sleep(1.5 * (2**attempt))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with after throttling backoff; a success fails."""
    try:
        answer = _call(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _keep_prior_retention(ctx, cfg) -> None:
    """Read the Region's retention configuration now and put exactly that state back at the end."""
    prior = _call(cfg.describe_retention_configurations)["RetentionConfigurations"]
    prior_days = prior[0]["RetentionPeriodInDays"] if prior else None

    def restore() -> None:
        if prior_days is not None:
            _call(lambda: cfg.put_retention_configuration(RetentionPeriodInDays=prior_days))
            return
        for rc in _call(cfg.describe_retention_configurations)["RetentionConfigurations"]:
            try:
                _call(
                    lambda n=rc["Name"]: cfg.delete_retention_configuration(
                        RetentionConfigurationName=n
                    )
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchRetentionConfigurationException":
                    raise

    ctx.on_cleanup(restore)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:config-retention",
)
def run(ctx) -> None:
    """A well-formed name other than the live configuration's is refused by name, so the filter
    matches the exact name rather than answering whenever any configuration exists.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeRetentionConfigurations.html
    """
    cfg = ctx.client("config")
    _keep_prior_retention(ctx, cfg)

    made = _call(lambda: cfg.put_retention_configuration(RetentionPeriodInDays=120))
    live = made["RetentionConfiguration"]["Name"]
    other = ctx.unique_name("sim2real-retention-")

    got = _refusal(
        lambda: cfg.describe_retention_configurations(RetentionConfigurationNames=[other])
    )
    expected = f"Cannot find retention configuration with specified name '{other}'."
    assert got == ("NoSuchRetentionConfigurationException", expected), (
        f"naming a configuration that was never created gave {got!r}, expected "
        f"('NoSuchRetentionConfigurationException', {expected!r})"
    )

    named = _call(
        lambda: cfg.describe_retention_configurations(RetentionConfigurationNames=[live])
    )["RetentionConfigurations"]
    assert [(r["Name"], r["RetentionPeriodInDays"]) for r in named] == [(live, 120)], (
        f"the live configuration by its own name read {named!r}, expected {live!r} at 120 days"
    )
    listed = _call(cfg.describe_retention_configurations)["RetentionConfigurations"]
    assert [(r["Name"], r["RetentionPeriodInDays"]) for r in listed if r["Name"] == live] == [
        (live, 120)
    ], f"after the refused read the configuration listed as {listed!r}, expected {live!r} at 120"
    assert all(r["Name"] != other for r in listed), (
        f"the refused name appears in the unfiltered read: {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
