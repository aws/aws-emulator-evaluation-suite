"""describe-retention-configuration-by-name-after-delete-not-found."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-retention-configuration-by-name-after-delete-not-found"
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
    "concern:representation",
    "plane:control",
    "resource:account-singleton:config-retention",
)
def run(ctx) -> None:
    """Once the retention configuration is deleted, naming it in DescribeRetentionConfigurations
    is refused with NoSuchRetentionConfigurationException, and a new Put makes the name readable.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeRetentionConfigurations.html
    """
    cfg = ctx.client("config")
    _keep_prior_retention(ctx, cfg)

    made = _call(lambda: cfg.put_retention_configuration(RetentionPeriodInDays=45))
    name = made["RetentionConfiguration"]["Name"]
    assert name == "default", f"PutRetentionConfiguration named the configuration {name!r}, not 'default'"

    named = _call(
        lambda: cfg.describe_retention_configurations(RetentionConfigurationNames=[name])
    )["RetentionConfigurations"]
    assert [(r["Name"], r["RetentionPeriodInDays"]) for r in named] == [(name, 45)], (
        f"reading the live configuration by name returned {named!r}, expected {name!r} at 45 days"
    )

    _call(lambda: cfg.delete_retention_configuration(RetentionConfigurationName=name))

    expected = f"Cannot find retention configuration with specified name '{name}'."
    deadline = time.monotonic() + 60
    while True:
        try:
            lingering = _call(
                lambda: cfg.describe_retention_configurations(RetentionConfigurationNames=[name])
            )["RetentionConfigurations"]
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted configuration still reads by name: {lingering!r}")
        time.sleep(2)
    assert got == ("NoSuchRetentionConfigurationException", expected), (
        f"reading the deleted configuration by name gave {got!r}, expected "
        f"('NoSuchRetentionConfigurationException', {expected!r})"
    )

    listed = _call(cfg.describe_retention_configurations)["RetentionConfigurations"]
    assert all(r["Name"] != name for r in listed), (
        f"the unfiltered read still lists the deleted configuration: {listed!r}"
    )

    again = _refusal(
        lambda: cfg.delete_retention_configuration(RetentionConfigurationName=name)
    )
    assert again == ("NoSuchRetentionConfigurationException", expected), (
        f"deleting the deleted configuration gave {again!r}, expected "
        f"('NoSuchRetentionConfigurationException', {expected!r})"
    )

    _call(lambda: cfg.put_retention_configuration(RetentionPeriodInDays=46))
    deadline = time.monotonic() + 60
    while True:
        try:
            back = _call(
                lambda: cfg.describe_retention_configurations(RetentionConfigurationNames=[name])
            )["RetentionConfigurations"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchRetentionConfigurationException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"the re-created configuration never read by name: {exc!r}")
            time.sleep(2)
    assert [(r["Name"], r["RetentionPeriodInDays"]) for r in back] == [(name, 46)], (
        f"after a new Put the name read back {back!r}, expected {name!r} at 46 days"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
