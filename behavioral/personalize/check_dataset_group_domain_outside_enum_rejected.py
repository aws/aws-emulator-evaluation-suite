"""dataset-group-domain-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-group-domain-outside-enum-rejected"
GROUP = "dataset-groups"
SERVICES = ["personalize"]

_SIM_TAG = [{"tagKey": "sim2real", "tagValue": CHECK}]


def _refused(call) -> tuple[str, str, int]:
    """``(code, message, http status)`` of the refusal ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as err:
        return (
            err.response["Error"]["Code"],
            err.response["Error"]["Message"],
            err.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _wait_status(ctx, read, wanted: str, what: str) -> dict:
    """Re-read ``read()`` until its ``status`` is ``wanted``; CREATE FAILED stops the wait."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(300.0, left - 60.0))
    pause = 1.0
    while True:
        item = read()
        if item["status"] == wanted:
            return item
        if item["status"] == "CREATE FAILED":
            raise AssertionError(f"{what} reached CREATE FAILED: {item.get('failureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached {wanted}; last status {item['status']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _drop_group(pz, arn: str, wait_s: float = 45.0) -> None:
    """Delete the dataset group and wait until a describe no longer finds it."""
    try:
        pz.delete_dataset_group(datasetGroupArn=arn)
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        try:
            pz.describe_dataset_group(datasetGroupArn=arn)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"dataset group {arn!r} still described {wait_s:.0f} s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDatasetGroup refuses a domain outside ECOMMERCE and VIDEO_ON_DEMAND with
    ValidationException and creates nothing, while the same name with ECOMMERCE is accepted.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateDatasetGroup.html
    """
    pz = ctx.client("personalize")
    name = ctx.unique_name("sim2real-dgdom-")
    arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:dataset-group/{name}"
    # Registered before the refused call, so an accepted request does not leave a group behind.
    ctx.on_cleanup(lambda a=arn: _drop_group(pz, a))

    code, message, status = _refused(
        lambda: pz.create_dataset_group(name=name, domain="RETAIL", tags=_SIM_TAG)
    )
    assert (code, status) == ("ValidationException", 400), (
        f"a RETAIL domain was refused with {code!r} (HTTP {status}), "
        "expected ValidationException (HTTP 400)"
    )
    expected = (
        "1 validation error detected: Value at 'domain' failed to satisfy constraint: "
        "Member must satisfy enum value set: [ECOMMERCE, VIDEO_ON_DEMAND]"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    absent_code, _, _ = _refused(lambda: pz.describe_dataset_group(datasetGroupArn=arn))
    assert absent_code == "ResourceNotFoundException", (
        f"after the refused create, describing the group answered {absent_code!r}"
    )

    created = pz.create_dataset_group(name=name, domain="ECOMMERCE", tags=_SIM_TAG)
    assert created["datasetGroupArn"] == arn, (
        f"the accepted create returned ARN {created['datasetGroupArn']!r}, not {arn!r}"
    )
    assert created.get("domain") == "ECOMMERCE", f"create echoed domain {created.get('domain')!r}"

    group = _wait_status(
        ctx,
        lambda: pz.describe_dataset_group(datasetGroupArn=arn)["datasetGroup"],
        "ACTIVE",
        "the ECOMMERCE dataset group",
    )
    assert (group["name"], group.get("domain")) == (name, "ECOMMERCE"), (
        f"describe returned name/domain {(group['name'], group.get('domain'))!r}"
    )

    # A domain dataset group can take longer to delete than a teardown is allowed to wait.
    left = ctx.time_left()
    cap = 150.0 if left is None else max(20.0, min(150.0, left - 70.0))
    _drop_group(pz, arn, wait_s=cap)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
