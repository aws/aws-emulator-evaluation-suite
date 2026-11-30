"""start-instance-onboarding-job-unsupported-encryption-type-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-instance-onboarding-job-unsupported-encryption-type-rejected"
GROUP = "onboarding"
SERVICES = ["connectcampaigns"]

_ENUM_REFUSAL = (
    "1 validation error detected: Value at 'encryptionConfig.encryptionType' failed to satisfy "
    "constraint: Member must satisfy enum value set: [KMS]"
)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Onboarding a live instance with an encryption type other than KMS is refused as invalid and
    leaves no onboarding record or instance config; the same request naming KMS onboards it.

    Reference: https://docs.aws.amazon.com/connect-outbound/latest/APIReference/API_EncryptionConfig.html
    """
    connect = ctx.client("connect")
    campaigns = ctx.client("connectcampaigns")

    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-ccenc-"),
        InboundCallsEnabled=False,
        OutboundCallsEnabled=True,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _remove_instance(connect, campaigns, iid))
    assert _UUID.match(instance_id), (
        f"CreateInstance should return a lowercase UUID id, got one of length {len(instance_id)}"
    )
    _await_instance_active(ctx, connect, instance_id)

    refused = _refusal(
        lambda: campaigns.start_instance_onboarding_job(
            connectInstanceId=instance_id,
            encryptionConfig={"enabled": False, "encryptionType": "AES256"},
        )
    )
    assert refused == ("ValidationException", _ENUM_REFUSAL), (
        f"an encryptionType of AES256 should be refused as ValidationException, got {refused!r}"
    )

    code, message = _refusal(
        lambda: campaigns.get_instance_onboarding_job_status(connectInstanceId=instance_id)
    )
    assert code == "ResourceNotFoundException", (
        f"the refused request must start no onboarding job, got {code!r}"
    )
    assert message.startswith("Instance onboarding record does not exist") and instance_id in message, (
        "the missing onboarding record should be reported for the instance, got a message of "
        f"length {len(message or '')}"
    )
    code, message = _refusal(lambda: campaigns.get_connect_instance_config(connectInstanceId=instance_id))
    assert code == "ResourceNotFoundException", (
        f"the refused request must leave the instance unconfigured, got {code!r}"
    )
    assert message.startswith("ConnectInstanceConfig not found") and instance_id in message, (
        "the missing instance config should be reported for the instance, got a message of "
        f"length {len(message or '')}"
    )

    answer = campaigns.start_instance_onboarding_job(
        connectInstanceId=instance_id,
        encryptionConfig={"enabled": False, "encryptionType": "KMS"},
    )
    fields = set(answer) - {"ResponseMetadata"}
    assert fields == {"connectInstanceOnboardingJobStatus"}, (
        f"the onboarding answer should hold only the job status, got fields {sorted(fields)}"
    )
    started = answer["connectInstanceOnboardingJobStatus"]
    assert set(started) == {"connectInstanceId", "status"}, (
        f"an accepted onboarding job should report only its instance and status, got {sorted(started)}"
    )
    assert started["connectInstanceId"] == instance_id, (
        f"the onboarding job names another instance: {started!r}"
    )
    assert started["status"] in ("IN_PROGRESS", "SUCCEEDED"), (
        f"an accepted onboarding request reported {started!r}"
    )
    final = _await_onboarding(ctx, campaigns, instance_id)
    assert final == {"connectInstanceId": instance_id, "status": "SUCCEEDED"}, (
        f"the onboarding job should succeed with no failure code, got {final!r}"
    )

    stored = campaigns.get_connect_instance_config(connectInstanceId=instance_id)[
        "connectInstanceConfig"
    ]
    assert stored["connectInstanceId"] == instance_id, f"config names another instance: {stored!r}"
    assert stored["encryptionConfig"]["enabled"] is False, (
        f"the config should record encryption with a customer key as disabled, got {stored!r}"
    )


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _await_instance_active(ctx, connect, instance_id):
    """Poll the new instance until it is ACTIVE; a failed creation or the deadline raises."""
    timeout_s = _budget_s(ctx, 600.0, 240.0)
    deadline = time.monotonic() + timeout_s
    state = None
    while time.monotonic() < deadline:
        state = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if state == "ACTIVE":
            return
        if state == "CREATION_FAILED":
            raise AssertionError("the Connect instance reached CREATION_FAILED")
        time.sleep(2)
    if timeout_s < 600.0:
        raise TimeoutError(
            f"the Connect instance never became ACTIVE (last status {state!r})"
            ": the run budget ended first; not graded"
        )
    raise AssertionError(f"the Connect instance never became ACTIVE (last status {state!r})")


def _await_onboarding(ctx, campaigns, instance_id):
    """Poll the onboarding job until it leaves IN_PROGRESS and return its status object."""
    timeout_s = _budget_s(ctx, 300.0, 180.0)
    deadline = time.monotonic() + timeout_s
    job = None
    while time.monotonic() < deadline:
        job = campaigns.get_instance_onboarding_job_status(connectInstanceId=instance_id)[
            "connectInstanceOnboardingJobStatus"
        ]
        if job["status"] != "IN_PROGRESS":
            return job
        time.sleep(2)
    if timeout_s < 300.0:
        raise TimeoutError(
            f"the onboarding job was still in progress: {job!r}"
            ": the run budget ended first; not graded"
        )
    raise AssertionError(f"the onboarding job was still in progress at the deadline: {job!r}")


def _remove_instance(connect, campaigns, instance_id):
    """Delete the instance's campaigns config, then the instance, and wait until both are gone.

    The config goes first: one that outlives its instance stays in the account's onboarding state.
    """
    deadline = time.monotonic() + 420.0
    delay = 1.0
    for _ in range(10):
        try:
            campaigns.delete_connect_instance_config(connectInstanceId=instance_id)
        except campaigns.exceptions.ResourceNotFoundException:
            break
        except campaigns.exceptions.InvalidStateException:
            if time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        break
    else:
        raise AssertionError("the campaigns config could not be deleted in 10 attempts")
    while True:
        try:
            campaigns.get_connect_instance_config(connectInstanceId=instance_id)
        except campaigns.exceptions.ResourceNotFoundException:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the campaigns config was still readable after its delete")
        time.sleep(2)
    try:
        connect.delete_instance(InstanceId=instance_id)
    except connect.exceptions.ResourceNotFoundException:
        return
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except connect.exceptions.ResourceNotFoundException:
            return
        if time.monotonic() > deadline:
            raise AssertionError("the Connect instance still exists after DeleteInstance")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
