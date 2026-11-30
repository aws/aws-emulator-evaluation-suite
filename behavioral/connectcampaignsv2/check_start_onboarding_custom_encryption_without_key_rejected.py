"""start-onboarding-custom-encryption-without-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-onboarding-custom-encryption-without-key-rejected"
GROUP = "validation"
SERVICES = ["connectcampaignsv2"]

_ACTIVE_WAIT_S = 600
_ONBOARD_WAIT_S = 180
_TEARDOWN_WAIT_S = 600
_INSTANCE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn):
    """The botocore Error of the refused call ``fn``; a success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _await_active(connect, instance_id):
    deadline = time.monotonic() + _ACTIVE_WAIT_S
    while True:
        state = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if state == "ACTIVE":
            return
        assert state != "CREATION_FAILED", "the Connect instance reached CREATION_FAILED"
        assert time.monotonic() < deadline, f"the Connect instance is still {state!r}"
        time.sleep(2)


def _onboarding_state(campaigns, instance_id):
    deadline = time.monotonic() + _ONBOARD_WAIT_S
    while True:
        job = campaigns.get_instance_onboarding_job_status(connectInstanceId=instance_id)[
            "connectInstanceOnboardingJobStatus"
        ]
        if job["status"] != "IN_PROGRESS" or time.monotonic() >= deadline:
            return job
        time.sleep(2)


def _release_instance(connect, campaigns, instance_id):
    """Offboard the instance from campaigns, then delete it and wait until it is gone."""
    deadline = time.monotonic() + _TEARDOWN_WAIT_S
    try:
        while True:
            try:
                campaigns.delete_connect_instance_config(connectInstanceId=instance_id)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    break
                if code != "InvalidStateException" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)
    finally:
        try:
            connect.delete_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        while True:
            try:
                connect.describe_instance(InstanceId=instance_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    break
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"Connect instance {instance_id} outlived its teardown wait")
            time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Onboarding an instance with custom encryption enabled but no key ARN is refused with
    ValidationException and leaves no onboarding record or instance config, while the same
    instance then onboards with service-owned encryption and reports SUCCEEDED."""
    connect = ctx.client("connect")
    campaigns = ctx.client("connectcampaignsv2")

    # A Connect instance alias holds at most 45 letters, digits and inner hyphens.
    alias = ctx.unique_name("sim2real-ccv2-kms").replace("_", "-")[:45].rstrip("-")
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=False,
        OutboundCallsEnabled=True,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _release_instance(connect, campaigns, iid))
    assert _INSTANCE_ID.fullmatch(instance_id), (
        f"CreateInstance returned an Id of length {len(instance_id)} that is not a UUID"
    )
    _await_active(connect, instance_id)

    err = _refusal(
        lambda: campaigns.start_instance_onboarding_job(
            connectInstanceId=instance_id, encryptionConfig={"enabled": True}
        )
    )
    assert err["Code"] == "ValidationException", f"expected ValidationException, got {err['Code']!r}"
    assert err["Message"] == "Missing required parameter KeyArn.", (
        f"unexpected refusal message {err['Message']!r}"
    )

    missing_job = _refusal(lambda: campaigns.get_instance_onboarding_job_status(connectInstanceId=instance_id))
    assert missing_job["Code"] == "ResourceNotFoundException", (
        f"the refused request must leave no onboarding record; got {missing_job!r}"
    )
    assert missing_job["Message"].startswith("Instance onboarding record does not exist"), (
        f"unexpected message {missing_job['Message']!r}"
    )
    missing_config = _refusal(lambda: campaigns.get_connect_instance_config(connectInstanceId=instance_id))
    assert missing_config["Code"] == "ResourceNotFoundException", (
        f"the refused request must leave no instance config; got {missing_config!r}"
    )
    assert missing_config["Message"].startswith("ConnectInstanceConfig not found"), (
        f"unexpected message {missing_config['Message']!r}"
    )

    campaigns.start_instance_onboarding_job(connectInstanceId=instance_id, encryptionConfig={"enabled": False})
    job = _onboarding_state(campaigns, instance_id)
    assert job["status"] == "SUCCEEDED", f"service-owned encryption onboarding ended as {job!r}"
    assert job["connectInstanceId"] == instance_id, f"job names instance {job['connectInstanceId']!r}"

    stored = campaigns.get_connect_instance_config(connectInstanceId=instance_id)["connectInstanceConfig"]
    assert stored["connectInstanceId"] == instance_id, f"config names instance {stored['connectInstanceId']!r}"
    assert stored["encryptionConfig"]["enabled"] is False, (
        f"stored encryptionConfig is {stored['encryptionConfig']!r}, expected custom encryption off"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
