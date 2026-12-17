"""configuration-set-create-options-read-back-member-by-member."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-set-create-options-read-back-member-by-member"
GROUP = "configuration-sets"
SERVICES = ["sesv2"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _read_when_present(ses, name: str, budget_s: float = 30.0) -> dict:
    """GetConfigurationSet once the new set is readable; a short settle follows a create."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return ses.get_configuration_set(ConfigurationSetName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"configuration set {name!r} never became readable") from exc
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every option group CreateConfigurationSet is given is returned by GetConfigurationSet
    with the value sent, and a deleted set then reads as NotFoundException.
    """
    ses = ctx.client("sesv2")
    name = ctx.unique_name("sim2real-cfgset-echo-")
    sent_tags = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "stage", "Value": "qa"},
    ]

    ses.create_configuration_set(
        ConfigurationSetName=name,
        DeliveryOptions={"TlsPolicy": "REQUIRE", "MaxDeliverySeconds": 900},
        ReputationOptions={"ReputationMetricsEnabled": True},
        SendingOptions={"SendingEnabled": False},
        SuppressionOptions={"SuppressedReasons": ["COMPLAINT"]},
        VdmOptions={
            "DashboardOptions": {"EngagementMetrics": "DISABLED"},
            "GuardianOptions": {"OptimizedSharedDelivery": "DISABLED"},
        },
        Tags=sent_tags,
    )
    ctx.on_cleanup(_teardown(
        lambda n=name: ses.delete_configuration_set(ConfigurationSetName=n), "NotFoundException"
    ))

    got = _read_when_present(ses, name)
    assert got.get("ConfigurationSetName") == name, (
        f"ConfigurationSetName read back as {got.get('ConfigurationSetName')!r}, sent {name!r}"
    )
    delivery = got.get("DeliveryOptions", {})
    assert delivery.get("TlsPolicy") == "REQUIRE", f"DeliveryOptions read back as {delivery!r}"
    assert delivery.get("MaxDeliverySeconds") == 900, f"DeliveryOptions read back as {delivery!r}"
    reputation = got.get("ReputationOptions", {})
    assert reputation.get("ReputationMetricsEnabled") is True, (
        f"ReputationOptions read back as {reputation!r}, sent ReputationMetricsEnabled=True"
    )
    sending = got.get("SendingOptions", {})
    assert sending.get("SendingEnabled") is False, (
        f"SendingOptions read back as {sending!r}, sent SendingEnabled=False"
    )
    suppression = got.get("SuppressionOptions", {})
    assert suppression.get("SuppressedReasons") == ["COMPLAINT"], (
        f"SuppressionOptions read back as {suppression!r}, sent SuppressedReasons=['COMPLAINT']"
    )
    vdm = got.get("VdmOptions", {})
    assert vdm.get("DashboardOptions") == {"EngagementMetrics": "DISABLED"}, (
        f"VdmOptions read back as {vdm!r}"
    )
    assert vdm.get("GuardianOptions") == {"OptimizedSharedDelivery": "DISABLED"}, (
        f"VdmOptions read back as {vdm!r}"
    )
    read_tags = sorted(got.get("Tags", []), key=lambda t: t["Key"])
    assert read_tags == sorted(sent_tags, key=lambda t: t["Key"]), (
        f"Tags read back as {read_tags!r}, sent {sent_tags!r}"
    )

    ses.delete_configuration_set(ConfigurationSetName=name)
    gone = _refusal(lambda: ses.get_configuration_set(ConfigurationSetName=name))
    assert gone == ("NotFoundException", f"Configuration set <{name}> does not exist."), (
        f"GetConfigurationSet after the delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
