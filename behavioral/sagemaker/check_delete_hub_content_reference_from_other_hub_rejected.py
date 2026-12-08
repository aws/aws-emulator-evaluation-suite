"""delete-hub-content-reference-from-other-hub-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-hub-content-reference-from-other-hub-rejected"
GROUP = "hub-isolation"
SERVICES = ["sagemaker"]

_MODEL = "xgboost-classification-model"
_HUB_WAIT_S = 120


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _gone_ok(undo, *codes: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _hub_in_service(ctx, sm, hub: str) -> None:
    limit = min(_HUB_WAIT_S, max(10.0, (ctx.time_left() or _HUB_WAIT_S) - 30))
    stop_at = time.monotonic() + limit
    status = None
    while True:
        status = sm.describe_hub(HubName=hub)["HubStatus"]
        if status == "InService":
            return
        assert status not in ("CreateFailed", "UpdateFailed"), f"hub {hub!r} reached {status!r}"
        if time.monotonic() > stop_at:
            raise AssertionError(f"hub {hub!r} still {status!r} after {limit:.0f}s")
        time.sleep(2)


def _make_hub(ctx, sm, prefix: str) -> str:
    hub = ctx.unique_name(prefix)
    sm.create_hub(
        HubName=hub,
        HubDescription="Hub used to compare model reference scope",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda h=hub: sm.delete_hub(HubName=h), "ResourceNotFound"))
    _hub_in_service(ctx, sm, hub)
    return hub


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A model reference belongs to the hub it was added to: deleting it through another hub's
    name is refused as not found and leaves it in place, and its own hub then deletes it.
    """
    sm = ctx.client("sagemaker")
    public_arn = f"arn:aws:sagemaker:{ctx.region}:aws:hub-content/SageMakerPublicHub/Model/{_MODEL}"

    owner = _make_hub(ctx, sm, "sim2real-behav-hubown-")
    other = _make_hub(ctx, sm, "sim2real-behav-hubalt-")

    made = sm.create_hub_content_reference(
        HubName=owner, SageMakerPublicHubContentArn=public_arn, MinVersion="2.0.0"
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: sm.delete_hub_content_reference(
                HubName=owner, HubContentType="ModelReference", HubContentName=_MODEL
            ),
            "ResourceNotFound",
        )
    )
    expected_arn = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:hub-content/{owner}/ModelReference/{_MODEL}"
    assert made["HubContentArn"] == expected_arn, (
        f"reference ARN {made['HubContentArn']!r} is not the owner hub's ModelReference form"
    )

    code, message = _refusal(
        lambda: sm.delete_hub_content_reference(
            HubName=other, HubContentType="ModelReference", HubContentName=_MODEL
        )
    )
    assert code == "ResourceNotFound", f"delete through the other hub gave {code!r}: {message!r}"
    assert message == f"Hub content with name {_MODEL} does not exist.", (
        f"delete through the other hub gave message {message!r}"
    )

    still = sm.describe_hub_content(
        HubName=owner, HubContentType="ModelReference", HubContentName=_MODEL
    )
    assert still["HubName"] == owner and still["ReferenceMinVersion"] == "2.0.0", (
        f"owner hub's reference after the refused delete: hub={still.get('HubName')!r}, "
        f"min version={still.get('ReferenceMinVersion')!r}"
    )
    listed = sm.list_hub_contents(HubName=other, HubContentType="ModelReference")
    assert listed["HubContentSummaries"] == [], (
        f"the other hub lists references it never received: {listed['HubContentSummaries']!r}"
    )

    sm.delete_hub_content_reference(
        HubName=owner, HubContentType="ModelReference", HubContentName=_MODEL
    )
    code, message = _refusal(
        lambda: sm.describe_hub_content(
            HubName=owner, HubContentType="ModelReference", HubContentName=_MODEL
        )
    )
    assert code == "ResourceNotFound", f"describe after the owner's delete gave {code!r}: {message!r}"
    assert message == f"Hub content with name {_MODEL} does not exist.", (
        f"describe after the owner's delete gave message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
