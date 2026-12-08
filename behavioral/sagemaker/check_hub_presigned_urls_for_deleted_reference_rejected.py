"""hub-presigned-urls-for-deleted-reference-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hub-presigned-urls-for-deleted-reference-rejected"
GROUP = "hub-content"
SERVICES = ["sagemaker"]

# An ungated public hub model published by AWS.
_SOURCE_MODEL = "autogluon-classification-ensemble"
# A private hub's model reference ARN; the account, Region, hub and name vary by run.
_REF_ARN = re.compile(
    r"arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:hub-content/[A-Za-z0-9-]+/ModelReference/"
    r"[A-Za-z0-9-]+")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, floor_s: float = 120.0):
    """Repeat ``read()`` until ``done`` holds on its answer, within the check's time left."""
    left = ctx.time_left()
    stop = time.monotonic() + (600.0 if left is None else max(floor_s, min(600.0, left - 60.0)))
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{what} never held; the last answer was {answer!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded with {len(result.get('AuthorizedUrlConfigs', []))} "
                         "URL config(s) where a refusal was expected")


def _missing(sm, hub: str, ref: str):
    """None once the reference is gone, else its description."""
    try:
        return sm.describe_hub_content(
            HubName=hub, HubContentType="ModelReference", HubContentName=ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return None
        raise


def _drop_hub(ctx, sm, hub: str) -> None:
    sm.delete_hub(HubName=hub)

    def gone():
        try:
            sm.describe_hub(HubName=hub)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return True
            raise
        return False

    _until(ctx, gone, bool, f"hub {hub} deleted", floor_s=60.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Presigned URLs are refused for a model reference once it is deleted from its hub,
    and are handed out again after a reference of the same name is created.
    """
    sm = ctx.client("sagemaker")
    hub = ctx.unique_name("sim2real-behav-delrefhub-")
    ref = ctx.unique_name("sim2real-behav-delref-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    source = (f"arn:{sm.meta.partition}:sagemaker:{ctx.region}:aws:hub-content/"
              f"SageMakerPublicHub/Model/{_SOURCE_MODEL}")

    def add_reference():
        sm.create_hub_content_reference(
            HubName=hub, SageMakerPublicHubContentArn=source, HubContentName=ref, Tags=tag)
        _until(ctx, lambda: _missing(sm, hub, ref),
               lambda r: r is not None and r["HubContentStatus"] == "Available",
               f"reference {ref} Available")

    def drop_reference():
        sm.delete_hub_content_reference(
            HubName=hub, HubContentType="ModelReference", HubContentName=ref)

    def presign():
        return sm.create_hub_content_presigned_urls(
            HubName=hub, HubContentType="ModelReference", HubContentName=ref)

    sm.create_hub(HubName=hub, HubDescription="Hub whose reference is removed", Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _drop_hub(ctx, sm, hub), "ResourceNotFound"))
    _until(ctx, lambda: sm.describe_hub(HubName=hub), lambda r: r["HubStatus"] == "InService",
           f"hub {hub} InService")

    add_reference()
    ctx.on_cleanup(_teardown(drop_reference, "ResourceNotFound"))
    before = presign()["AuthorizedUrlConfigs"]
    assert before, "the live reference produced no presigned URLs"

    drop_reference()
    _until(ctx, lambda: _missing(sm, hub, ref), lambda r: r is None, f"reference {ref} gone")

    code, message = _refusal(presign)
    masked = _REF_ARN.sub("<model-reference-arn>", message)
    assert (code, masked) == (
        "ValidationException", "Hub content with name <model-reference-arn> does not exist."
    ), f"presigned URLs for the deleted reference were refused with {code!r}, {masked!r}"
    listed = sm.list_hub_contents(HubName=hub, HubContentType="ModelReference")
    names = [c["HubContentName"] for c in listed["HubContentSummaries"]]
    assert ref not in names, f"the deleted reference is still listed in its hub: {names!r}"

    add_reference()
    after = presign()["AuthorizedUrlConfigs"]
    assert sorted(c["LocalPath"] for c in after) == sorted(c["LocalPath"] for c in before), (
        f"the recreated reference listed {len(after)} files, the original {len(before)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
