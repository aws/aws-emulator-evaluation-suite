"""update-app-image-config-disallowed-uid-gid-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-app-image-config-disallowed-uid-gid-rejected"
GROUP = "validation"
SERVICES = ["sagemaker"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _kernel_config(uid: int, gid: int) -> dict:
    return {
        "KernelSpecs": [{"Name": "python3", "DisplayName": "Python 3"}],
        "FileSystemConfig": {"MountPath": "/home/sagemaker-user", "DefaultUid": uid, "DefaultGid": gid},
    }


def _poll_fs(ctx, sm, name: str, want: dict) -> None:
    """Poll DescribeAppImageConfig until its FileSystemConfig equals ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    while True:
        got = sm.describe_app_image_config(AppImageConfigName=name)["KernelGatewayImageConfig"]
        if got.get("FileSystemConfig") == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"FileSystemConfig read back as {got.get('FileSystemConfig')!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAppImageConfig refuses a DefaultUid/DefaultGid pair other than 1000/100 or 0/0 and keeps
    the stored file system settings, while the same update with the 0/0 pair succeeds.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_FileSystemConfig.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-uidaic-")
    initial = _kernel_config(1000, 100)
    sm.create_app_image_config(
        AppImageConfigName=name, KernelGatewayImageConfig=initial, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_app_image_config(AppImageConfigName=name), "ResourceNotFound"))
    _poll_fs(ctx, sm, name, initial["FileSystemConfig"])

    uid, gid = 2001, 2002
    got = _refusal(
        lambda: sm.update_app_image_config(AppImageConfigName=name, KernelGatewayImageConfig=_kernel_config(uid, gid))
    )
    assert got == (
        "ValidationException",
        f"DefaultUid and DefaultGid have disallowed values [{uid}, {gid}], allowed values are [1000,100], and [0,0].",
    ), f"UID/GID {uid}/{gid} were refused with {got!r}"
    _poll_fs(ctx, sm, name, initial["FileSystemConfig"])

    allowed = _kernel_config(0, 0)
    sm.update_app_image_config(AppImageConfigName=name, KernelGatewayImageConfig=allowed)
    _poll_fs(ctx, sm, name, allowed["FileSystemConfig"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
