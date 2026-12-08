"""list-app-image-configs-name-contains-sorted-by-creation-time."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-app-image-configs-name-contains-sorted-by-creation-time"
GROUP = "listing"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:app-image-config/(.+)$")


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


def _listed(sm, fragment: str, order: str) -> list[dict]:
    """Every AppImageConfig whose name contains ``fragment``, one per page, in the order returned."""
    found: list[dict] = []
    kwargs = {"NameContains": fragment, "SortBy": "CreationTime", "SortOrder": order, "MaxResults": 1}
    for _ in range(20):
        page = sm.list_app_image_configs(**kwargs)
        found.extend(page["AppImageConfigs"])
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token
    raise AssertionError(f"ListAppImageConfigs kept paging after 20 pages; {len(found)} entries so far")


def _deadline(ctx) -> float:
    left = ctx.time_left()
    return time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))


def _poll_names(ctx, sm, fragment: str, order: str, want: list[str]) -> list[dict]:
    """Poll the filtered listing until its names equal ``want`` in order."""
    deadline = _deadline(ctx)
    while True:
        rows = _listed(sm, fragment, order)
        names = [r["AppImageConfigName"] for r in rows]
        if names == want:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"{order} listing names were {names!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAppImageConfigs with NameContains returns exactly the matching configs in creation order
    either way SortOrder points, each with its ARN and kernel specs, and drops one once deleted.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListAppImageConfigs.html
    """
    sm = ctx.client("sagemaker")
    fragment = ctx.unique_name("sim2real-lsaic-")
    # The older config sorts after the newer one by name, so only CreationTime gives the expected order.
    older, newer = f"{fragment}-y", f"{fragment}-x"
    kernels = {older: "python3", newer: "ir"}
    arns: dict[str, str] = {}
    for name in (older, newer):
        resp = sm.create_app_image_config(
            AppImageConfigName=name,
            KernelGatewayImageConfig={
                "KernelSpecs": [{"Name": kernels[name], "DisplayName": f"Kernel {kernels[name]}"}]
            },
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: sm.delete_app_image_config(AppImageConfigName=n), "ResourceNotFound")
        )
        arn = resp["AppImageConfigArn"]
        m = _ARN.match(arn)
        assert m and m.group(1) == name, f"CreateAppImageConfig returned ARN of shape {arn!r} for {name!r}"
        arns[name] = arn
        # The next config is created only once this one reads back, so their creation times differ.
        deadline = _deadline(ctx)
        while sm.describe_app_image_config(AppImageConfigName=name)["AppImageConfigArn"] != arn:
            if time.monotonic() > deadline:
                raise AssertionError(f"DescribeAppImageConfig never returned the ARN created for {name!r}")
            time.sleep(2)

    ascending = _poll_names(ctx, sm, fragment, "Ascending", [older, newer])
    descending = _poll_names(ctx, sm, fragment, "Descending", [newer, older])
    assert ascending[0]["CreationTime"] < ascending[1]["CreationTime"], (
        f"ascending order lists CreationTime {ascending[0]['CreationTime']!r} before {ascending[1]['CreationTime']!r}"
    )
    for row in descending:
        name = row["AppImageConfigName"]
        assert row["AppImageConfigArn"] == arns[name], (
            f"listed ARN for {name!r} differs from the one CreateAppImageConfig returned"
        )
        specs = row.get("KernelGatewayImageConfig", {}).get("KernelSpecs")
        assert specs == [{"Name": kernels[name], "DisplayName": f"Kernel {kernels[name]}"}], (
            f"listed kernel specs for {name!r} were {specs!r}"
        )

    sm.delete_app_image_config(AppImageConfigName=older)
    remaining = _poll_names(ctx, sm, fragment, "Descending", [newer])
    assert remaining[0]["AppImageConfigArn"] == arns[newer], (
        "the surviving config's listed ARN changed after its sibling was deleted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
