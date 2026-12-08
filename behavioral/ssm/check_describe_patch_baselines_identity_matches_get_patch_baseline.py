"""describe-patch-baselines-identity-matches-get-patch-baseline."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-patch-baselines-identity-matches-get-patch-baseline"
GROUP = "relation"
SERVICES = ["ssm"]

_SYSTEMS = ("AMAZON_LINUX_2023", "REDHAT_ENTERPRISE_LINUX")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 30.0))


def _identities(ssm, filters: list) -> dict:
    """Every DescribePatchBaselines identity the filters select, keyed by BaselineId."""
    found: dict = {}
    kwargs = {"Filters": filters, "MaxResults": 100}
    while True:
        page = ssm.describe_patch_baselines(**kwargs)
        for ident in page["BaselineIdentities"]:
            found[ident["BaselineId"]] = ident
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


def _poll_identities(ctx, ssm, filters: list, want_ids: set) -> dict:
    """Poll the filtered listing until exactly ``want_ids`` are listed."""
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        found = _identities(ssm, filters)
        if set(found) == want_ids:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"DescribePatchBaselines {filters!r} listed {len(found)} baseline(s), "
                f"expected the {len(want_ids)} created here; matched {len(set(found) & want_ids)}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each DescribePatchBaselines identity carries the id, name, description and operating system
    GetPatchBaseline reports for that baseline, and the OPERATING_SYSTEM filter selects by it.
    """
    ssm = ctx.client("ssm")
    prefix = ctx.unique_name("sim2real-pbrel-")

    created: dict = {}
    for system in _SYSTEMS:
        name = f"{prefix}-{system.lower().replace('_', '-')}"
        baseline_id = ssm.create_patch_baseline(
            Name=name,
            OperatingSystem=system,
            Description=f"approval rule for {system}",
            ApprovalRules={
                "PatchRules": [
                    {
                        "PatchFilterGroup": {
                            "PatchFilters": [{"Key": "CLASSIFICATION", "Values": ["Security"]}]
                        },
                        "ApproveAfterDays": 7,
                    }
                ]
            },
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["BaselineId"]
        ctx.on_cleanup(
            _teardown(lambda b=baseline_id: ssm.delete_patch_baseline(BaselineId=b),
                      "DoesNotExistException")
        )
        assert baseline_id.startswith("pb-") and len(baseline_id) == 20, (
            f"CreatePatchBaseline returned an id of unexpected shape (length {len(baseline_id)})"
        )
        created[baseline_id] = (name, system)

    by_prefix = [{"Key": "NAME_PREFIX", "Values": [prefix]}]
    listed = _poll_identities(ctx, ssm, by_prefix, set(created))

    for baseline_id, (name, system) in created.items():
        got = ssm.get_patch_baseline(BaselineId=baseline_id)
        ident = listed[baseline_id]
        view = {
            "BaselineId": ident["BaselineId"],
            "BaselineName": ident["BaselineName"],
            "OperatingSystem": ident["OperatingSystem"],
            "BaselineDescription": ident["BaselineDescription"],
            "DefaultBaseline": ident["DefaultBaseline"],
        }
        expected = {
            "BaselineId": got["BaselineId"],
            "BaselineName": got["Name"],
            "OperatingSystem": got["OperatingSystem"],
            "BaselineDescription": got["Description"],
            "DefaultBaseline": False,
        }
        assert view == expected, f"listed identity {view!r} disagrees with GetPatchBaseline {expected!r}"
        assert (got["Name"], got["OperatingSystem"]) == (name, system), (
            f"GetPatchBaseline reports {(got['Name'], got['OperatingSystem'])!r}, "
            f"expected {(name, system)!r}"
        )

    rhel_id = next(b for b, (_, s) in created.items() if s == "REDHAT_ENTERPRISE_LINUX")
    by_system = by_prefix + [{"Key": "OPERATING_SYSTEM", "Values": ["REDHAT_ENTERPRISE_LINUX"]}]
    narrowed = _poll_identities(ctx, ssm, by_system, {rhel_id})
    assert narrowed[rhel_id]["OperatingSystem"] == "REDHAT_ENTERPRISE_LINUX", (
        f"the OPERATING_SYSTEM filter listed {narrowed[rhel_id]['OperatingSystem']!r}"
    )

    ssm.delete_patch_baseline(BaselineId=rhel_id)
    remaining = set(created) - {rhel_id}
    after = _poll_identities(ctx, ssm, by_prefix, remaining)
    assert rhel_id not in after, "a deleted patch baseline is still listed"
    try:
        ssm.get_patch_baseline(BaselineId=rhel_id)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError("GetPatchBaseline still returned a deleted baseline")
    assert got == ("DoesNotExistException", "Patch Baseline to be retrieved does not exist."), (
        f"GetPatchBaseline on a deleted id gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
