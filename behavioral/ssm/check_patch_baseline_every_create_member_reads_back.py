"""patch-baseline-every-create-member-reads-back."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-baseline-every-create-member-reads-back"
GROUP = "representation"
SERVICES = ["ssm"]

_ID_SHAPE = re.compile(r"pb-[0-9a-f]{17}")

_REPO_CONFIG = (
    "[main]\n"
    "name=internal-mirror\n"
    "baseurl=https://repo.example.com/rhel8/\n"
    "enabled=1"
)

_LINUX = {
    "OperatingSystem": "REDHAT_ENTERPRISE_LINUX",
    "Description": "rhel baseline with a private mirror and a blocked package",
    "GlobalFilters": {
        "PatchFilters": [{"Key": "PRODUCT", "Values": ["RedhatEnterpriseLinux8.6"]}]
    },
    "ApprovalRules": {
        "PatchRules": [
            {
                "PatchFilterGroup": {
                    "PatchFilters": [
                        {"Key": "CLASSIFICATION", "Values": ["Security", "Bugfix"]},
                        {"Key": "SEVERITY", "Values": ["Critical"]},
                    ]
                },
                "ComplianceLevel": "HIGH",
                "ApproveUntilDate": "2026-01-15",
                "EnableNonSecurity": True,
            }
        ]
    },
    "ApprovedPatches": ["kernel-4.18.0-372.9.1.el8.x86_64", "openssl"],
    "ApprovedPatchesComplianceLevel": "MEDIUM",
    "ApprovedPatchesEnableNonSecurity": True,
    "RejectedPatches": ["telnet*"],
    "RejectedPatchesAction": "BLOCK",
    "Sources": [
        {
            "Name": "internal-mirror",
            "Products": ["RedhatEnterpriseLinux8.6"],
            "Configuration": _REPO_CONFIG,
        }
    ],
}

_WINDOWS = {
    "OperatingSystem": "WINDOWS",
    "Description": "windows baseline that reports unapproved security updates",
    "GlobalFilters": {"PatchFilters": [{"Key": "PRODUCT", "Values": ["WindowsServer2022"]}]},
    "ApprovalRules": {
        "PatchRules": [
            {
                "PatchFilterGroup": {
                    "PatchFilters": [
                        {"Key": "CLASSIFICATION", "Values": ["SecurityUpdates"]},
                        {"Key": "MSRC_SEVERITY", "Values": ["Critical", "Important"]},
                    ]
                },
                "ComplianceLevel": "CRITICAL",
                "ApproveAfterDays": 3,
                "EnableNonSecurity": False,
            }
        ]
    },
    "ApprovedPatches": ["KB5005573"],
    "ApprovedPatchesComplianceLevel": "LOW",
    "RejectedPatches": ["KB5004442"],
    "RejectedPatchesAction": "ALLOW_AS_DEPENDENCY",
    "AvailableSecurityUpdatesComplianceStatus": "NON_COMPLIANT",
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create(ctx, ssm, spec: dict) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-pbmembers-")
    baseline_id = ssm.create_patch_baseline(
        Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **spec
    )["BaselineId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_patch_baseline(BaselineId=baseline_id), "DoesNotExistException")
    )
    assert _ID_SHAPE.fullmatch(baseline_id), f"CreatePatchBaseline returned BaselineId {baseline_id!r}"
    return name, baseline_id


def _identity(ssm, name: str, budget_s: float = 60.0) -> list:
    """The listing rows named ``name``, polled until one appears (the list may lag the create)."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = ssm.get_paginator("describe_patch_baselines").paginate(
            Filters=[{"Key": "NAME_PREFIX", "Values": [name]}]
        )
        rows = [b for page in pages for b in page["BaselineIdentities"] if b["BaselineName"] == name]
        if rows or time.monotonic() > deadline:
            return rows
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetPatchBaseline returns every member CreatePatchBaseline set, each with the value given,
    for a Linux baseline with sources and a blocked list and a Windows one with a compliance status.
    """
    ssm = ctx.client("ssm")

    for spec in (_LINUX, _WINDOWS):
        name, baseline_id = _create(ctx, ssm, spec)
        got = ssm.get_patch_baseline(BaselineId=baseline_id)
        assert got["BaselineId"] == baseline_id, (
            f"GetPatchBaseline answered for {got['BaselineId']!r}, not the created baseline"
        )
        assert got["Name"] == name, f"Name read back as {got['Name']!r}, expected {name!r}"
        for member, value in spec.items():
            assert member in got, (
                f"{spec['OperatingSystem']} baseline: {member} was set but GetPatchBaseline "
                f"omits it; members returned {sorted(got)!r}"
            )
            assert got[member] == value, (
                f"{spec['OperatingSystem']} baseline: {member} read back as {got[member]!r}, "
                f"expected {value!r}"
            )
        assert got["PatchGroups"] == [], (
            f"an unregistered baseline lists patch groups {got['PatchGroups']!r}"
        )

        listed = _identity(ssm, name)
        assert listed == [
            {
                "BaselineId": baseline_id,
                "BaselineName": name,
                "OperatingSystem": spec["OperatingSystem"],
                "BaselineDescription": spec["Description"],
                "DefaultBaseline": False,
            }
        ], f"DescribePatchBaselines lists the {spec['OperatingSystem']} baseline as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
