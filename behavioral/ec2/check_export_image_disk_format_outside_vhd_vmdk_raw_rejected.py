"""export-image-disk-format-outside-vhd-vmdk-raw-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-image-disk-format-outside-vhd-vmdk-raw-rejected"
GROUP = "image-export"
SERVICES = ["ec2"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the export was expected to be refused, but it returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExportImage refuses a disk format other than VHD, VMDK or RAW with InvalidParameter before it
    checks the service role, while each of the three supported formats passes on to the role check.

    Reference: https://docs.aws.amazon.com/vm-import/latest/userguide/limits-image-export.html
    """
    ec2 = ctx.client("ec2")
    # Names the check never creates: nothing is exported and nothing is billed.
    role = ctx.unique_name("sim2real-absent-export-role-")
    bucket = ctx.unique_name("sim2real-absent-export-").lower()
    image = "ami-00000000000000000"
    location = {"S3Bucket": bucket, "S3Prefix": "exports/"}

    def export(fmt: str):
        return lambda: ec2.export_image(ImageId=image, DiskImageFormat=fmt, S3ExportLocation=location,
                                        RoleName=role)

    role_refusal = ("InvalidParameter",
                    f"The service role {role} provided does not exist or does not have sufficient permissions.")
    format_refusal = ("InvalidParameter",
                      "The disk image format provided is invalid. Valid values are [vmdk, vhd, raw].")

    # Legal neighbours: each supported format clears format validation and reaches the role check.
    for fmt in ("VHD", "VMDK", "RAW"):
        got = _refusal(export(fmt))
        assert got == role_refusal, f"DiskImageFormat {fmt!r} answered {got!r}, expected the role refusal"

    for fmt in ("QCOW2", "VHDX"):
        got = _refusal(export(fmt))
        assert got == format_refusal, f"DiskImageFormat {fmt!r} answered {got!r}, expected the format refusal"

    pages = ec2.get_paginator("describe_export_image_tasks").paginate()
    stray = [t["ExportImageTaskId"] for page in pages for t in page["ExportImageTasks"]
             if t.get("S3ExportLocation", {}).get("S3Bucket") == bucket]
    assert stray == [], f"a refused export left {len(stray)} task(s) naming the check's bucket"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
