"""send-command-with-a-missing-output-bucket-and-no-matched-node-is-accepted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-with-a-missing-output-bucket-and-no-matched-node-is-accepted"
GROUP = "run-command-output"
SERVICES = ["s3", "ssm"]

_SETTLED = {"Success", "Cancelled", "Failed", "TimedOut"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(ssm, ctx, command_id: str) -> dict:
    """ListCommands' entry for the command once its status has settled."""
    deadline = time.monotonic() + min(120.0, (ctx.time_left() or 900.0) - 30)
    while True:
        listed = ssm.list_commands(CommandId=command_id)["Commands"]
        if listed and listed[0]["Status"] in _SETTLED:
            return listed[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"command listed as {listed!r} at the deadline")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SendCommand to a tag that matches no node accepts an output bucket that does not exist and
    keeps its name, ending Success with no targets just like the same command naming an own bucket.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_SendCommand.html
    """
    ssm = ctx.client("ssm")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rcout-").lower()[:55]
    placement = ({} if ctx.region == "us-east-1"
                 else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    missing = f"{bucket}-gone"
    s3.head_bucket(Bucket=bucket)
    try:
        s3.head_bucket(Bucket=missing)
        absent = ("200", "")
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    assert absent == ("404", "Not Found"), (
        f"HeadBucket on the never-created output bucket answered {absent!r}, expected ('404', 'Not Found')"
    )

    targets = [{"Key": "tag:sim2real-rc-nomatch", "Values": [ctx.unique_name("none-")]}]
    sent = {}
    for label, name in (("own", bucket), ("missing", missing)):
        command = ssm.send_command(
            DocumentName="AWS-RunShellScript", Targets=targets,
            Parameters={"commands": ["echo output"]},
            OutputS3BucketName=name, OutputS3KeyPrefix="runs", Comment=f"{CHECK[:80]}-{label}",
        )["Command"]
        sent[label] = command["CommandId"]
        assert command["OutputS3BucketName"] == name, (
            f"the {label} command echoed bucket {command['OutputS3BucketName']!r}, expected {name!r}"
        )

    seen = {label: _settled(ssm, ctx, cid) for label, cid in sent.items()}
    shape = {label: (c["Status"], c["TargetCount"], c["ErrorCount"], c["OutputS3BucketName"])
             for label, c in seen.items()}
    assert shape == {"own": ("Success", 0, 0, bucket), "missing": ("Success", 0, 0, missing)}, (
        f"ListCommands reported (status, targets, errors, bucket) {shape!r}, expected both Success "
        "with no targets and each keeping the bucket it was sent with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
