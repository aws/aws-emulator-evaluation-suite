"""create-tags-unissued-launch-template-id-rejects-whole-batch."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-unissued-launch-template-id-rejects-whole-batch"
GROUP = "tagging"
SERVICES = ["ec2"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _tag_map(ec2, resource_id: str) -> dict:
    """Every tag DescribeTags reports for ``resource_id``, paged to the end."""
    out: dict = {}
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [resource_id]}]
    )
    for page in pages:
        for t in page["Tags"]:
            out[t["Key"]] = t["Value"]
    return out


def _until(read, done, what: str, budget_s: float = 90.0):
    """Read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTags naming a well-formed launch template id that was never issued fails with the
    type's own InvalidLaunchTemplateId.NotFound, and the live id in the same request stays untagged.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ltnotfoundtag-")

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id {template_id!r}"
    _until(lambda: _tag_map(ec2, template_id), lambda m: m.get("sim2real") == CHECK,
           "the creation tag appearing in DescribeTags")

    digits = template_id.split("-", 1)[1]
    unissued = "lt-" + "".join("0123456789abcdef"[15 - int(d, 16)] for d in digits)
    pair_tag = [{"Key": "pair", "Value": "one"}]
    code, message = _refusal(
        lambda: ec2.create_tags(Resources=[template_id, unissued], Tags=pair_tag)
    )
    assert (code, message) == (
        "InvalidLaunchTemplateId.NotFound",
        f"The launch-template ID '{unissued}' does not exist",
    ), (
        f"tagging an unissued launch template id answered {(code, message)!r}"
    )

    untouched = _tag_map(ec2, template_id)
    assert "pair" not in untouched, (
        f"the full id in the refused request was tagged anyway: {untouched!r}"
    )

    # Once a later accepted write is visible, the refused tag must still be absent.
    ec2.create_tags(Resources=[template_id], Tags=[{"Key": "settle", "Value": "one"}])
    settled = _until(lambda: _tag_map(ec2, template_id), lambda m: "settle" in m,
                     "a later accepted tag appearing in DescribeTags")
    assert "pair" not in settled, (
        f"the full id in the refused request carries its tag after a later write: {settled!r}"
    )

    ec2.create_tags(Resources=[template_id], Tags=pair_tag)
    tagged = _until(lambda: _tag_map(ec2, template_id), lambda m: "pair" in m,
                    "the full id taking the tag")
    assert tagged == {"sim2real": CHECK, "settle": "one", "pair": "one"}, (
        f"tags on the launch template after the accepted request: {tagged!r}"
    )
    listed = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"]
    seen = {t["Key"]: t["Value"] for t in listed[0].get("Tags", [])}
    assert seen.get("pair") == "one", (
        f"DescribeLaunchTemplates reports tags {seen!r} after the accepted request"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
