"""tag-resources-for-an-uncreated-experiment-rejected-beside-a-tagged-one."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-for-an-uncreated-experiment-rejected-beside-a-tagged-one"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "sagemaker"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until(ctx, read, ok, what: str):
    """Poll ``read()`` until ``ok`` holds; raise naming the last read when the wait runs out."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not settle in {budget:.0f}s; last read {got!r}")
        time.sleep(2.0)


def _tags_of(sm, arn: str) -> dict:
    held = {}
    for page in sm.get_paginator("list_tags").paginate(ResourceArn=arn):
        held.update({t["Key"]: t["Value"] for t in page["Tags"]})
    return held


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources naming an existing and a never-created SageMaker experiment tags the first and
    reports the second in FailedResourcesMap; once that experiment exists the same call tags both.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    sm = ctx.client("sagemaker")
    rgt = ctx.client("resourcegroupstaggingapi")
    present = ctx.unique_name("sim2real-xsvc-rgtr-").lower()
    absent = ctx.unique_name("sim2real-xsvc-rgtr-").lower()

    present_arn = sm.create_experiment(
        ExperimentName=present, Tags=[{"Key": "sim2real", "Value": CHECK}])["ExperimentArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_experiment(ExperimentName=present),
                             "ResourceNotFound"))
    partition = present_arn.split(":")[1]
    prefix = f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:experiment/"
    assert present_arn == prefix + present, f"CreateExperiment answered {present_arn!r}"
    absent_arn = prefix + absent

    got = _refusal(lambda: sm.describe_experiment(ExperimentName=absent))
    assert got == ("ResourceNotFound", f"Experiment '{absent_arn}' does not exist."), (
        f"reading the never-created experiment gave {got!r}"
    )

    labels = {"sim2real-batch": "first", "owner": "ranking"}
    out = rgt.tag_resources(ResourceARNList=[present_arn, absent_arn], Tags=labels)
    failed = out["FailedResourcesMap"]
    assert sorted(failed) == [absent_arn], f"FailedResourcesMap named {sorted(failed)!r}"
    assert failed[absent_arn] == {
        "StatusCode": 400,
        "ErrorCode": "ValidationException",
        "ErrorMessage": f"Experiment '{absent_arn}' does not exist.",
    }, f"the failure entry was {failed[absent_arn]!r}"

    want = {"sim2real": CHECK, **labels}
    held = _until(ctx, lambda: _tags_of(sm, present_arn), lambda t: t == want,
                  "the existing experiment's tags")
    assert held == want, f"ListTags on the existing experiment held {held!r}"
    got = _refusal(lambda: sm.describe_experiment(ExperimentName=absent))
    assert got == ("ResourceNotFound", f"Experiment '{absent_arn}' does not exist."), (
        f"the failed tag request created something readable: {got!r}"
    )

    made = sm.create_experiment(
        ExperimentName=absent, Tags=[{"Key": "sim2real", "Value": CHECK}])["ExperimentArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_experiment(ExperimentName=absent),
                             "ResourceNotFound"))
    assert made == absent_arn, f"CreateExperiment answered {made!r}, expected {absent_arn!r}"
    again = rgt.tag_resources(ResourceARNList=[present_arn, absent_arn], Tags=labels)
    assert again["FailedResourcesMap"] == {}, (
        f"once both experiments exist TagResources reported {again['FailedResourcesMap']!r}"
    )
    held = _until(ctx, lambda: _tags_of(sm, absent_arn), lambda t: t == want,
                  "the created experiment's tags")
    assert held == want, f"ListTags on the created experiment held {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
