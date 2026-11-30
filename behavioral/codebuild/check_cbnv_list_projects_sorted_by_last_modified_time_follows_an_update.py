"""cbnv-list-projects-sorted-by-last-modified-time-follows-an-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-list-projects-sorted-by-last-modified-time-follows-an-update"
GROUP = "representation"
SERVICES = ["codebuild", "iam"]

_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
_BUILDSPEC = json.dumps({"version": "0.2", "phases": {"install": {
    "runtime-versions": {"nodejs": 24}, "commands": ["node -v"]}}}, indent=2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListProjects sortBy=LAST_MODIFIED_TIME orders by the last UpdateProject, not by creation: of
    two projects, the older one updated last sorts after the newer one, while CREATED_TIME keeps
    creation order, so a caller finding the most recently changed project gets the right one."""
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    stem = ctx.unique_name("sim2real-cbnv-lm-")
    first, second = stem + "-first", stem + "-second"
    _create_project(ctx, first, role)
    time.sleep(1.1)  # fixed-wait: distinct created/lastModified seconds, not an assertion wait
    _create_project(ctx, second, role)
    time.sleep(1.1)  # fixed-wait: as above
    cb.update_project(name=first, description="nodejs 24 project, updated")

    meta = {p["name"]: p for p in cb.batch_get_projects(names=[first, second])["projects"]}
    assert meta[first]["description"] == "nodejs 24 project, updated", (
        f"the update did not persist: {meta[first].get('description')!r}"
    )
    assert meta[first]["lastModified"] > meta[second]["lastModified"], (
        f"{first} was updated after {second} was created, yet lastModified reads "
        f"{meta[first]['lastModified']!r} vs {meta[second]['lastModified']!r}"
    )

    def mine(sort_by: str, order: str) -> list[str]:
        out = []
        for page in cb.get_paginator("list_projects").paginate(sortBy=sort_by, sortOrder=order):
            out.extend(p for p in page["projects"] if p.startswith(stem))
        return out

    assert mine("LAST_MODIFIED_TIME", "ASCENDING") == [second, first], (
        f"LAST_MODIFIED_TIME/ASCENDING listed {mine('LAST_MODIFIED_TIME', 'ASCENDING')!r}, "
        f"expected {[second, first]!r}: {first} was modified last"
    )
    assert mine("LAST_MODIFIED_TIME", "DESCENDING") == [first, second], (
        f"LAST_MODIFIED_TIME/DESCENDING listed {mine('LAST_MODIFIED_TIME', 'DESCENDING')!r}"
    )
    assert mine("CREATED_TIME", "ASCENDING") == [first, second], (
        f"CREATED_TIME/ASCENDING listed {mine('CREATED_TIME', 'ASCENDING')!r}; the update must not "
        f"move {first} in creation order"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx) -> str:
    """A CodeBuild-assumable service role with an inline logs policy, both torn down."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cbnv-role-")
    arn = iam.create_role(
        RoleName=name, Path="/sim2real/", Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="cbnv-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="cbnv-logs"),
                             "NoSuchEntity"))
    return arn


def _create_project(ctx, name: str, role: str) -> None:
    """CreateProject, retrying only the fresh-role refusal under a bounded deadline."""
    cb = ctx.client("codebuild")
    deadline = time.monotonic() + 90.0
    while True:
        try:
            cb.create_project(
                name=name, description="nodejs 24 project",
                source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                serviceRole=role, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidInputException" and "sts:AssumeRole" in err["Message"]
                    and time.monotonic() < deadline):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(lambda: cb.delete_project(name=name))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
