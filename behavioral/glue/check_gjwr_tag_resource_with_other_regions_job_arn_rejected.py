"""gjwr-tag-resource-with-other-regions-job-arn-rejected."""

from __future__ import annotations

import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-tag-resource-with-other-regions-job-arn-rejected"
GROUP = "region-scoping"
SERVICES = ["glue"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """TagResource with a job ARN naming another region is InvalidInput and leaves tags unchanged.

    The write path checks the ARN region before lookup; the same call in the right region lands.
    """
    home, other = ctx.region, _other_region(ctx)
    name = ctx.unique_name("sim2real-gjwr-tagw-")
    g_home = ctx.client("glue")
    _make_job(ctx, g_home, name, Tags={"Stack": name})
    arn = f"arn:aws:glue:{home}:{ctx.account}:job/{name}"

    want = ("InvalidInputException", "Arn passed doesn't belong to this region.")
    got = _error(lambda: ctx.client("glue", region=other).tag_resource(
        ResourceArn=arn, TagsToAdd={"Moved": "true"}))
    assert got == want, (
        f"{other}: TagResource on a {home} job ARN raised {got!r}, expected {want!r}"
    )
    unchanged = g_home.get_tags(ResourceArn=arn).get("Tags")
    assert unchanged == {"Stack": name}, (
        f"{home}: the refused foreign-region TagResource changed the tags to {unchanged!r}"
    )

    g_home.tag_resource(ResourceArn=arn, TagsToAdd={"Moved": "true"})
    landed = g_home.get_tags(ResourceArn=arn).get("Tags")
    assert landed == {"Stack": name, "Moved": "true"}, (
        f"{home}: the same TagResource through the right region left tags {landed!r}"
    )


def _other_region(ctx) -> str:
    """A commercial region distinct from ctx.region."""
    # Region literals are deliberate: any two distinct commercial regions test the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error(fn) -> tuple[str, str]:
    """The botocore (Error.Code, Error.Message) fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call under test SUCCEEDED where real AWS refuses it")


def _role_arn(ctx, name: str) -> str:
    """A role ARN in the caller's account. CreateJob accepts a role that does not exist, so no IAM
    resource is needed."""
    return f"arn:aws:iam::{ctx.account}:role/{name}"


def _make_job(ctx, glue, name: str, **kw) -> str:
    """CreateJob with its delete registered immediately after; DeleteJob is idempotent."""
    spec = {"Name": name, "Role": _role_arn(ctx, name + "-role"),
            "Command": {"Name": "glueetl", "PythonVersion": "3",
                        "ScriptLocation": f"s3://{name}-assets/scripts/job.py"},
            "GlueVersion": "4.0"}
    spec.update(kw)
    glue.create_job(**spec)

    def _net() -> None:
        try:
            glue.delete_job(JobName=name)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"glue job {name}: {type(exc).__name__}: {exc}") from exc

    ctx.on_cleanup(_net)
    return name


def _job_names(glue, **kw) -> list[str]:
    """Every job name ListJobs returns, paginated: the account may hold other jobs."""
    names: list[str] = []
    token = None
    while True:
        resp = glue.list_jobs(**({**kw, "NextToken": token} if token else kw))
        names.extend(resp.get("JobNames") or [])
        token = resp.get("NextToken")
        if not token:
            return names


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
