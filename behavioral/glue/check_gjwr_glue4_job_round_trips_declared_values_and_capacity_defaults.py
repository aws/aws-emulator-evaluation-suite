"""gjwr-glue4-job-round-trips-declared-values-and-capacity-defaults."""

from __future__ import annotations

import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-glue4-job-round-trips-declared-values-and-capacity-defaults"
GROUP = "job-config"
SERVICES = ["glue"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A Glue 4.0 glueetl job round-trips declared values, fills capacity defaults, keeps omissions.

    Omitted worker config defaults to G.1X x 10, MaxCapacity 10.0, MaxConcurrentRuns 1; undeclared
    keys stay absent. The role does not exist (CreateJob does not resolve it) and round-trips as is.
    """
    name = ctx.unique_name("sim2real-gjwr-cfg-")
    glue = ctx.client("glue")
    args = {
        "--enable-metrics": "true",
        "--enable-continuous-cloudwatch-log": "true",
        "--enable-continuous-log-filter": "true",
        "--continuous-log-logGroup": f"/aws-glue/jobs/{name}",
        "--TempDir": f"s3://{name}-logs/temp/",
        "--enable-spark-ui": "true",
        "--spark-event-logs-path": f"s3://{name}-logs/spark-logs/",
    }
    tags_in = {"Environment": "alpha", "Service": "basalt-data", "Stack": name}
    _make_job(ctx, glue, name, MaxRetries=0, Timeout=2880, DefaultArguments=args, Tags=tags_in)
    job = glue.get_job(JobName=name)["Job"]

    assert job["Role"] == _role_arn(ctx, name + "-role"), f"Role came back as {job['Role']!r}"
    cmd = job["Command"]
    assert (cmd["Name"], cmd.get("PythonVersion"), cmd["ScriptLocation"]) == (
        "glueetl", "3", f"s3://{name}-assets/scripts/job.py"), f"Command came back as {cmd!r}"
    assert job.get("GlueVersion") == "4.0", f"GlueVersion came back as {job.get('GlueVersion')!r}"
    assert (job["MaxRetries"], job["Timeout"]) == (0, 2880), (
        f"MaxRetries/Timeout came back as {(job['MaxRetries'], job['Timeout'])!r}, expected (0, 2880)"
    )
    assert job.get("DefaultArguments") == args, (
        f"DefaultArguments came back as {job.get('DefaultArguments')!r}, declared {args!r}"
    )

    filled = (job.get("WorkerType"), job.get("NumberOfWorkers"), job.get("MaxCapacity"),
              job.get("ExecutionProperty"))
    assert filled == ("G.1X", 10, 10.0, {"MaxConcurrentRuns": 1}), (
        f"defaults for an omitted worker config came back as {filled!r}, "
        f"expected ('G.1X', 10, 10.0, {{'MaxConcurrentRuns': 1}})"
    )

    invented = sorted(k for k in ("SecurityConfiguration", "Connections", "NotificationProperty",
                                  "NonOverridableArguments") if k in job)
    assert invented == [], f"GetJob invented keys that were never declared: {invented!r}"

    arn = f"arn:aws:glue:{ctx.region}:{ctx.account}:job/{name}"
    got_tags = glue.get_tags(ResourceArn=arn).get("Tags")
    assert got_tags == tags_in, f"GetTags returned {got_tags!r}, declared {tags_in!r}"


def _other_region(ctx) -> str:
    """A commercial region distinct from ctx.region."""
    # Region literals are deliberate: any two distinct commercial regions test the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error_code(fn) -> str:
    """The botocore Error.Code fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code", "")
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
