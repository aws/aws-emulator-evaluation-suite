"""cbnv-buildspec-override-runs-another-version-without-touching-the-project."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-buildspec-override-runs-another-version-without-touching-the-project"
GROUP = "data-plane"
SERVICES = ["codebuild"]

#: The build image the project pins (CDK `LinuxBuildImage.AMAZON_LINUX_2_5`).
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild. Real AWS only: an
#: emulator has no propagation delay, so a refusal there is the answer, not a race.
_ROLE_DEADLINE_S = 90


def _cdk_buildspec(nodejs) -> str:
    """The inline buildspec exactly as CDK `BuildSpec.fromObject` renders it: JSON, indent 2.

    This is the byte shape the project stores in `source.buildspec` -- a JSON document,
    not YAML -- with the runtime version an INTEGER, because the stack declares `nodejs: 24`.
    """
    return json.dumps({
        "version": "0.2",
        "phases": {
            "install": {
                "runtime-versions": {"nodejs": nodejs},
                "commands": ["node -v", "npm -v"],
            },
        },
    }, indent=2)


def _derive_nodejs(buildspec: str) -> str:
    """The task's derivation: parse the stored buildspec document and walk to the nodejs runtime.

    Computes `json.load(...)["phases"]["install"]["runtime-versions"]["nodejs"]`
    rendered with `print`, so an integer 24 and a string "24" both answer "24".
    """
    doc = json.loads(buildspec)
    return str(doc["phases"]["install"]["runtime-versions"]["nodejs"])


def _delete_role(iam, role_name: str) -> None:
    for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
        iam.delete_role_policy(RoleName=role_name, PolicyName=pname)
    iam.delete_role(RoleName=role_name)


def _service_role(ctx) -> str:
    """A CodeBuild-assumable service role; its cleanup is registered before anything else uses it."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-cbnv-role-")
    arn = iam.create_role(
        RoleName=role_name,
        Path="/sim2real/",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="cbnv-logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*",
                           "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                      "logs:PutLogEvents"]}],
        }),
    )
    return arn


def _project_kwargs(name: str, role: str, buildspec: str, **over) -> dict:
    """The project's shape: NO_SOURCE + inline buildspec, NO_ARTIFACTS, small AL2 5.0."""
    kwargs = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": buildspec},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role,
    }
    kwargs.update(over)
    return kwargs


def _create_project(ctx, name: str, role: str, buildspec: str, **over) -> dict:
    """CreateProject, retrying ONLY the fresh-role refusal, bounded; cleanup registered on success."""
    cb = ctx.client("codebuild")
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        try:
            project = cb.create_project(**_project_kwargs(name, role, buildspec, **over))["project"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidInputException" and "sts:AssumeRole" in err["Message"]
                    and time.monotonic() < deadline):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(lambda: cb.delete_project(name=name))
    return project


#: Upper bound on one build reaching buildComplete. A SMALL AL2 build here measured ~70 s end to
#: end on real AWS, queueing included; the bound is the tail, not the typical case.
_BUILD_DEADLINE_S = 600

#: No log group, no S3 log object: a build in this shape leaves only the project to reclaim.
_NO_LOGS = {"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}}


def _exported_buildspec(nodejs) -> str:
    """A buildspec whose INSTALL phase selects `nodejs` and exports what `node -v` then reports."""
    return json.dumps({
        "version": "0.2",
        "env": {"exported-variables": ["NODE_V"]},
        "phases": {
            "install": {
                "runtime-versions": {"nodejs": nodejs},
                "commands": ["export NODE_V=$(node -v)", "node -v"],
            },
        },
    }, indent=2)


def _start_build(ctx, **kwargs) -> str:
    """StartBuild with its StopBuild registered FIRST, so an aborted check does not bill a build."""
    cb = ctx.client("codebuild")
    holder = {"id": None}

    def _stop() -> None:
        if holder["id"]:
            try:
                cb.stop_build(id=holder["id"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise

    ctx.on_cleanup(_stop)
    holder["id"] = cb.start_build(**kwargs)["build"]["id"]
    return holder["id"]


def _wait_builds(ctx, ids: list) -> dict:
    """Poll BatchGetBuilds until every build reports buildComplete; returns {id: build}."""
    cb = ctx.client("codebuild")
    deadline = time.monotonic() + _BUILD_DEADLINE_S
    while True:
        builds = {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}
        assert sorted(builds) == sorted(ids), (
            f"BatchGetBuilds returned {sorted(builds)!r} for the started builds {sorted(ids)!r}"
        )
        if all(b.get("buildComplete") is True for b in builds.values()):
            return builds
        assert time.monotonic() < deadline, (
            f"builds not complete within {_BUILD_DEADLINE_S}s: "
            f"{[(b['id'], b.get('currentPhase')) for b in builds.values()]!r}"
        )
        time.sleep(5)


def _phases(build: dict) -> dict:
    return {p["phaseType"]: p for p in build.get("phases", [])}


def _exported(build: dict) -> dict:
    return {v["name"]: v["value"] for v in build.get("exportedEnvironmentVariables") or []}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A buildspecOverride selecting nodejs 22 runs v22 and records the override on the BUILD, but
    leaves the PROJECT's configured buildspec and derived version at 24: a build's override never
    mutates the project's stored configuration."""
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-ovr-")
    _create_project(ctx, name, role, _cdk_buildspec(24), logsConfig=_NO_LOGS, timeoutInMinutes=10)
    override = _exported_buildspec(22)
    bid = _start_build(ctx, projectName=name, buildspecOverride=override)
    build = _wait_builds(ctx, [bid])[bid]

    assert build["buildStatus"] == "SUCCEEDED", (
        f"buildStatus={build['buildStatus']!r}; phases="
        f"{[(p['phaseType'], p.get('phaseStatus'), p.get('contexts')) for p in build['phases']]!r}"
    )
    node = _exported(build).get("NODE_V", "")
    assert node.startswith("v22."), f"the override build ran node {node!r}, expected v22.x"
    assert build["source"]["buildspec"] == override, (
        f"the build recorded buildspec {build['source'].get('buildspec')!r}, expected the override"
    )
    stored = cb.batch_get_projects(names=[name])["projects"][0]["source"]["buildspec"]
    assert stored == _cdk_buildspec(24) and _derive_nodejs(stored) == "24", (
        f"a build override leaked into the project: stored buildspec {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
