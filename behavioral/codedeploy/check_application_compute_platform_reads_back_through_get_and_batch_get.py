"""application-compute-platform-reads-back-through-get-and-batch-get."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "application-compute-platform-reads-back-through-get-and-batch-get"
GROUP = "relation"
SERVICES = ["codedeploy"]

_PLATFORMS = ("Server", "Lambda", "ECS")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An application created for each compute platform reads back with the name, platform and
    id the create returned, through both GetApplication and one BatchGetApplications call; each
    id is a UUID distinct from the others.
    """
    cd = ctx.client("codedeploy")

    created: dict[str, tuple[str, str]] = {}
    for platform in _PLATFORMS:
        name = ctx.unique_name(f"sim2real-cdapp-{platform.lower()}-")
        resp = cd.create_application(
            applicationName=name, computePlatform=platform,
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: cd.delete_application(applicationName=n),
                      "ApplicationDoesNotExistException")
        )
        app_id = resp["applicationId"]
        assert isinstance(app_id, str) and _UUID.fullmatch(app_id), (
            f"CreateApplication for {platform} returned an applicationId that is not a lowercase "
            f"UUID ({type(app_id).__name__}, {len(str(app_id))} characters)"
        )
        created[name] = (platform, app_id)

    distinct = {app_id for _, app_id in created.values()}
    assert len(distinct) == len(created), (
        f"{len(created)} applications were created but their creates returned only "
        f"{len(distinct)} distinct applicationId values"
    )

    for name, (platform, app_id) in created.items():
        info = cd.get_application(applicationName=name)["application"]
        assert info["applicationName"] == name, (
            f"GetApplication named {info['applicationName']!r}, expected {name!r}"
        )
        assert info["computePlatform"] == platform, (
            f"GetApplication for {name!r} reports computePlatform {info.get('computePlatform')!r}, "
            f"expected {platform!r}"
        )
        assert info["applicationId"] == app_id, (
            f"GetApplication for the {platform} application returned a different applicationId "
            "than its create"
        )
        assert info.get("linkedToGitHub") is False, (
            f"an application never linked to GitHub reports linkedToGitHub "
            f"{info.get('linkedToGitHub')!r}"
        )

    batch = cd.batch_get_applications(applicationNames=list(created))["applicationsInfo"]
    seen = {a["applicationName"]: (a["computePlatform"], a["applicationId"]) for a in batch}
    assert len(batch) == len(created), (
        f"BatchGetApplications returned {len(batch)} entries for {len(created)} names"
    )
    assert seen == created, (
        f"BatchGetApplications reported (platform, id) {sorted(v[0] for v in seen.values())!r} "
        f"for names {sorted(seen)!r}, expected platforms {sorted(v[0] for v in created.values())!r} "
        f"for {sorted(created)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
