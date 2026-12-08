"""get-app-and-branch-return-configured-fields."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-app-and-branch-return-configured-fields"
GROUP = "representation"
SERVICES = ["amplify"]

_APP_ENV = {"APP_STAGE": "ci", "LOG_LEVEL": "info"}
_BRANCH_ENV = {"FEATURE_FLAG": "on"}
_BRANCH_STAGE = "DEVELOPMENT"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetApp echoes the app's configured name and environment variables, and GetBranch echoes the
    branch's configured stage and environment variables, with no basic-auth secret present.

    Reference: https://docs.aws.amazon.com/amplify/latest/APIReference/API_GetBranch.html
    """
    amp = ctx.client("amplify")
    name = ctx.unique_name("sim2real-amp-")
    app_id = _create_app(ctx, name=name, environmentVariables=_APP_ENV)["appId"]
    branch_name = "release"
    amp.create_branch(appId=app_id, branchName=branch_name, stage=_BRANCH_STAGE,
                      environmentVariables=_BRANCH_ENV)

    app = amp.get_app(appId=app_id)["app"]
    assert app.get("name") == name, "GetApp name differs from the configured name"
    assert app.get("environmentVariables") == _APP_ENV, (
        "GetApp environmentVariables differ from the configured variables"
    )
    assert not app.get("basicAuthCredentials"), (
        "GetApp returned a basicAuthCredentials field on an app that configured no basic auth"
    )

    branch = amp.get_branch(appId=app_id, branchName=branch_name)["branch"]
    assert branch.get("branchName") == branch_name, (
        f"GetBranch branchName differs from the configured {branch_name!r}"
    )
    assert branch.get("stage") == _BRANCH_STAGE, (
        f"GetBranch stage differs from the configured {_BRANCH_STAGE!r}"
    )
    assert branch.get("environmentVariables") == _BRANCH_ENV, (
        "GetBranch environmentVariables differ from the configured variables"
    )
    # A slash-free branch name derives an identical displayName.
    assert branch.get("displayName") == branch_name, (
        f"GetBranch displayName differs from the branch name {branch_name!r}"
    )
    assert not branch.get("basicAuthCredentials"), (
        "GetBranch returned a basicAuthCredentials field on a branch that configured no basic auth"
    )


def _create_app(ctx, **kwargs) -> dict:
    """CreateApp under a sim2real name, its delete registered the moment the id exists.

    Throttling is left to botocore's adaptive retry mode rather than a hand-rolled backoff loop;
    every refusal botocore does not retry is raised.
    """
    amp = ctx.client("amplify", config=Config(retries={"mode": "adaptive", "max_attempts": 10}))
    kwargs.setdefault("name", ctx.unique_name("sim2real-amp-"))
    kwargs.setdefault("tags", {"sim2real": CHECK})
    app = amp.create_app(**kwargs)["app"]
    app_id = app["appId"]
    ctx.on_cleanup(lambda: _delete_app_quietly(amp, app_id))
    return app


def _delete_app_quietly(amp, app_id: str) -> None:
    """The teardown slot for an app: NotFound means already gone; anything else raises."""
    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
