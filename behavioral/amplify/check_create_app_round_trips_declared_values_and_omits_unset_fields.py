"""create-app-round-trips-declared-values-and-omits-unset-fields."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "create-app-round-trips-declared-values-and-omits-unset-fields"
GROUP = "representation"
SERVICES = ["amplify"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A name-only app reports documented defaults and omits unset optional fields entirely; values
    declared afterwards via UpdateApp and TagResource then round-trip through GetApp and
    ListTagsForResource without disturbing fields neither call touched.
    """
    amp = ctx.client("amplify")
    app = _create_app(ctx)
    app_id = app["appId"]

    plain = amp.get_app(appId=app_id)["app"]
    assert plain["name"] == app["name"], f"name came back {plain['name']!r}"
    assert plain["platform"] == "WEB", f"default platform {plain['platform']!r}"
    assert plain["defaultDomain"].startswith(app_id + "."), (
        f"defaultDomain {plain['defaultDomain']!r} does not start with the app id"
    )
    assert plain["appArn"].endswith(":apps/" + app_id), f"appArn {plain['appArn']!r}"
    flags = {k: plain.get(k) for k in ("enableBranchAutoBuild", "enableBranchAutoDeletion",
                                       "enableBasicAuth", "enableAutoBranchCreation")}
    assert flags == dict.fromkeys(flags, False), f"default flags {flags!r}"
    assert plain.get("customRules") == [], f"default customRules {plain.get('customRules')!r}"
    assert plain.get("customHeaders") == "", f"default customHeaders {plain.get('customHeaders')!r}"
    assert plain.get("cacheConfig") == {"type": "AMPLIFY_MANAGED_NO_COOKIES"}, (
        f"default cacheConfig {plain.get('cacheConfig')!r}"
    )
    present = sorted(k for k in ("description", "environmentVariables", "repository",
                                 "iamServiceRoleArn", "productionBranch", "basicAuthCredentials")
                     if k in plain)
    assert present == [], f"a name-only app reports unset fields {present!r}"

    amp.update_app(appId=app_id, description="sim2real frontend",
                   environmentVariables={"STAGE": "probe"})
    amp.tag_resource(resourceArn=plain["appArn"], tags={"sim2real": "amplify-frontend-from-s3"})
    got = amp.get_app(appId=app_id)["app"]
    declared = {k: got.get(k) for k in ("description", "environmentVariables", "tags")}
    assert declared == {"description": "sim2real frontend", "environmentVariables": {"STAGE": "probe"},
                        "tags": {"sim2real": "amplify-frontend-from-s3"}}, f"after update {declared!r}"
    listed = amp.list_tags_for_resource(resourceArn=plain["appArn"])["tags"]
    assert listed == {"sim2real": "amplify-frontend-from-s3"}, f"ListTagsForResource {listed!r}"
    assert got["platform"] == "WEB" and got.get("customRules") == [], (
        f"UpdateApp disturbed undeclared fields: platform {got['platform']!r}, "
        f"customRules {got.get('customRules')!r}"
    )


#: Every wait below is bounded by one of these. The CreateApp one is long on purpose: Amplify's
#: default quota is 25 app creations per hour per account (Service Quotas, "Maximum app creations
#: per hour"), so a full recording pass can exhaust it and a check must wait for the bucket to refill
#: rather than fail on our own throttling. Declaring it lifts the suite budget to 1800 s.
_CREATE_APP_DEADLINE_S = 1500.0


def _create_app(ctx, **kwargs) -> dict:
    """CreateApp under a sim2real name, its delete registered the moment the id exists.

    Amplify throttles CreateApp account-wide with BadRequestException "Rate exceeded"; that refusal
    is retried with a bounded backoff, and every other refusal is raised as the finding it is.
    """
    from botocore.exceptions import ClientError

    amp = ctx.client("amplify")
    kwargs.setdefault("name", ctx.unique_name("sim2real-amp-"))
    deadline = time.monotonic() + _CREATE_APP_DEADLINE_S
    delay = 10.0
    while True:
        try:
            app = amp.create_app(**kwargs)["app"]
        except ClientError as exc:
            throttled = (
                exc.response["Error"]["Code"] == "BadRequestException"
                and "Rate exceeded" in str(exc)
            )
            if not throttled or time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 60.0)
            continue
        app_id = app["appId"]
        ctx.on_cleanup(lambda: _delete_app(amp, app_id))
        return app


def _delete_app(amp, app_id: str) -> None:
    """The on_cleanup slot for an app: NotFound means already gone; anything else must raise."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
