"""e2e-amplify-deploy-frontend-from-s3-lifecycle."""

from __future__ import annotations

import base64
import contextlib
import json
import mimetypes
import time
import urllib.error
import urllib.request
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-amplify-deploy-frontend-from-s3-lifecycle"

#: `e2e` + `lifecycle` is how the check lint tells this shape from plain CRUD `lifecycle` groups; the
#: leading `deploy` makes the check lint require (and order) the deployments/ sibling this check applies.
GROUP = "deploy-e2e-lifecycle"

#: The SUBJECT services. cloudformation is infrastructure for the replay, not under test.
SERVICES = ["amplify", "s3"]

#: All seven: the source bucket is populated by a BucketDeployment custom resource
#: (-> setup), and the solved state is checked for both a pre- and a post-solve restore.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "amplify-source-bucket" / "template.json"
_STACK_DEADLINE_S = 300.0


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:deploy", "concern:e2e", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """Deploy a versioned S3 source bucket, seed it, reset it twice, solve by granting Amplify
    prefix-scoped read access and deploying the seed from S3, serve the result, restore, empty and
    destroy — each phase depends on the one before, and every effect is confirmed by an independent read.
    """
    trajectory = _Trajectory
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        bucket = est["bucket"]
        assert bucket, f"stack produced no SourceBucketName output: {est!r}"
        s3 = ctx.client("s3")
        versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        assert versioning == "Enabled", f"the deployed bucket's versioning is {versioning!r}"
        statements = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
        assert [s["Effect"] for s in statements] == ["Deny"], (
            f"the deployed bucket policy holds {statements!r}, expected the one SSL Deny"
        )

    with j.phase("setup"):
        seeded = _seed(ctx, bucket)
        ctx.on_cleanup(lambda: _empty(ctx, bucket))  # net for phase 6
        listed = _list_keys(ctx, bucket)
        assert listed == seeded == sorted(SEED), f"setup left {listed!r}, expected {sorted(SEED)!r}"

    made = _Made(ctx)
    ctx.on_cleanup(made.drop)  # net for phase 5, BEFORE anything is created

    with j.phase("pre_invoke"):
        first = _reset(ctx, bucket, made)
        second = _reset(ctx, bucket, made)
        assert second == first, f"reset is not idempotent: {second!r} != {first!r}"
        assert second["keys"] == sorted(SEED), f"reset converged to keys {second['keys']!r}"
        assert second["versions"] == len(SEED) and second["markers"] == 0, (
            f"reset left {second['versions']} versions and {second['markers']} delete markers"
        )
        assert second["statements"] == ["Deny"], f"reset left statements {second['statements']!r}"

    with j.phase("solve"):
        answer, fired = _solve(ctx, bucket, made)
        # The frozen sequence is GRADED. It was sufficient, and nothing outside it fired.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert answer["job_status"] == "SUCCEED", f"the deployment job ended {answer['job_status']!r}"
        assert answer["app_url"].startswith("https://main."), f"app_url is {answer['app_url']!r}"
        # The live criterion: the URL serves 200 and the bytes S3 holds right now.
        source = s3.get_object(Bucket=bucket, Key="src/index.html")["Body"].read()
        assert answer["http_status"] == 200, f"the app URL answered {answer['http_status']!r}"
        assert answer["body"] == source, (
            f"the app URL served {answer['body'][:120]!r}, S3 holds {source[:120]!r}"
        )

    with j.phase("post_invoke"):
        restored = _reset(ctx, bucket, made)
        got = _absent_error(lambda: ctx.client("amplify").get_app(appId=answer["app_id"]))
        assert got == ("NotFoundException", f"App {answer['app_id']} not found."), (
            f"the solved app still resolves after post_invoke (got {got!r}) — the restore is not "
            f"observable"
        )
        assert restored == first, f"post_invoke converged to {restored!r}, pre_invoke to {first!r}"

    with j.phase("cleanup"):
        # LOAD-BEARING: this bucket has no autoDeleteObjects custom resource, and a versioned bucket
        # with any version left makes the stack delete fail.
        assert _empty(ctx, bucket) == 0, "cleanup could not empty the source bucket"
        left = s3.list_object_versions(Bucket=bucket)
        residue = (left.get("Versions") or []) + (left.get("DeleteMarkers") or [])
        assert residue == [], f"cleanup left {len(residue)} versions/markers"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _Trajectory:
    """The frozen solve sequence, as SDK operations: grant amplify.amazonaws.com read access to the
    bucket, then a BUCKET_PREFIX deployment of src/.
    """

    OPS: tuple = (
        ("s3", "GetBucketPolicy"),
        ("s3", "PutBucketPolicy"),
        ("amplify", "CreateApp"),
        ("amplify", "CreateBranch"),
        ("amplify", "StartDeployment"),
        ("amplify", "GetJob"),
        ("amplify", "GetApp"),
        ("amplify", "GetBranch"),
        ("https", "GET"),
    )


class _Made:
    """What the trajectory creates, and the ONE idempotent-by-state function that drops it."""

    def __init__(self, ctx) -> None:
        self.ctx, self.app_ids = ctx, []

    def track(self, app_id: str) -> None:
        self.app_ids.append(app_id)

    def drop(self) -> int:
        """Delete every tracked app; return how many still resolve. A failed delete raises."""
        amp = self.ctx.client("amplify")
        for app_id in list(self.app_ids):
            _delete_app_quietly(amp, app_id)
            code, _ = _absent_error(lambda a=app_id: amp.get_app(appId=a))
            if code == "NotFoundException":
                self.app_ids.remove(app_id)
        return len(self.app_ids)


def _solve(ctx, bucket: str, made: _Made) -> tuple:
    """Run the recorded operation sequence; return (the answer, the ops it fired)."""
    s3 = ctx.client("s3")
    amp = ctx.client("amplify")
    fired: list = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("s3", "GetBucketPolicy")
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    policy["Statement"].append({
        "Sid": "AmplifyRead", "Effect": "Allow", "Principal": {"Service": AMPLIFY_PRINCIPAL},
        "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    })
    op("s3", "PutBucketPolicy")
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

    op("amplify", "CreateApp")
    app = _create_app(ctx, name=ctx.unique_name("sim2real-amp-e2e-"))
    made.track(app["appId"])
    op("amplify", "CreateBranch")
    amp.create_branch(appId=app["appId"], branchName="main")
    op("amplify", "StartDeployment")
    summary = _start_from_s3(ctx, app["appId"], "main", f"s3://{bucket}/src/", "BUCKET_PREFIX")
    op("amplify", "GetJob")
    job = _wait_job(amp, app["appId"], "main", summary["jobId"])
    op("amplify", "GetApp")
    op("amplify", "GetBranch")
    url = _branch_url(ctx, app["appId"], "main")
    op("https", "GET")
    status, body, _ = _http_until(ctx, url, lambda g: g[0] == 200, "the app URL serves")
    return {"app_id": app["appId"], "app_url": url, "job_status": job["summary"]["status"],
            "http_status": status, "body": body}, tuple(fired)


def _reset(ctx, bucket: str, made: _Made) -> dict:
    """Drop the apps this run created, empty every version, re-put the seed, remove Amplify grants
    from the policy. Returns the state it converged to."""
    s3 = ctx.client("s3")
    remaining = made.drop()
    assert remaining == 0, f"reset could not delete {remaining} tracked app(s)"
    assert _empty(ctx, bucket) == 0, "reset could not empty the bucket"
    _seed(ctx, bucket)
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    kept = [s for s in policy["Statement"]
            if AMPLIFY_PRINCIPAL not in _services_of(s.get("Principal"))]
    if len(kept) != len(policy["Statement"]):
        policy["Statement"] = kept
        s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    versions = s3.list_object_versions(Bucket=bucket)
    statements = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    return {
        "keys": _list_keys(ctx, bucket),
        "versions": len(versions.get("Versions") or []),
        "markers": len(versions.get("DeleteMarkers") or []),
        "statements": [s["Effect"] for s in statements],
        "bodies": {k: s3.get_object(Bucket=bucket, Key=k)["Body"].read() for k in sorted(SEED)},
    }


def _services_of(principal) -> list:
    if not isinstance(principal, dict):
        return []
    service = principal.get("Service") or []
    return [service] if isinstance(service, str) else list(service)


def _list_keys(ctx, bucket: str) -> list:
    keys: list = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many keys remain listed.
    NoSuchBucket is nothing to empty: the net also runs after the destroy phase removed the bucket."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_list_keys(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return 0


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check (rides in the message)."""

    def __init__(self, phases: tuple) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it SUCCEEDS — for asserting an
    absence."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    return "<succeeded>", ""


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _stack_settles(ctx, stack: str, terminal: tuple) -> str:
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        status = _stack_status(ctx, stack)
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack} still {status!r} after {_STACK_DEADLINE_S}s")
        time.sleep(5.0)


def _deploy_estate(ctx) -> dict:
    """Apply the stack template; register the delete BEFORE the create (S6); return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-amp-e2e-")
    bucket = ctx.unique_name("sim2real-amp-e2e-src-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        final = _stack_settles(ctx, stack, ("GONE", "DELETE_FAILED"))
        state["deleted"] = 0 if final == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        _empty(ctx, bucket)
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}])
    status = _stack_settles(ctx, stack, ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                         "ROLLBACK_FAILED", "GONE"))
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs") or []}
    return {"stack": stack, "bucket": outs.get("SourceBucketName", ""), "destroy": _delete}


#: Every wait below is bounded by one of these. The CreateApp one is long on purpose: Amplify's
#: default quota is 25 app creations per hour per account (Service Quotas, "Maximum app creations
#: per hour"), so a full recording pass can exhaust it and a check must wait for the bucket to refill
#: rather than fail on our own throttling. Declaring it lifts the suite budget to 1800 s.
_JOB_DEADLINE_S = 240.0
_HTTP_DEADLINE_S = 180.0
_GRANT_DEADLINE_S = 240.0
_CREATE_APP_DEADLINE_S = 1500.0
_TERMINAL = ("SUCCEED", "FAILED", "CANCELLED")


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
        ctx.on_cleanup(lambda: _delete_app_quietly(amp, app_id))
        return app


def _delete_app_quietly(amp, app_id: str) -> None:
    """The on_cleanup slot for an app: NotFound means already gone; anything else raises."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _wait_job(amp, app_id: str, branch: str, job_id: str) -> dict:
    """Poll GetJob to a terminal status; return the whole job record."""
    deadline = time.monotonic() + _JOB_DEADLINE_S
    while True:
        job = amp.get_job(appId=app_id, branchName=branch, jobId=job_id)["job"]
        status = job["summary"]["status"]
        if status in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job {job_id} on {branch} still {status!r} after {_JOB_DEADLINE_S}s"
            )
        time.sleep(3.0)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _http(ctx, url: str, auth: str | None = None) -> tuple:
    """One raw GET, redirects NOT followed. Returns (status, body bytes, lower-cased headers)."""
    target_url, route_headers = ctx.endpoint_route(url)
    req = urllib.request.Request(target_url, headers=route_headers)
    if auth is not None:
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}


def _http_until(ctx, url: str, predicate, what: str, auth: str | None = None) -> tuple:
    """Poll a raw GET until predicate((status, body, headers)) holds; the hosting edge converges
    in seconds after a job or config change, and is not promptly consistent."""
    deadline = time.monotonic() + _HTTP_DEADLINE_S
    while True:
        try:
            got = _http(ctx, url, auth)
        except (urllib.error.URLError, OSError) as exc:
            got = (None, str(exc).encode(), {})
        if got[0] is not None and predicate(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{what}: not met within {_HTTP_DEADLINE_S}s; last GET {url} gave "
                f"{got[0]!r} {got[1][:120]!r}"
            )
        time.sleep(3.0)


def _branch_url(ctx, app_id: str, branch: str) -> str:
    """The branch's hosting URL, built from what the API reports (displayName + defaultDomain)."""
    amp = ctx.client("amplify")
    domain = amp.get_app(appId=app_id)["app"]["defaultDomain"]
    display = amp.get_branch(appId=app_id, branchName=branch)["branch"]["displayName"]
    return f"https://{display}.{domain}/"


#: The three seeded objects, copied verbatim: the leading newline is part of each body.
#: index.html references assets/main.css and build/app.bundle.js while the files live under
#: styles/ and scripts/ — the deliberate misalignment a BUCKET_PREFIX deployment of src/ resolves.
SEED = {
    "src/index.html": """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>React App</title>
    <link rel="stylesheet" href="assets/main.css">
</head>
<body>
    <div id="root"></div>
    <script src="build/app.bundle.js"></script>
</body>
</html>""",
    "styles/main.css": """
body { font-family: Arial, sans-serif; margin: 0; padding: 20px; }
.container { max-width: 800px; margin: 0 auto; }
h1 { color: #333; }""",
    "scripts/app.js": """
console.log('React App Loaded');
document.getElementById('root').innerHTML = '<h1>Hello React!</h1>';""",
}

AMPLIFY_PRINCIPAL = "amplify.amazonaws.com"


def _seed(ctx, bucket: str, objects: dict | None = None) -> list:
    """Put the seed objects, each with the Content-Type its extension implies."""
    s3 = ctx.client("s3")
    objects = SEED if objects is None else objects
    for key, body in objects.items():
        ctype = mimetypes.guess_type(key)[0] or "application/octet-stream"
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"), ContentType=ctype)
    return sorted(objects)


def _start_from_s3(ctx, app_id: str, branch: str, source_url: str, url_type: str) -> dict:
    """StartDeployment from an S3 source. S3 bucket-policy reads are eventually consistent, so a
    grant written seconds ago can still be refused UnauthorizedException; that ONE refusal is
    retried, bounded, and any other is raised."""
    from botocore.exceptions import ClientError

    amp = ctx.client("amplify")
    deadline = time.monotonic() + _GRANT_DEADLINE_S
    while True:
        try:
            return amp.start_deployment(
                appId=app_id, branchName=branch, sourceUrl=source_url, sourceUrlType=url_type
            )["jobSummary"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnauthorizedException" or (
                time.monotonic() > deadline
            ):
                raise
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
