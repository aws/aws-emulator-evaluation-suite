"""e2e-check-lambda-layers-s-code-lifecycle."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "e2e-check-lambda-layers-s-code-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: CloudFormation is only the deploy/destroy front-end, not what is under test.
SERVICES = ["lambda", "s3"]

PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "lambda-layer-s3-code" / "template.json"

#: Stack create/delete can take several minutes.
_STACK_DEADLINE_S = 600.0

#: The layer's code (Apache-2.0), zipped in-process and uploaded by the check; the assertions
#: compare digests of these exact bytes.
_ASSET_INDEX_PY = '''import boto3
import os


def lambda_handler(event, context):
    ec2_client = boto3.client("ec2")
    ssm_client = boto3.client("ssm")

    try:
        auto_scaling_group_name = os.environ.get("AUTO_SCALING_GROUP_NAME")
        if not auto_scaling_group_name and "autoScalingGroupName" in event:
            auto_scaling_group_name = event.get("autoScalingGroupName")

        if not auto_scaling_group_name:
            return {
                "statusCode": 400,
                "error": "Missing required parameter: AUTO_SCALING_GROUP_NAME",
            }

        ssm_parameter_name = os.environ.get("SSM_PARAMETER_NAME")
        if not ssm_parameter_name:
            return {
                "statusCode": 400,
                "error": "Missing required environment variable: SSM_PARAMETER_NAME",
            }

        # Collect all instances with pagination
        instance_ids = []
        next_token = None

        while True:
            # If we have a next token, include it in the API call
            if next_token:
                response = ec2_client.describe_instances(
                    Filters=[
                        {
                            "Name": "tag:aws:autoscaling:groupName",
                            "Values": [auto_scaling_group_name],
                        }
                    ],
                    NextToken=next_token,
                )
            else:
                response = ec2_client.describe_instances(
                    Filters=[
                        {
                            "Name": "tag:aws:autoscaling:groupName",
                            "Values": [auto_scaling_group_name],
                        }
                    ]
                )

            # Add the instance IDs from this page to our collection
            for reservation in response["Reservations"]:
                for instance in reservation["Instances"]:
                    instance_ids.append(instance["InstanceId"])

            # Check if there are more pages
            if "NextToken" in response:
                next_token = response["NextToken"]
            else:
                break

        print(
            f"Found {len(instance_ids)} instances in Auto Scaling group {auto_scaling_group_name}"
        )

        instance_ids_string = ", ".join(instance_ids) if instance_ids else ""

        ssm_client.put_parameter(
            Name=ssm_parameter_name,
            Value=instance_ids_string,
            Type="String",
            Overwrite=True,
        )

        return {
            "statusCode": 200,
            "message": f"Successfully updated SSM Parameter {ssm_parameter_name} with {len(instance_ids)} instance IDs",
            "instanceIds": instance_ids,
        }

    except Exception as e:
        print(f"Error: {str(e)}")
        return {"statusCode": 500, "error": str(e)}
'''

@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:data-plane",
    "plane:data",
    "dp:endpoint",
)
def run(ctx) -> None:
    """Deploy a Lambda layer from S3 via CloudFormation, find it as the S3-hosted layer, then
    remove its S3 source and destroy the stack: the deployed digest matches the upload, its
    Location downloads the same bytes even after the source is gone, and destroy leaves nothing.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    archive = _zip({"index.py": _ASSET_INDEX_PY})
    tok = ctx.unique_name("sim2real-scn-e2elyr-")

    with j.phase("deploy"):
        est = _deploy(ctx, tok, archive)
        arn = est["layer_arn"]
        assert arn.endswith(":1") and f":layer:{tok}:" in arn, (
            f"the stack must export the version ARN of layer {tok!r}, version 1; it exported {arn!r}"
        )
        got = ctx.client("lambda").get_layer_version_by_arn(Arn=arn)
        # The IaC -> S3 -> Lambda edge: CloudFormation was handed only a bucket and a key, so the
        # deployed version's digest proves which bytes it read.
        assert got["Content"]["CodeSha256"] == _b64_sha256(archive), (
            f"the deployed layer must carry the uploaded archive's digest {_b64_sha256(archive)!r}; it "
            f"carries {got['Content']['CodeSha256']!r}"
        )
        assert got["Content"]["CodeSize"] == len(archive), (
            f"the deployed layer's CodeSize must be {len(archive)}; got {got['Content']['CodeSize']!r}"
        )
        assert got.get("CompatibleRuntimes") == ["nodejs22.x"], (
            f"the template's CompatibleRuntimes must survive the deploy; got {got.get('CompatibleRuntimes')!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, tok)
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert answer["walked"] == [tok], (
            f"the walk must find exactly the deployed layer among this run's layers; it found "
            f"{answer['walked']!r}"
        )
        assert answer["s3_hosted"] == [arn], (
            f"the derived answer must name exactly the stack's exported layer version {arn!r}; it "
            f"named {answer['s3_hosted']!r}"
        )
        assert answer["downloaded_sha"] == _b64_sha256(archive), (
            f"the Location the trajectory read must download the deployed archive "
            f"({_b64_sha256(archive)!r}); it downloaded {answer['downloaded_sha']!r}"
        )

    with j.phase("cleanup"):
        # The asset bucket is outside the stack; once it is gone the layer must keep serving the
        # same code (Lambda copies it, it does not reference it).
        left = est["drop_asset"]()
        assert left == 0, f"cleanup must remove every version of the staged asset; {left} remain"
        after = ctx.client("lambda").get_layer_version_by_arn(Arn=arn)
        body = _fetch(ctx, after["Content"]["Location"])
        assert _b64_sha256(body) == _b64_sha256(archive), (
            f"with its S3 source removed the layer must still download the deployed archive; got "
            f"{len(body)} bytes with digest {_b64_sha256(body)!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # By stack NAME: the StackId form keeps describing DELETE_COMPLETE resources.
        err = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        expected = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert err == expected, (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r} "
            f"with {expected!r}; it answered {err!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _Trajectory:
    """The fixed SDK operation sequence (first-issue order) that answers which layers are S3-hosted.

    Which layers qualify and which version ARN answers are computed at run time.
    """

    OPS = (
        ("lambda", "ListLayers"),
        ("lambda", "ListLayerVersions"),
        ("lambda", "GetLayerVersion"),
    )

    #: The equivalent CLI, not executed. Instead of grepping Content.Location for "s3", the check
    #: verifies the Location downloads the version's own bytes.
    UPSTREAM_ARGV = (
        ("aws", "lambda", "list-layers", "--region", "$R", "--query", "Layers[].LayerName",
         "--output", "text"),
        ("aws", "lambda", "list-layer-versions", "--region", "$R", "--layer-name", "$NAME",
         "--query", "LayerVersions[0].Version", "--output", "text"),
        ("aws", "lambda", "get-layer-version", "--region", "$R", "--layer-name", "$NAME",
         "--version-number", "$VERSION", "--query", "LayerVersionArn", "--output", "text"),
        ("aws", "lambda", "get-layer-version", "--region", "$R", "--layer-name", "$NAME",
         "--version-number", "$VERSION", "--query", "Content.Location", "--output", "text"),
    )


def _solve(ctx, tok):
    """Run the call sequence over this run's layers; return (the derived answer, ops fired).

    Other layers may exist in the account, so the walk only considers this run's token.
    """
    lam = ctx.client("lambda")
    fired = []

    def op(name):
        if ("lambda", name) not in fired:
            fired.append(("lambda", name))

    op("ListLayers")
    names = []
    for page in lam.get_paginator("list_layers").paginate():
        names += [ly["LayerName"] for ly in page.get("Layers") or [] if ly["LayerName"].startswith(tok)]
    hosted, sha = [], None
    for name in sorted(names):
        op("ListLayerVersions")
        newest = lam.list_layer_versions(LayerName=name)["LayerVersions"][0]["Version"]
        op("GetLayerVersion")
        got = lam.get_layer_version(LayerName=name, VersionNumber=newest)
        body = _fetch(ctx, got["Content"]["Location"])
        if _b64_sha256(body) == got["Content"]["CodeSha256"]:
            hosted.append(got["LayerVersionArn"])
            sha = _b64_sha256(body)
    return {"walked": sorted(names), "s3_hosted": hosted, "downloaded_sha": sha}, tuple(fired)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution: the failing phase is prefixed to the exception message.

    An AssertionError stays an AssertionError; anything else keeps its original text.
    """

    def __init__(self, phases):
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name):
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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name, i, t0, verdict):
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self):
        """Printed from on_cleanup, so it survives a timeout."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _stack_status(ctx, stack):
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy(ctx, tok, archive):
    """Stage the asset and apply the template; register every undo before the work it undoes."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    s3, bucket = _bucket(ctx, versioned=True)
    key = f"assets/{hashlib.sha256(archive).hexdigest()}.zip"  # CDK names assets by content hash
    s3.put_object(Bucket=bucket, Key=key, Body=archive)
    stack = ctx.unique_name("sim2real-scn-e2elyr-stack-")

    def _delete():
        """Delete the stack; DeleteStack is documented idempotent, so a repeat call is a real,
        cheap re-check rather than a cached answer."""
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            return 1
        return 0 if _stack_status(ctx, stack) == "GONE" else 1

    def _delete_net():
        """The on_cleanup slot: same body, never raises, reports a leak on stderr."""
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    def _drop_asset():
        """Delete every version of the staged asset and the bucket; return how many versions remain."""
        for v in s3.list_object_versions(Bucket=bucket, Prefix=key).get("Versions") or []:
            s3.delete_object(Bucket=bucket, Key=key, VersionId=v["VersionId"])
        page = s3.list_object_versions(Bucket=bucket, Prefix=key)
        remaining = len((page.get("Versions") or []) + (page.get("DeleteMarkers") or []))
        if remaining == 0:
            s3.delete_bucket(Bucket=bucket)
        return remaining

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "LayerName", "ParameterValue": tok},
            {"ParameterKey": "AssetBucket", "ParameterValue": bucket},
            {"ParameterKey": "AssetKey", "ParameterValue": key},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "layer_arn": outs.get("S3LayerArnExport", ""), "destroy": _delete,
            "drop_asset": _drop_asset}


def _zip(files):
    """A deterministic-enough deflated zip of {name: text}, built in-process (no asset bucket)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _b64_sha256(data):
    """Lambda's CodeSha256 spelling: base64 of the raw SHA-256 digest, not hex."""
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _absent_error(fn):
    """The (error code, message) fn() raises; a success fails the check — for asserting an absence."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail with the last observation."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run one teardown step; an already-absent resource is fine, any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code == a or code.endswith(a) for a in _ABSENT_CODES):
            return
        raise RuntimeError(f"{what}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _bucket(ctx, *, region=None, versioned=False):
    """Create a uniquely named bucket in *region* (default ctx.region), register its emptying delete."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-lyr-")
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    kwargs = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=name, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return s3, name


def _drop_bucket(s3, name):
    """Delete every object version and delete marker, then the bucket."""
    def _do():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    _swallow(_do, f"bucket {name}")


def _fetch(ctx, url):
    """GET a presigned URL the API returned and return the body bytes.

    The URL is never printed: it carries a session token in its query string.
    """
    _url, _route = ctx.endpoint_route(url)
    with urllib.request.urlopen(urllib.request.Request(_url, headers=_route), timeout=60) as resp:  # noqa: S310 - URL from the API's answer
        return resp.read()

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
