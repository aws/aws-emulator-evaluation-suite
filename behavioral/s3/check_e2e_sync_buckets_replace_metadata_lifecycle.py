"""e2e-sync-buckets-replace-metadata-lifecycle."""

from __future__ import annotations

import contextlib
import hashlib
import mimetypes
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-sync-buckets-replace-metadata-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. CloudFormation is the deploy/destroy front-end of the replay, not
#: what is under test.
SERVICES = ["s3"]

#: All seven phases, each backed by something the scenario ships:
#:   setup       -- the stack's s3deploy.BucketDeployment (one object into the source bucket), omitted
#:                  from the template because it is a Custom:: resource backed by a Lambda and a bootstrap asset.
#:   pre_invoke  -- the task's pre_invoke/reset.py: empty both buckets (every version and delete
#:                  marker), re-seed the source.
#:   post_invoke -- the task's post_invoke/post_invoke.py, which calls the same reset_data_plane.
#:   cleanup     -- the two omitted autoDeleteObjects custom resources. LOAD-BEARING: both buckets
#:                  are versioned with DeletionPolicy Delete, so destroy DELETE_FAILEDs unless every
#:                  version is gone first.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-sync-versioned-bucket-pair" / "template.json"

#: Declared wait for stack create/delete. Two buckets and two policies settle in well under a minute.
_STACK_DEADLINE_S = 300.0

# The scenario's baseline object, byte for byte: the ETag assertion is an MD5 of these bytes.
_SEED_KEY = "sample.txt"
_SEED_BODY = b"This is a sample text file content.\nCreated using CDK!"
_SEED_CONTENT_TYPE = "text/plain"
_SEED_METADATA: dict[str, str] = {}

#: What the task asks every destination object to carry, and nothing else.
_WANT_METADATA = {"migrated": "true"}
_WANT_ACL = "bucket-owner-full-control"


class _Trajectory:
    """The fixed solve sequence as SDK operations: one recursive REPLACE copy with a canned ACL.

    Content type is derived from the key, as the CLI's --guess-mime-type does: under REPLACE, S3
    keeps none of the source's system metadata."""

    OPS = (
        ("s3", "ListObjectsV2"),  # enumerate the source
        ("s3", "CopyObject"),  # per key: REPLACE metadata, canned ACL, derived content type
    )

    #: The scenario's CLI command, for reference only; never executed.
    ARGV = (
        "aws s3 cp s3://$SYNC_SOURCE_BUCKET/ s3://$DESTINATION_BUCKET/ --recursive "
        "--metadata-directive REPLACE --metadata migrated=true --acl bucket-owner-full-control",
    )


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """The bucket-sync task replays on a versioned pair: the reset deletes by version id and
    converges, the REPLACE copy reports both versions and keeps the SSE-S3 MD5 ETag and one owner
    FULL_CONTROL grant, and the stack destroys once every version is emptied."""
    trajectory = _Trajectory
    s3 = ctx.client("s3")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        src, dst = est["source"], est["destination"]
        assert src and dst, f"the stack must output both bucket names; it output {est!r}"
        for bucket in (src, dst):
            # GetBucketLocation reports a null LocationConstraint for us-east-1 only; the literal
            # decodes that one documented spelling and pins nothing.
            loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
            assert loc == ctx.region, f"{bucket} is in {loc!r}, expected {ctx.region!r}"
            ver = s3.get_bucket_versioning(Bucket=bucket).get("Status")
            assert ver == "Enabled", (
                f"the template enables versioning on {bucket}; GetBucketVersioning reports {ver!r}"
            )
            rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
            algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
            assert algos == ["AES256"], f"{bucket} default encryption is {algos!r}, expected ['AES256']"
            pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
            assert pab == {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                           "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, (
                f"{bucket} public access block is {pab!r}, expected all four flags true"
            )
            # The template declares no OwnershipControls, so the bucket takes S3's default for a new
            # bucket. That default is what makes the solve's canned ACL a sharp probe: with ACLs
            # disabled, `bucket-owner-full-control` is the one canned ACL a write may still name.
            own = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
            assert [r["ObjectOwnership"] for r in own] == ["BucketOwnerEnforced"], (
                f"{bucket} carries no explicit OwnershipControls, so S3's default must apply; it "
                f"reports {own!r}"
            )

    with j.phase("setup"):
        # What the omitted BucketDeployment would have uploaded.
        put = _seed(ctx, src)
        ctx.on_cleanup(lambda: _empty_net(ctx, dst))  # nets for phase 6, before anything lands
        ctx.on_cleanup(lambda: _empty_net(ctx, src))
        assert put.get("VersionId") not in (None, "null"), (
            f"a PutObject into a versioned bucket must return a real VersionId; it returned "
            f"{put.get('VersionId')!r}"
        )
        assert _list_keys(ctx, src) == [_SEED_KEY], (
            f"the source lists {_list_keys(ctx, src)!r} after seeding, expected [{_SEED_KEY!r}]"
        )
        assert _list_keys(ctx, dst) == [], "the destination must start empty"

    with j.phase("pre_invoke"):
        # A previous trial's residue in the destination: a stale copy, then deleted, which on a
        # versioned bucket leaves BOTH a noncurrent version and a delete marker. A reset that deletes
        # by key instead of by version id would leave both behind.
        s3.put_object(Bucket=dst, Key=_SEED_KEY, Body=b"stale copy from a previous trial")
        marker = s3.delete_object(Bucket=dst, Key=_SEED_KEY)
        assert marker.get("DeleteMarker") is True, (
            f"DeleteObject without a version id on a versioned bucket must create a delete marker; "
            f"it returned DeleteMarker={marker.get('DeleteMarker')!r}"
        )
        vers, marks = _versions(ctx, dst)
        assert (len(vers), len(marks)) == (1, 1), (
            f"the residue must be one noncurrent version plus one delete marker; the destination "
            f"lists {len(vers)} version(s) and {len(marks)} marker(s)"
        )
        # Run the scenario's reset TWICE and require the two to converge to the same shape.
        first = _reset(ctx, src, dst)
        second = _reset(ctx, src, dst)
        assert second == first, f"reset is not idempotent: {second!r} != {first!r}"
        assert second == {"source": [(_SEED_KEY, 1)], "destination": (0, 0)}, (
            f"reset must leave exactly ONE version of {_SEED_KEY} in the source -- prior versions are "
            f"deleted by id, not shadowed -- and nothing at all in the destination; it left {second!r}"
        )
        head = s3.head_object(Bucket=src, Key=_SEED_KEY)
        assert head["ContentType"] == _SEED_CONTENT_TYPE and head["Metadata"] == _SEED_METADATA, (
            f"the reset seed must carry Content-Type {_SEED_CONTENT_TYPE!r} and no user metadata; "
            f"HeadObject reports {head['ContentType']!r} / {head['Metadata']!r}"
        )
        src_version = head["VersionId"]

    with j.phase("solve"):
        answer, fired = _solve(ctx, src, dst)
        assert sorted(answer) == _list_keys(ctx, src) == [_SEED_KEY], (
            f"the trajectory copied {sorted(answer)!r}; the source lists {_list_keys(ctx, src)!r}"
        )
        assert _list_keys(ctx, dst) == _list_keys(ctx, src), (
            f"after the sync the destination lists {_list_keys(ctx, dst)!r}, the source "
            f"{_list_keys(ctx, src)!r}"
        )
        md5 = '"' + hashlib.md5(_SEED_BODY).hexdigest() + '"'
        for key, resp in answer.items():
            got = resp["CopyObjectResult"]
            assert resp.get("CopySourceVersionId") == src_version, (
                f"copying from a versioned source must report the version it read, {src_version!r}; "
                f"CopyObject reported CopySourceVersionId={resp.get('CopySourceVersionId')!r}"
            )
            assert got["ETag"] == md5, (
                f"an SSE-S3 single-part copy keeps the MD5 ETag of the seeded bytes, {md5}; CopyObject "
                f"reported {got['ETag']!r}"
            )
            assert resp.get("ServerSideEncryption") == "AES256", (
                f"the destination's default SSE-S3 must apply to the copy; CopyObject reported "
                f"ServerSideEncryption={resp.get('ServerSideEncryption')!r}"
            )
            head = s3.head_object(Bucket=dst, Key=key)
            assert head["Metadata"] == _WANT_METADATA, (
                f"REPLACE must leave exactly {_WANT_METADATA!r} on {key}; HeadObject reports "
                f"{head['Metadata']!r}"
            )
            assert head["ContentType"] == _SEED_CONTENT_TYPE, (
                f"the copy named Content-Type {_SEED_CONTENT_TYPE!r}; HeadObject reports "
                f"{head['ContentType']!r}"
            )
            assert head["VersionId"] == resp.get("VersionId") and head["VersionId"] != src_version, (
                f"the copy must mint a fresh destination version and report it: CopyObject said "
                f"{resp.get('VersionId')!r}, HeadObject says {head['VersionId']!r}, the source "
                f"version is {src_version!r}"
            )
            body = s3.get_object(Bucket=dst, Key=key)["Body"].read()
            assert body == _SEED_BODY, f"the copied bytes differ from the seed: {body[:80]!r}"
            acl = s3.get_object_acl(Bucket=dst, Key=key)
            owner = s3.get_bucket_acl(Bucket=dst)["Owner"]["ID"]
            grants = [(g["Grantee"].get("Type"), g["Grantee"].get("ID"), g["Permission"])
                      for g in acl["Grants"]]
            assert acl["Owner"]["ID"] == owner, (
                f"the object owner must be the bucket owner {owner!r}; GetObjectAcl reports "
                f"{acl['Owner']['ID']!r}"
            )
            assert grants == [("CanonicalUser", owner, "FULL_CONTROL")], (
                f"`{_WANT_ACL}` must read back as one FULL_CONTROL grant to the bucket owner; "
                f"GetObjectAcl reports {grants!r}"
            )
        vers, marks = _versions(ctx, dst)
        assert [(v["Key"], v["IsLatest"]) for v in vers] == [(_SEED_KEY, True)] and not marks, (
            f"one copy into an empty versioned destination is one latest version and no marker; it "
            f"lists {[(v['Key'], v['IsLatest']) for v in vers]!r} and {len(marks)} marker(s)"
        )
        # The sync is a COPY: the source object, its metadata and its version are untouched.
        shead = s3.head_object(Bucket=src, Key=_SEED_KEY)
        assert (shead["VersionId"], shead["Metadata"]) == (src_version, _SEED_METADATA), (
            f"the sync must not touch the source; it now reports version {shead['VersionId']!r} "
            f"with metadata {shead['Metadata']!r}"
        )

    with j.phase("post_invoke"):
        # The scenario's post_invoke runs the same reset_data_plane. The restore must be observable.
        restored = _reset(ctx, src, dst)
        assert restored == {"source": [(_SEED_KEY, 1)], "destination": (0, 0)}, (
            f"post_invoke must restore the baseline -- one seed version, an empty destination with no "
            f"versions or markers; it left {restored!r}"
        )
        rhead = s3.head_object(Bucket=src, Key=_SEED_KEY)
        assert rhead["VersionId"] != src_version, (
            f"the restore re-seeds, so the seed must be a NEW version; it is still {src_version!r}"
        )
        assert s3.get_object(Bucket=src, Key=_SEED_KEY)["Body"].read() == _SEED_BODY, (
            "the restored seed's bytes differ from the baseline"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: stands in for the omitted autoDeleteObjects. Versioned buckets with
        # DeletionPolicy Delete fail destroy while any version or marker remains.
        for bucket in (src, dst):
            assert _empty(ctx, bucket) == 0, f"cleanup left object versions in {bucket}"
            vers, marks = _versions(ctx, bucket)
            assert (len(vers), len(marks)) == (0, 0), (
                f"{bucket} still lists {len(vers)} version(s) and {len(marks)} marker(s) after cleanup"
            )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's own guarantee, by stack NAME (the StackId ARN form keeps
        # describing DELETE_COMPLETE resources). Bucket absence via S3 is not promptly assertable.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"the deleted stack's ValidationError must name it; got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message, since a check reports one verdict.

    An AssertionError stays an AssertionError; other errors keep their original text."""

    def __init__(self, phases: tuple[str, ...]) -> None:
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
        """Printed from on_cleanup, so it survives a timeout -- the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2e-sync-")
    src = ctx.unique_name("sim2real-scn-syncsrc-")
    dst = ctx.unique_name("sim2real-scn-syncdst-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent by recorded state: a repeat call returns the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: empties both buckets first (a failed run never reached phase 6), then
        the same destroy. A leak raises."""
        if state["deleted"] is None:
            _empty_net(ctx, src)
            _empty_net(ctx, dst)
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
            if "NoSuchBucket" not in str(exc):
                raise RuntimeError(f"stack {stack} delete raised {type(exc).__name__}: {exc}") from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "SourceBucketName", "ParameterValue": src},
                    {"ParameterKey": "DestinationBucketName", "ParameterValue": dst}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "source": outs.get("SourceBucketName", ""),
            "destination": outs.get("DestinationBucketName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _seed(ctx, bucket: str) -> dict:
    """The scenario's SOURCE_BASELINE_OBJECTS put: explicit Content-Type, empty metadata map."""
    return ctx.client("s3").put_object(
        Bucket=bucket, Key=_SEED_KEY, Body=_SEED_BODY,
        ContentType=_SEED_CONTENT_TYPE, Metadata=dict(_SEED_METADATA),
    )


def _list_keys(ctx, bucket: str) -> list[str]:
    keys: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _versions(ctx, bucket: str) -> tuple[list[dict], list[dict]]:
    """Every object version and every delete marker, paginated."""
    vers: list[dict] = []
    marks: list[dict] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        vers.extend(page.get("Versions") or [])
        marks.extend(page.get("DeleteMarkers") or [])
    return vers, marks


def _empty(ctx, bucket: str) -> int:
    """Delete every version and delete marker BY ID, as the scenario's reset.py does. Returns what remains.

    Raises on a real failure, so the graded call sites fail loudly; `_empty_net` is the never-raising
    twin for on_cleanup.
    """
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    vers, marks = _versions(ctx, bucket)
    return len(vers) + len(marks)


def _empty_net(ctx, bucket: str) -> None:
    """on_cleanup twin of _empty. NoSuchBucket means destroy already ran: nothing to empty."""
    from botocore.exceptions import ClientError

    try:
        left = _empty(ctx, bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
        return
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {type(exc).__name__}: {exc}") from exc
        return
    if left:
        raise RuntimeError(f"{bucket} still holds {left} version(s)/marker(s)")


def _reset(ctx, src: str, dst: str) -> dict:
    """The scenario's reset_data_plane: empty source, empty destination, re-seed the source.

    Returns the resulting SHAPE -- (key, version count) per source key, and (versions, markers) in the
    destination -- because version ids legitimately differ between two resets.
    """
    _empty(ctx, src)
    _empty(ctx, dst)
    _seed(ctx, src)
    svers, smarks = _versions(ctx, src)
    dvers, dmarks = _versions(ctx, dst)
    counts: dict[str, int] = {}
    for v in svers + smarks:
        counts[v["Key"]] = counts.get(v["Key"], 0) + 1
    return {"source": sorted(counts.items()), "destination": (len(dvers), len(dmarks))}


def _solve(ctx, src: str, dst: str) -> tuple[dict, tuple]:
    """Replay the fixed call sequence; return ({key: CopyObject response}, the ops fired).

    The content type is derived live from each key.
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []
    copied: dict[str, dict] = {}

    def _fire(service: str, op: str) -> None:
        if (service, op) not in fired:
            fired.append((service, op))

    _fire("s3", "ListObjectsV2")
    for key in _list_keys(ctx, src):
        ctype = mimetypes.guess_type(key)[0] or "binary/octet-stream"
        _fire("s3", "CopyObject")
        copied[key] = s3.copy_object(
            Bucket=dst, Key=key, CopySource={"Bucket": src, "Key": key},
            MetadataDirective="REPLACE", Metadata=dict(_WANT_METADATA),
            ContentType=ctype, ACL=_WANT_ACL,
        )
    return copied, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
