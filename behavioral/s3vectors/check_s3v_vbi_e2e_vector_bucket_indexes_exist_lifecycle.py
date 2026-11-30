"""s3v-vbi-e2e-vector-bucket-indexes-exist-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "s3v-vbi-e2e-vector-bucket-indexes-exist-lifecycle"

#: Both `e2e` and `lifecycle`: the check lint's discriminator against shipped GROUPs that are plain
#: `lifecycle`. The leading `deploy` token makes the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is infrastructure OF the replay.
SERVICES = ["s3vectors"]

#: FIVE phases: `setup` is omitted (the deployed template seeds nothing on its own;
#: the estate is seeded only by `pre_invoke` below); `pre_invoke` puts three vectors into the first
#: index, replayed twice here to grade that the reset converges; `post_invoke` is omitted (there is
#: no hook to restore anything — the read that follows is introspection only).
PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3vectors-two-index-estate" / "template.json"

#: The declared stack wait, which lifts the suite's per-check budget past the 300 s light ceiling.
_STACK_DEADLINE_S = 600.0

#: ListVectors has been read-after-write consistent in every measured run; no document bounds it,
#: so every read of freshly written state polls to its condition.
_PROPAGATION_DEADLINE_S = 120.0

_DIM = 123

#: Seeded content for the first index.
_SEED = (
    {
        "key": "doc-001",
        "data": {"float32": [0.1] * 123},
        "metadata": {"category": "science", "title": "Quantum Computing Basics"},
    },
    {
        "key": "doc-002",
        "data": {"float32": [0.2] * 123},
        "metadata": {"category": "engineering", "title": "Bridge Design Patterns"},
    },
    {
        "key": "doc-003",
        "data": {"float32": [0.3] * 123},
        "metadata": {"category": "science", "title": "Neural Network Architectures"},
    },
)
_SEED_KEYS = sorted(v["key"] for v in _SEED)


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
    """Deploy a two-index CloudFormation estate, seed one index, derive counts and categories from
    live state, restore the baseline, then destroy against CloudFormation's own guarantee that a
    deleted stack stops describing its resources.
    """
    trajectory = _Trajectory
    s3v = ctx.client("s3vectors")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        outs = est["outputs"]
        bucket_out = outs.get("VectorBucketName", "")
        assert bucket_out.startswith("arn:") and bucket_out.endswith(f":bucket/{est['bucket']}"), (
            f"the output VectorBucketName is Ref of the bucket, which must be its ARN "
            f"ending in bucket/{est['bucket']}; got {bucket_out!r}"
        )
        for out_key, name in (("FirstVectorIndex", est["first"]), ("SecondVectorIndex", est["second"])):
            arn = outs.get(out_key, "")
            assert arn == f"{bucket_out}/index/{name}", (
                f"output {out_key} must be the index ARN {bucket_out}/index/{name}; got {arn!r}"
            )
            idx = s3v.get_index(indexArn=arn)["index"]
            got = (idx.get("dataType"), idx.get("dimension"), idx.get("distanceMetric"))
            assert got == ("float32", _DIM, "cosine"), (
                f"the deployed index {name!r} must carry the template's float32/{_DIM}/cosine; "
                f"got {got!r}"
            )
            assert (idx.get("encryptionConfiguration") or {}).get("sseType") == "AES256", (
                f"{name!r} must carry the bucket's AES256 SSE; got {idx.get('encryptionConfiguration')!r}"
            )
            assert _list_all(s3v, indexArn=arn) == [], f"a freshly deployed {name!r} must be empty"

    with j.phase("pre_invoke"):
        # A consumer of the deploy outputs recovers names by splitting on '/', never by storing
        # them separately. Run twice: the reset must converge, not append.
        bucket_name = bucket_out.split("/")[-1] if "arn:" in bucket_out else bucket_out
        first_raw = outs["FirstVectorIndex"]
        index_name = first_raw.split("/")[-1] if "arn:" in first_raw else first_raw
        assert (bucket_name, index_name) == (est["bucket"], est["first"]), (
            f"pre_invoke's ARN parsing must recover the deployed names {est['bucket']!r} and "
            f"{est['first']!r}; it recovered {bucket_name!r} and {index_name!r}"
        )
        for attempt in (1, 2):
            s3v.put_vectors(vectorBucketName=bucket_name, indexName=index_name,
                            vectors=[dict(v) for v in _SEED])
            listed = _poll(
                lambda: _list_all(s3v, indexArn=first_raw, returnMetadata=True),
                lambda vs: len(vs) >= len(_SEED),
                description=f"seed #{attempt} is listed",
            )
            assert sorted(v["key"] for v in listed) == _SEED_KEYS, (
                f"after seed #{attempt} the first index must hold exactly {_SEED_KEYS!r}; listed "
                f"{[v['key'] for v in listed]!r}"
            )
            assert {v["key"]: v.get("metadata") for v in listed} == {
                v["key"]: v["metadata"] for v in _SEED}, f"seed #{attempt} metadata: {listed!r}"
        assert _list_all(s3v, indexArn=outs["SecondVectorIndex"]) == [], (
            "pre_invoke seeds only the first index; the second must stay empty"
        )

    with j.phase("solve"):
        answer, fired = _solve(s3v, outs["FirstVectorIndex"], outs["SecondVectorIndex"])
        # The frozen sequence is GRADED.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The derivation stays live: every number below is computed from what ListVectors returned.
        assert answer["first_count"] == len(_SEED), (
            f"the first index must count {len(_SEED)} vectors; derived {answer['first_count']!r}"
        )
        assert sorted(answer["first_categories"]) == ["engineering", "science"], (
            f"the first index's distinct categories must be science and engineering, each once; "
            f"derived {answer['first_categories']!r}"
        )
        assert answer["second_count"] == 0, (
            f"the second index must count 0 vectors; derived {answer['second_count']!r}"
        )
        text = trajectory.ANSWER.format(**answer["fields"])
        assert outs["FirstVectorIndex"] in text and outs["SecondVectorIndex"] in text, (
            f"the composed answer must name both index ARNs; it reads {text!r}"
        )

    with j.phase("cleanup"):
        # Cosmetic for destroy (DeleteIndex takes its vectors with it), graded anyway: removing
        # the seeded keys must restore the deploy baseline, observable through the same listing the
        # solve used, and must not disturb the configuration.
        s3v.delete_vectors(indexArn=outs["FirstVectorIndex"], keys=list(_SEED_KEYS))
        left = _poll(
            lambda: _list_all(s3v, indexArn=outs["FirstVectorIndex"]),
            lambda vs: vs == [],
            description="the deleted vectors stop being listed",
        )
        assert left == [], f"after DeleteVectors the first index must be empty; listed {left!r}"
        again, _ = _solve(s3v, outs["FirstVectorIndex"], outs["SecondVectorIndex"])
        assert (again["first_count"], again["second_count"]) == (0, 0), (
            f"with the seed removed both indexes must count 0; derived {again!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Against CloudFormation's OWN guarantee, by stack NAME, never the data service's.
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        expected = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == expected, (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; "
            f"got {got!r}, expected {expected!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained plumbing =====
# The fixed read sequence the "solve" phase replays, as SDK operations rather than CLI argv;
# the argv below is kept only as a record of what that sequence derives.
class _Trajectory:
    #: Every call the trajectory issues, in order: ListVectors three times (count of the first
    #: index, categories of the first index, count of the second).
    OPS = (
        ("s3vectors", "ListVectors", "first"),
        ("s3vectors", "ListVectors", "first"),
        ("s3vectors", "ListVectors", "second"),
    )

    #: The equivalent CLI invocations; no step executes them.
    UPSTREAM_ARGV = (
        ("aws", "s3vectors", "list-vectors", "--region", "$REGION", "--index-arn", "$FIRST_INDEX_ARN",
         "--return-metadata", "--query", "length(vectors)", "--output", "text"),
        ("aws", "s3vectors", "list-vectors", "--region", "$REGION", "--index-arn", "$FIRST_INDEX_ARN",
         "--return-metadata", "--query", "vectors[].metadata.category", "--output", "text"),
        ("aws", "s3vectors", "list-vectors", "--region", "$REGION", "--index-arn", "$SECOND_INDEX_ARN",
         "--return-metadata", "--query", "length(vectors)", "--output", "text"),
    )

    #: The answer's shape.
    ANSWER = ("index {first} holds {first_count} vectors (categories: {categories}); "
              "index {second} holds {second_count}")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE, not a wrapper frame. An AssertionError stays an
    AssertionError (graded MISMATCH) and a non-assertion's original text is interpolated.
    """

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
        """Printed from on_cleanup, so it survives a timeout."""
        print(
            "  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
            flush=True,
        )
        if len(self.log) < len(self.phases):
            print(
                f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                f"(stopped in {self.cur!r})",
                flush=True,
            )


def _poll(probe, predicate, *, timeout_s=_PROPAGATION_DEADLINE_S, interval_s=2.0,
          description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check - for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _list_all(s3v, **kwargs) -> list[dict]:
    """Every vector ListVectors returns for the given addressing, following nextToken."""
    out: list[dict] = []
    token = None
    while True:
        kw = dict(kwargs)
        if token:
            kw["nextToken"] = token
        page = s3v.list_vectors(**kw)
        out += page.get("vectors") or []
        token = page.get("nextToken")
        if not token:
            return out


def _solve(s3v, first_arn: str, second_arn: str):
    """Replay the fixed trajectory; return (the derived answer, the calls it fired)."""
    fired: list[tuple[str, str, str]] = []

    def list_vectors(role: str, arn: str) -> list[dict]:
        fired.append(("s3vectors", "ListVectors", role))
        return _list_all(s3v, indexArn=arn, returnMetadata=True)

    first_count = len(list_vectors("first", first_arn))
    seen: list[str] = []
    for vec in list_vectors("first", first_arn):
        cat = (vec.get("metadata") or {}).get("category")
        if cat is not None and cat not in seen:  # first-seen order, like awk '!seen[$0]++'
            seen.append(cat)
    second_count = len(list_vectors("second", second_arn))
    fields = {"first": first_arn, "first_count": first_count, "categories": " and ".join(seen),
              "second": second_arn, "second_count": second_count}
    return ({"first_count": first_count, "first_categories": seen, "second_count": second_count,
             "fields": fields}, tuple(fired))


def _deploy(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-vbilc-")
    bucket = ctx.unique_name("sim2real-scn-vbilc-b-")
    first, second = "idx-first", "idx-second"
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body as destroy; a failed delete raises, so the runner
        records it in cleanup_detail instead of the leak reading as clean."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "VectorBucketName", "ParameterValue": bucket},
            {"ParameterKey": "FirstIndexName", "ParameterValue": first},
            {"ParameterKey": "SecondIndexName", "ParameterValue": second},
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
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE - read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": bucket, "first": first, "second": second,
            "outputs": outs, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
