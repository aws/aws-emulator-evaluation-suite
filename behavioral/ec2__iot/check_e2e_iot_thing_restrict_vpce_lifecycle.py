"""e2e-iot-thing-restrict-vpce-lifecycle."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import shutil
import ssl
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from behavioral_harness import tags


CHECK = "e2e-iot-thing-restrict-vpce-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from the ordinary CRUD round
#: trips whose GROUP merely contains `lifecycle`. The leading `deploy` token is what makes the check lint
#: require the deployments/ sibling and the destroy-before-apply ordering.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is exercised hard here, but as INFRASTRUCTURE of the
#: replay — the deploy and destroy front-end — not as the thing under test.
SERVICES = ["ec2", "iot"]

#: The phases this task ACTUALLY has, as a literal, each entered through a `with` block.
#: FOUR, not seven, and each omission is a fact about the task rather than a shortcut:
#:   * no `setup` — the task's two placeholders (ThingName, VPCEndpoint) are both PROPERTIES OF
#:     RESOURCES THE STACK CREATES, so they belong to `deploy`. There is no setup_*.py, no
#:     BucketDeployment and no other construct seeding state this task consumes.
#:   * no `pre_invoke` — the task has no state to reset before the solve, so a reset phase would
#:     assert something the task never claims.
#:   * no `cleanup` — the teardown that GATES destroy is post_invoke itself: an AWS::IoT::Thing
#:     cannot be deleted while a principal is attached (measured: DeleteThing raises
#:     InvalidRequestException), so phase 3 is what makes phase 4 possible. A separate cleanup phase
#:     would be padding around work already done.
PHASES = ("deploy", "solve", "post_invoke", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "iot-vpce-thing" / "template.json"

_STACK_POLL_S = 900.0
_TEARDOWN_POLL_S = 600.0  # bounded by this suite's cleanup budget (ec2: 600s) — the on_cleanup net
#: Measured on real AWS: deleting a stack whose interface VPC endpoint still holds an ENI can clear
#: _TEARDOWN_POLL_S by itself, so the GRADED call (run from the body, not the cleanup net) gets the
#: suite's own budget instead of the cleanup net's narrower one.
_DESTROY_PHASE_POLL_S = 1500.0


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Deploys a VPC-endpoint-restricted IoT thing, solves it, rolls back, and destroys it.

    Each phase asserts behaviour a CREATE_COMPLETE stack can't show: the endpoint works, the policy
    pins the endpoint id CloudFormation actually minted, and the restriction holds on the data plane.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    workdir = tempfile.mkdtemp(prefix="sim2real-scn-iot-e2e-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        thing = est["thing"]
        vpce_id = est["vpce"]
        assert thing == est["thing_param"], (
            f"the stack's ThingName output is {thing!r} but the template was given "
            f"{est['thing_param']!r} — Ref on an AWS::IoT::Thing resolves to the thing's name"
        )
        assert vpce_id.startswith("vpce-"), (
            f"the stack's VPCEndpoint output is {vpce_id!r}, which is not a VPC endpoint id"
        )
        assert est["service_name"] == f"com.amazonaws.{ctx.region}.iot.data", (
            f"the Fn::Sub over AWS::Region produced service name {est['service_name']!r}, expected "
            f"'com.amazonaws.{ctx.region}.iot.data'"
        )
        # The estate is FUNCTIONAL, not merely CREATE_COMPLETE: the thing resolves and the endpoint
        # is available, ipv4, private-DNS-free and holding one ENI in the deployed subnet.
        described_thing = ctx.client("iot").describe_thing(thingName=thing)
        assert described_thing["thingName"] == thing, (
            f"DescribeThing returned {described_thing!r} for the deployed thing {thing!r}"
        )
        endpoint = _poll(
            lambda: ctx.client("ec2").describe_vpc_endpoints(
                VpcEndpointIds=[vpce_id])["VpcEndpoints"][0],
            lambda e: e["State"] != "pending",
            timeout_s=_STACK_POLL_S, interval_s=5.0,
            description=f"vpc endpoint {vpce_id} left 'pending'",
        )
        assert endpoint["State"] == "available", (
            f"the deployed endpoint {vpce_id} is in state {endpoint['State']!r}, not 'available' — "
            f"a CREATE_COMPLETE stack whose endpoint never came up is not a working estate"
        )
        assert endpoint["ServiceName"] == est["service_name"], (
            f"the deployed endpoint serves {endpoint['ServiceName']!r}, expected "
            f"{est['service_name']!r}"
        )
        assert endpoint.get("IpAddressType") == "ipv4", (
            f"the endpoint's address family is {endpoint.get('IpAddressType')!r}; the stack "
            f"pins IPv4 and the deployed subnet offers nothing else, so the DEPLOYED value must be "
            f"ipv4 even though AWS::EC2::VPCEndpoint cannot declare it"
        )
        assert endpoint["PrivateDnsEnabled"] is False, (
            f"the endpoint reports PrivateDnsEnabled {endpoint['PrivateDnsEnabled']!r}; iot.data "
            f"publishes no private DNS name"
        )
        assert endpoint["SubnetIds"] == [est["subnet"]], (
            f"the endpoint is in subnets {endpoint['SubnetIds']!r}, expected [{est['subnet']!r}]"
        )
        assert len(endpoint["NetworkInterfaceIds"]) == 1, (
            f"one subnet means one ENI; the endpoint reports {endpoint['NetworkInterfaceIds']!r}"
        )

    with j.phase("solve"):
        made = _Solved(ctx, thing)
        ctx.on_cleanup(made.rollback)  # net for phase 3, BEFORE anything is created
        fired = made.solve(trajectory, vpce_id, workdir)
        # The frozen sequence is GRADED: these four operations were sufficient and
        # nothing outside them was needed. Recording each op as it fires is what makes that claim
        # falsifiable — passing the frozen tuple in and never reading it is decoration.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )

        iot = ctx.client("iot")
        # The policy is attached to the thing: it resolves from the
        # thing through its principal.
        principals = iot.list_thing_principals(thingName=thing)["principals"]
        assert principals == [made.cert_arn], (
            f"the thing's principals are {principals!r}, expected [{made.cert_arn!r}]"
        )
        attached = [p["policyName"]
                    for p in iot.list_attached_policies(target=made.cert_arn)["policies"]]
        assert attached == [made.policy], (
            f"the thing's principal carries policies {attached!r}, expected [{made.policy!r}]"
        )

        # The policy restricts to the endpoint — and the DERIVATION is what is
        # graded: the condition value must be the id CloudFormation minted, not a frozen string.
        effective = iot.get_effective_policies(
            principal=made.cert_arn, thingName=thing)["effectivePolicies"]
        assert len(effective) == 1, (
            f"expected exactly one effective policy, got "
            f"{[p.get('policyName') for p in effective]!r}"
        )
        document = json.loads(effective[0]["policyDocument"])
        statements = document["Statement"]
        assert len(statements) == 1, (
            f"the solved policy should carry one statement, got "
            f"{[s.get('Sid') for s in statements]!r}"
        )
        statement = statements[0]
        assert statement["Condition"]["StringEquals"]["aws:SourceVpce"] == vpce_id, (
            f"the policy pins aws:SourceVpce to "
            f"{statement['Condition']['StringEquals'].get('aws:SourceVpce')!r}, but the endpoint "
            f"the stack created is {vpce_id!r}"
        )
        assert sorted(statement["Action"]) == sorted(trajectory.ACTIONS), (
            f"the policy grants {sorted(statement['Action'])!r}, expected the task's four actions "
            f"{sorted(trajectory.ACTIONS)!r}"
        )

        # The policy has no unrestricted Allow: no Allow on a data-plane
        # action escapes the condition, which is what would nullify the restriction.
        unrestricted = [
            s.get("Sid") for s in statements
            if (s.get("Effect") == "Allow"
                and set(_as_list(s.get("Action"))) & set(trajectory.ACTIONS)
                and not (s.get("Condition") or {}).get("StringEquals", {}).get("aws:SourceVpce"))
        ]
        assert unrestricted == [], (
            f"statements {unrestricted!r} allow a data-plane action with no aws:SourceVpce pin, "
            f"which nullifies the restriction because IoT unions its allows"
        )

        # The restriction is real, not textual: the authorizer names the key it cannot satisfy, and
        # the data plane refuses a publish made from outside the endpoint.
        result = iot.test_authorization(
            principal=made.cert_arn,
            authInfos=[{"actionType": "PUBLISH",
                        "resources": [f"arn:aws:iot:{ctx.region}:{est['account']}:topic/"
                                      f"sim2real/scn/e2e"]}],
        )["authResults"][0]
        assert result["authDecision"] == "IMPLICIT_DENY", (
            f"TestAuthorization decided {result['authDecision']!r} for the pinned policy: {result!r}"
        )
        assert result["missingContextValues"] == ["aws:SourceVpce"], (
            f"the authorizer reported missingContextValues {result['missingContextValues']!r}, "
            f"expected exactly ['aws:SourceVpce']"
        )
        status, body = _publish(ctx, est["data_host"], made.cert_file, made.key_file,
                                "sim2real/scn/e2e")
        assert status == 403, (
            f"a publish over mutual TLS from outside {vpce_id} returned HTTP {status} ({body!r}); "
            f"expected 403 — the solved restriction must be enforced, not merely written down"
        )
        refusal = json.loads(body)
        assert refusal.keys() == {"message", "traceId"}, (
            f"the 403 body {refusal!r} has unexpected keys; expected exactly 'message' and 'traceId'"
        )
        assert refusal["message"] is None, (
            f"the 403 body's message was {refusal['message']!r}, expected null"
        )
        assert isinstance(refusal["traceId"], str) and re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", refusal["traceId"]
        ), f"the 403 body's traceId was {refusal['traceId']!r}, expected a UUID-shaped string"

    with j.phase("post_invoke"):
        # The rollback, reimplemented under ctx. LOAD-BEARING: CloudFormation cannot delete the
        # AWS::IoT::Thing while a principal is attached, so phase 4 DELETE_FAILEDs without this.
        made.rollback()
        iot = ctx.client("iot")
        left = iot.list_thing_principals(thingName=thing)["principals"]
        assert left == [], (
            f"the thing still has principals {left!r} after post_invoke — the rollback is not "
            f"observable, and the stack delete in phase 4 will fail on it"
        )
        code, message = _absent(lambda: iot.get_policy(policyName=made.policy))
        assert (code, message) == ("ResourceNotFoundException", "Policy default version not found"), (
            f"the policy {made.policy!r} still resolves after post_invoke (got {code!r}: {message!r})"
        )
        code, message = _absent(lambda: iot.describe_certificate(certificateId=made.cert_id))
        assert (code, message) == (
            "ResourceNotFoundException", f"CertificateId {made.cert_id} does not exist"
        ), (
            f"the certificate {made.cert_id!r} still resolves after post_invoke "
            f"(got {code!r}: {message!r})"
        )
        # The thing itself is a PRECONDITION resource: the rollback must leave it alone.
        assert iot.describe_thing(thingName=thing)["thingName"] == thing, (
            f"post_invoke deleted the precondition thing {thing!r}, which the stack owns"
        )

    with j.phase("destroy"):
        est["destroy"](timeout_s=_DESTROY_PHASE_POLL_S)
        # Asserted against CloudFormation's OWN guarantee. A deleted stack no longer describes
        # its resources, and that IS what "the stack was destroyed" means; asking the owning data
        # service instead measures that service's eventual consistency, not the teardown.
        code, message = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert (code, message) == (
            "ValidationError", f"Stack with id {est['stack']} does not exist"
        ), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}: {message!r}) — the delete did not release them"
        )
        est["destroy"]()  # a second destroy must be a clean no-op


# The sequence is FROZEN and GRADED: `run()` records each op as it fires and asserts the fired
# tuple equals OPS, so an extra or reordered call fails rather than passing unnoticed.
#
# Frozen as SDK operation names, not CLI argv: the same `aws iot create-policy` emits different
# bytes across CLI versions, so freezing argv would freeze the toolchain too.
#
# `policy_document` is a FUNCTION, not a frozen string: the condition's value is the id of a VPC
# endpoint that does not exist until the deploy phase runs, so freezing the derived document would
# turn the derivation under test into a constant that passes against a wrong stack output.
class _Trajectory:
    """The fixed operation sequence, grouped under one name so the check reads `trajectory.<NAME>`."""

    #: The four data-plane actions the task's instruction names, in the order the solution fires.
    ACTIONS = ("iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive")

    #: The sequence the reference solution fires, in order.
    OPS = ("CreatePolicy", "CreateKeysAndCertificate", "AttachPolicy", "AttachThingPrincipal")

    @staticmethod
    def policy_document(vpce_id: str) -> str:
        """The policy the solution writes, its condition value derived from the deployed endpoint id."""
        return json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "AllowDataPlaneViaVPCE",
                "Effect": "Allow",
                "Action": list(_Trajectory.ACTIONS),
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceVpce": vpce_id}},
            }],
        })


# ===== helpers (self-contained) =====
class _PhaseError(RuntimeError):
    """A non-assertion failure, re-raised with the phase prefixed INTO the message."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries, so a frame is lost. Two rules the wrapper must not break — an
    AssertionError stays an AssertionError (the runner grades those MISMATCH and everything else
    ERROR), and a non-assertion's original text is interpolated, because the "emulator never came up"
    signal is derived from the detail string.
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
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


class _Solved:
    """What the trajectory creates, and the ONE function that rolls it back.

    `rollback()` is idempotent-once by STATE: graded in phase 3 on the happy path, and registered
    as the on_cleanup net for a run that dies before reaching it.
    """

    def __init__(self, ctx, thing: str) -> None:
        self.ctx, self.thing = ctx, thing
        self.policy = self.cert_arn = self.cert_id = ""
        self.cert_file = self.key_file = ""
        self._done = False

    def solve(self, trajectory, vpce_id: str, workdir: str) -> tuple[str, ...]:
        """Fire the fixed operation sequence, recording each operation as it happens."""
        iot = self.ctx.client("iot")
        fired: list[str] = []

        self.policy = self.ctx.unique_name("sim2real-scn-e2e-iotpol-")
        iot.create_policy(policyName=self.policy,
                          policyDocument=trajectory.policy_document(vpce_id))
        fired.append("CreatePolicy")

        cert = iot.create_keys_and_certificate(setAsActive=True)
        fired.append("CreateKeysAndCertificate")
        self.cert_arn, self.cert_id = cert["certificateArn"], cert["certificateId"]
        self.cert_file = os.path.join(workdir, "device.pem")
        self.key_file = os.path.join(workdir, "device.key")
        with open(self.cert_file, "w", encoding="utf-8") as fh:
            fh.write(cert["certificatePem"])
        with open(self.key_file, "w", encoding="utf-8") as fh:
            fh.write(cert["keyPair"]["PrivateKey"])
        os.chmod(self.key_file, 0o600)

        iot.attach_policy(policyName=self.policy, target=self.cert_arn)
        fired.append("AttachPolicy")
        iot.attach_thing_principal(thingName=self.thing, principal=self.cert_arn)
        fired.append("AttachThingPrincipal")
        return tuple(fired)

    def rollback(self) -> None:
        """Detach and delete everything solve created; leave the thing alone.

        Runs every step even if one fails, then raises naming every failure — called both as the
        graded phase-3 call and, LOAD-BEARING, as the on_cleanup net for a run that dies mid-solve
        and would otherwise leave a principal attached that blocks the stack's thing delete.
        """
        if self._done:
            return
        from botocore.exceptions import ClientError

        iot = self.ctx.client("iot")
        failures: list[str] = []

        def _step(label: str, fn) -> None:
            try:
                fn()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    failures.append(f"{label}: {exc}")
            except Exception as exc:  # noqa: BLE001 - run every step before raising
                failures.append(f"{label}: {exc}")

        if self.cert_arn:
            for policy in iot.list_attached_policies(target=self.cert_arn).get("policies") or []:
                _step(f"detach {policy['policyName']}",
                      lambda p=policy: iot.detach_policy(policyName=p["policyName"],
                                                         target=self.cert_arn))
            _step("detach principal",
                  lambda: iot.detach_thing_principal(thingName=self.thing, principal=self.cert_arn))
            _step("deactivate certificate",
                  lambda: iot.update_certificate(certificateId=self.cert_id, newStatus="INACTIVE"))
            _step("delete certificate",
                  lambda: iot.delete_certificate(certificateId=self.cert_id, forceDelete=True))
        if self.policy:
            for version in iot.list_policy_versions(
                    policyName=self.policy).get("policyVersions") or []:
                if not version.get("isDefaultVersion"):
                    _step(f"delete policy version {version['versionId']}",
                          lambda v=version: iot.delete_policy_version(
                              policyName=self.policy, policyVersionId=v["versionId"]))
            _step(f"delete policy {self.policy}", lambda: iot.delete_policy(policyName=self.policy))

        if failures:
            raise RuntimeError(f"{len(failures)} rollback step(s) failed: {'; '.join(failures)}")
        self._done = True


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-scn-e2e-iot-")
    thing_param = ctx.unique_name("sim2real-scn-e2e-thing-")
    service = f"com.amazonaws.{ctx.region}.iot.data"
    state = {"deleted": None}

    def _delete(timeout_s: float = _TEARDOWN_POLL_S) -> int:
        """Idempotent-once by STATE: delete the stack and poll to GONE, raising if it does not.

        Doubles as the on_cleanup net for a run that dies before reaching the graded destroy, which
        is why its default timeout is the net's narrower one; the graded phase passes its own.
        """
        if state["deleted"] == 0:
            return 0
        cfn.delete_stack(StackName=stack)
        _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
              timeout_s=timeout_s, interval_s=10.0,
              description=f"stack {stack} deleted")
        status = _stack_status(ctx, stack)
        if status != "GONE":
            raise AssertionError(f"stack {stack} reached {status!r}, not deleted")
        state["deleted"] = 0
        return 0

    # The availability zone is derived, never hardcoded: an interface endpoint service is not offered
    # in every zone, and a zone NAME is a per-account alias for a different physical zone elsewhere.
    # CDK resolves this at synth time via lookupSupportedAzs and caches it; this check has no such
    # cache and resolves it at run time instead.
    offered = set(ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-name", "Values": [service]}]
    )["ServiceDetails"][0]["AvailabilityZones"])
    usable = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"] if z["ZoneName"] in offered
    )
    assert usable, (
        f"no available availability zone offers {service!r}; offered zones were {sorted(offered)!r}"
    )

    ctx.on_cleanup(_delete)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "ThingName", "ParameterValue": thing_param},
            {"ParameterKey": "SubnetAvailabilityZone", "ParameterValue": usable[0]},
        ],
        Tags=[{"Key": "sim2real", "Value": "streaming-and-iot"}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE means a
    # ROLLBACK_COMPLETE stack burns the whole budget and reports a timeout instead of the status that
    # explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "ROLLBACK_IN_PROGRESS", "GONE"),
        timeout_s=_STACK_POLL_S, interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE: "
        f"{_failed_resources(ctx, stack)!r}"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert sorted(outs) == ["IotDataServiceName", "SubnetId", "ThingName", "VPCEndpoint", "VpcId"], (
        f"the stack exported {sorted(outs)!r}; every one of the five outputs is read below"
    )
    return {
        "stack": stack, "thing": outs["ThingName"], "thing_param": thing_param,
        "vpce": outs["VPCEndpoint"], "vpc": outs["VpcId"], "subnet": outs["SubnetId"],
        "service_name": outs["IotDataServiceName"],
        "account": ctx.client("sts").get_caller_identity()["Account"],
        "data_host": ctx.client("iot").describe_endpoint(
            endpointType="iot:Data-ATS")["endpointAddress"],
        "destroy": _delete,
    }


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _failed_resources(ctx, stack: str) -> list[str]:
    """The resources whose status explains a failed stack — quoted into the assertion message."""
    try:
        events = ctx.client("cloudformation").describe_stack_events(StackName=stack)["StackEvents"]
    except Exception as exc:  # noqa: BLE001 - diagnostics must not mask the assertion
        return [f"could not read stack events: {exc}"]
    return [f"{e.get('LogicalResourceId')}: {e.get('ResourceStatus')} "
            f"{e.get('ResourceStatusReason', '')}".strip()
            for e in events if "FAILED" in (e.get("ResourceStatus") or "")][:5]


def _publish(ctx, host: str, cert_file: str, key_file: str, topic: str) -> tuple[int, bytes]:
    """POST /topics/<topic> over mutual TLS on 8443, routed through ctx. Returns (status, body).

    A transport failure is an AssertionError naming the host: an unreachable data plane is a fidelity
    gap, and reporting it as anything but a failure would hide it.
    """
    context = ssl.create_default_context()
    context.load_cert_chain(cert_file, key_file)
    conn = None
    try:
        # tls: mutual-TLS publish on 8443 with the thing's own certificate is the subject
        url = ctx.endpoint_url(host, aws_port=8443)
        parsed = urlsplit(url)
        conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443,
                                           context=context, timeout=30)
        conn.request("POST", f"/topics/{topic}?qos=1", body=b'{"e2e":1}',
                     headers={"content-type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read()[:400]
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise AssertionError(
            f"the IoT data plane at {host}:8443 could not be reached over mutual TLS: "
            f"{type(exc).__name__}: {exc}"
        ) from exc
    finally:
        if conn is not None:
            conn.close()


def _as_list(value) -> list:
    """One Action or many, normalised — an IoT policy statement accepts either spelling."""
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
