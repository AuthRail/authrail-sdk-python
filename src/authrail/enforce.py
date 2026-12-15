"""Enforce permission, one-use approval and execution recording at a protected callback."""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
import weakref
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import TracebackType
from typing import Literal, Self, cast
from urllib.parse import urlencode
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._data import DataSourceBinding
from ._protocol import (
    MAX_VALUE,
    ConfigurationChangedError,
    encode_input,
    parse_object,
    snapshot,
    valid_provider_reference,
)
from .guard import GuardHandler, GuardProcessing, process_guard, registered_handlers
from .models import ModelsClient
from .observe import _REF, _UUID, AsyncObserveClient, _matches
from .types import (
    AuthRailError,
    Decision,
    JSONObject,
    Operation,
    Phase,
    PreparedCall,
    TrajectoryMigration,
    TrajectorySession,
)

ExecutionEvent = Literal[
    "started", "succeeded", "failed", "unknown", "reconciled_succeeded", "reconciled_failed"
]


@dataclass(frozen=True)
class ExecutionContext:
    """Persist with the provider request so uncertain effects can be reconciled by the same key."""

    action_id: str
    attempt_id: str
    permit_id: str | None
    input_sha256: str
    provider_idempotency_key: str
    traceparent: str | None = None

    def as_dict(self) -> JSONObject:
        return {
            "actionId": self.action_id,
            "attemptId": self.attempt_id,
            "permitId": self.permit_id,
            "inputSha256": self.input_sha256,
            "providerIdempotencyKey": self.provider_idempotency_key,
            "traceparent": self.traceparent,
        }

    @classmethod
    def from_dict(cls, value: JSONObject) -> ExecutionContext:
        """Restore only from the application's protected recovery storage."""
        data = parse_object(snapshot(value))
        if set(data) != {
            "actionId",
            "attemptId",
            "permitId",
            "inputSha256",
            "providerIdempotencyKey",
            "traceparent",
        }:
            raise AuthRailError("Invalid execution recovery context")
        context = cls(
            cast(str, data["actionId"]),
            cast(str, data["attemptId"]),
            cast(str | None, data["permitId"]),
            cast(str, data["inputSha256"]),
            cast(str, data["providerIdempotencyKey"]),
            cast(str | None, data["traceparent"]),
        )
        _validate_execution(context)
        return context


@dataclass(frozen=True)
class ApprovalStatus:
    """Durable review state and whether its facts/permission need refreshing."""

    action_id: str
    approval_request_id: str
    state: str
    requires_refresh: bool
    expires_at: str


@dataclass(frozen=True)
class ApprovalContinuation:
    """Exact waiting call and decision; encrypt and tenant-scope this application-owned state."""

    organisation_id: str
    deployment_id: str
    call: PreparedCall = field(repr=False)
    decision: Decision = field(repr=False)
    original_arguments: bytes | None = field(default=None, repr=False)

    def as_dict(self) -> JSONObject:
        return {
            "formatVersion": 1,
            "organisationId": self.organisation_id,
            "deploymentId": self.deployment_id,
            "actionKey": self.call.action_key,
            "traceparent": self.call.traceparent,
            "call": self.call.as_dict(),
            "decision": self.decision.as_dict(),
            **(
                {"originalArguments": parse_object(self.original_arguments)}
                if self.original_arguments is not None
                else {}
            ),
        }

    @classmethod
    def from_dict(cls, value: JSONObject) -> ApprovalContinuation:
        """Restore saved state; permission is still verified when the SDK claims a permit."""
        data = parse_object(snapshot(value, 256 * 1024))
        if (
            set(data) - {"originalArguments"}
            != {
                "formatVersion",
                "organisationId",
                "deploymentId",
                "actionKey",
                "traceparent",
                "call",
                "decision",
            }
            or type(data["formatVersion"]) is not int
            or data["formatVersion"] != 1
            or not _matches(_UUID, data["organisationId"])
            or not _matches(_UUID, data["deploymentId"])
            or not _matches(_REF, data["actionKey"])
            or type(data["call"]) is not dict
            or type(data["decision"]) is not dict
        ):
            raise AuthRailError("Invalid saved approval continuation")
        call_data = data["call"]
        decision_data = data["decision"]
        request_id = call_data.get("requestId")
        if not _matches(_UUID, request_id) or decision_data.get("requestId") != request_id:
            raise AuthRailError("Approval continuation request mismatch")
        call = PreparedCall(
            cast(str, request_id),
            cast(str, data["actionKey"]),
            cast(str | None, data["traceparent"]),
            snapshot(call_data),
        )
        decision = Decision(
            call.request_id,
            cast(str, decision_data.get("outcome")),
            cast(str, decision_data.get("coverage")),
            cast(str | None, decision_data.get("recordingStatus")),
            cast(str | None, decision_data.get("actionId")),
            snapshot(decision_data),
        )
        return cls(
            cast(str, data["organisationId"]),
            cast(str, data["deploymentId"]),
            call,
            decision,
            snapshot(cast(JSONObject, data["originalArguments"]))
            if "originalArguments" in data
            else None,
        )


class EnforceBlockedError(AuthRailError):
    """No permission at this phase; a result-phase block cannot undo an earlier effect."""

    def __init__(
        self,
        phase: Phase,
        effect_may_have_occurred: bool,
        decision: Decision | None = None,
        approval_continuation: ApprovalContinuation | None = None,
    ) -> None:
        super().__init__(f"AuthRail blocked the {phase}")
        self.phase = phase
        self.effect_may_have_occurred = effect_may_have_occurred
        self.decision = decision
        self.approval_continuation = approval_continuation


class EnforceOutcomeUnknownError(AuthRailError):
    """Execution ownership or outcome is uncertain; retain recovery and never retry blindly."""

    effect_may_have_occurred = True

    def __init__(self, recovery: ExecutionContext, decision: Decision) -> None:
        super().__init__("Protected operation outcome is unknown; reconcile before retrying")
        self.recovery = recovery
        self.call_decision = decision


@dataclass(frozen=True)
class ExecutionReceipt:
    """Acknowledged execution state; it remains the application's assertion about its effect."""

    receipt_id: str
    state: str
    replayed: bool


@dataclass(frozen=True)
class EnforceResult:
    """A released result with separate call/result decisions and recovery identity."""

    result: JSONObject = field(repr=False)
    call_decision: Decision
    result_decision: Decision
    execution: ExecutionContext


Executor = Callable[[JSONObject, ExecutionContext], Awaitable[JSONObject]]
ExecutionCheckpoint = Callable[[ExecutionContext], Awaitable[None]]
ReleasedResultCheckpoint = Callable[[ExecutionContext, JSONObject], Awaitable[None]]


def _permitted(decision: Decision) -> bool:
    value = decision.as_dict()
    return (
        value.get("mode") == "enforce"
        and value.get("enforced") is False
        and decision.coverage == "evaluated"
        and decision.outcome == "allow"
        and decision.recording_status == "retained"
        and value.get("reportReplayed") is False
        and _matches(_UUID, decision.action_id)
    )


def _approval(decision: Decision) -> bool:
    value = decision.as_dict()
    return (
        value.get("mode") == "enforce"
        and value.get("enforced") is False
        and decision.coverage == "evaluated"
        and decision.outcome == "approval_required"
        and decision.recording_status == "retained"
        and value.get("reportReplayed") is False
        and _matches(_UUID, decision.action_id)
        and _matches(_UUID, value.get("approvalRequestId"))
    )


def _validate_execution(context: ExecutionContext) -> None:
    if (
        not _matches(_UUID, context.action_id)
        or not _matches(_UUID, context.attempt_id)
        or (context.permit_id is not None and not _matches(_UUID, context.permit_id))
        or type(context.input_sha256) is not str
        or re.fullmatch(r"[0-9a-f]{64}", context.input_sha256) is None
        or not _matches(_REF, context.provider_idempotency_key)
    ):
        raise AuthRailError("Invalid execution recovery identity")


class AsyncEnforceClient:
    """Run only after retained permission and a fresh execution-start acknowledgement."""

    def __init__(
        self,
        *,
        sidecar_url: str,
        adapter_token: str,
        organisation_id: str,
        deployment_id: str,
        executor_private_key: bytes | Ed25519PrivateKey,
        transport: httpx.AsyncBaseTransport | None = None,
        guard_handlers: Sequence[GuardHandler] | None = None,
        data_sources: Sequence[DataSourceBinding] | None = None,
    ) -> None:
        self._sidecar = AsyncObserveClient(
            sidecar_url=sidecar_url,
            adapter_token=adapter_token,
            organisation_id=organisation_id,
            deployment_id=deployment_id,
            executor_private_key=executor_private_key,
            transport=transport,
            data_sources=data_sources,
        )
        self._organisation_id = organisation_id
        self._deployment_id = deployment_id
        self._guard_processing = True
        self._handlers = registered_handlers(guard_handlers)
        self._pending: weakref.WeakKeyDictionary[
            EnforceBlockedError, tuple[ApprovalContinuation, Executor]
        ] = weakref.WeakKeyDictionary()

    @classmethod
    async def connect(
        cls,
        *,
        sidecar_url: str,
        adapter_token: str,
        executor_private_key: bytes | Ed25519PrivateKey,
        transport: httpx.AsyncBaseTransport | None = None,
        guard_handlers: Sequence[GuardHandler] | None = None,
        data_sources: Sequence[DataSourceBinding] | None = None,
    ) -> Self:
        """Bind identity from the local sidecar's current verified Rails."""
        handlers = registered_handlers(guard_handlers)
        sidecar = await AsyncObserveClient.connect(
            sidecar_url=sidecar_url,
            adapter_token=adapter_token,
            executor_private_key=executor_private_key,
            transport=transport,
            data_sources=data_sources,
        )
        client = cls.__new__(cls)
        client._sidecar = sidecar
        client._organisation_id = sidecar._organisation_id
        client._deployment_id = sidecar._deployment_id
        client._guard_processing = True
        client._handlers = handlers
        client._pending = weakref.WeakKeyDictionary()
        return client

    @property
    def models(self) -> ModelsClient:
        return self._sidecar.models

    async def admit_trajectory_session(
        self, principal_id: str, session_id: str
    ) -> TrajectorySession:
        return await self._sidecar.admit_trajectory_session(principal_id, session_id)

    async def retire_trajectory_session(self, session: TrajectorySession) -> None:
        await self._sidecar.retire_trajectory_session(session)

    async def migrate_legacy_trajectory_sessions(self) -> TrajectoryMigration:
        return await self._sidecar.migrate_legacy_trajectory_sessions()

    async def __aenter__(self) -> AsyncEnforceClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the application's local connections after in-flight workflows finish."""
        await self._sidecar.aclose()

    async def enforce(
        self,
        operation: Operation,
        arguments: JSONObject,
        execute: Executor,
        *,
        execution_checkpoint: ExecutionCheckpoint | None = None,
        released_result_checkpoint: ReleasedResultCheckpoint | None = None,
    ) -> EnforceResult:
        """Check the call, retain its start, invoke once, then check the returned result."""
        if (
            not callable(execute)
            or execution_checkpoint is not None
            and not callable(execution_checkpoint)
            or released_result_checkpoint is not None
            and not callable(released_result_checkpoint)
        ):
            raise AuthRailError("A protected async function is required")
        try:
            call = self._sidecar.prepare(operation, arguments)
            original_arguments = snapshot(cast(JSONObject, call.as_dict()["arguments"]))
            call, decision = await self._check_call(call, parse_object(original_arguments))
        except Exception:
            raise EnforceBlockedError("tool_call", False) from None
        if not _permitted(decision):
            continuation = (
                ApprovalContinuation(
                    self._organisation_id, self._deployment_id, call, decision, original_arguments
                )
                if _approval(decision)
                else None
            )
            blocked = EnforceBlockedError("tool_call", False, decision, continuation)
            if continuation is not None:
                self._pending[blocked] = (continuation, execute)
            raise blocked
        return await self._execute(
            call, decision, execute, None, execution_checkpoint, released_result_checkpoint,
            original_arguments
        )

    async def _process_guard(
        self,
        call: PreparedCall,
        phase: Phase,
        value: JSONObject,
    ) -> GuardProcessing:
        operation_id = cast(str, call.as_dict()["operationVersionId"])
        query = urlencode({"operationVersionId": operation_id, "phase": phase})
        plan = await self._sidecar._request_json(
            "/guard-requirements?" + query,
            None,
            status=200,
            deadline_seconds=4.0,
            traceparent=call.traceparent,
            method="GET",
        )
        return await process_guard(plan, operation_id, phase, value, self._handlers)

    @staticmethod
    def _check_guard_bundle(guard: GuardProcessing | None, decision: Decision) -> None:
        if guard is not None and (
            decision.as_dict().get("bundleId") != guard.bundle_id
            or decision.as_dict().get("sequence") != guard.sequence
        ):
            raise AuthRailError("Guard configuration changed before evaluation")

    async def resume_approval(
        self,
        blocked: EnforceBlockedError,
        *,
        execution_checkpoint: ExecutionCheckpoint | None = None,
        released_result_checkpoint: ReleasedResultCheckpoint | None = None,
    ) -> EnforceResult:
        """Resume the original same-process callback after an exact one-use permit claim."""
        pending = self._pending.pop(blocked, None)
        if pending is None:
            raise EnforceBlockedError("tool_call", False, blocked.decision)
        return await self.resume_approval_from(
            *pending,
            execution_checkpoint=execution_checkpoint,
            released_result_checkpoint=released_result_checkpoint,
        )

    def _restore(self, continuation: ApprovalContinuation) -> tuple[PreparedCall, Decision]:
        if (
            continuation.organisation_id != self._organisation_id
            or continuation.deployment_id != self._deployment_id
            or not _approval(continuation.decision)
        ):
            raise AuthRailError("Approval continuation does not belong to this deployment")
        data = continuation.call.as_dict()
        if set(data) - {
            "requestId",
            "operationVersionId",
            "arguments",
            "attribution",
            "factResolutions",
            "trajectory",
            "reviewSummary",
            "guardEvidence",
        }:
            raise AuthRailError("Invalid saved approval call")
        attribution = data["attribution"]
        if type(attribution) is not dict or set(attribution) != {
            "principalId",
            "sessionId",
            "resourceId",
            "principalSource",
            "resourceSource",
        }:
            raise AuthRailError("Invalid saved caller identity")
        if (
            data.get("requestId") != continuation.call.request_id
            or (continuation.decision.request_id != continuation.call.request_id)
            or not _matches(_UUID, continuation.call.request_id)
        ):
            raise AuthRailError("Invalid saved request identity")
        operation = Operation(
            version_id=cast(str, data["operationVersionId"]),
            action_key=continuation.call.action_key,
            principal_id=cast(str, attribution["principalId"]),
            session_id=cast(str, attribution["sessionId"]),
            resource_id=cast(str | None, attribution["resourceId"]),
            principal_source=cast(
                Literal["application_session", "service_identity"], attribution["principalSource"]
            ),
            resource_source=cast(
                Literal["application_lookup", "not_applicable"], attribution["resourceSource"]
            ),
            fact_resolutions=cast(list[JSONObject], data.get("factResolutions", [])),
            trajectory=cast(JSONObject | None, data.get("trajectory")),
            review_summary=cast(JSONObject | None, data.get("reviewSummary")),
            traceparent=continuation.call.traceparent,
        )
        self._sidecar.prepare(operation, cast(JSONObject, data["arguments"]))
        return continuation.call, continuation.decision

    async def resume_approval_from(
        self,
        continuation: ApprovalContinuation,
        execute: Executor,
        *,
        execution_checkpoint: ExecutionCheckpoint | None = None,
        released_result_checkpoint: ReleasedResultCheckpoint | None = None,
    ) -> EnforceResult:
        """Resume a protected persisted call; this does not restore or schedule an agent session."""
        return await self._resume(
            continuation, execute, recover=False, execution_checkpoint=execution_checkpoint,
            released_result_checkpoint=released_result_checkpoint,
        )

    async def recover_approval_from(
        self,
        continuation: ApprovalContinuation,
        execute: Executor,
        *,
        execution_checkpoint: ExecutionCheckpoint | None = None,
        released_result_checkpoint: ReleasedResultCheckpoint | None = None,
    ) -> EnforceResult:
        """Recover an existing unstarted permit after a lost claim response; never mint another."""
        return await self._resume(
            continuation, execute, recover=True, execution_checkpoint=execution_checkpoint,
            released_result_checkpoint=released_result_checkpoint,
        )

    async def _resume(
        self,
        continuation: ApprovalContinuation,
        execute: Executor,
        *,
        recover: bool,
        execution_checkpoint: ExecutionCheckpoint | None,
        released_result_checkpoint: ReleasedResultCheckpoint | None,
    ) -> EnforceResult:
        if (
            not callable(execute)
            or execution_checkpoint is not None
            and not callable(execution_checkpoint)
            or released_result_checkpoint is not None
            and not callable(released_result_checkpoint)
        ):
            raise AuthRailError("A protected async function is required")
        try:
            call, decision = self._restore(continuation)
            fields: JSONObject = {
                "approvalRequestId": decision.as_dict()["approvalRequestId"],
                "actionId": decision.action_id,
                "inputSha256": hashlib.sha256(
                    encode_input(call.as_dict(), "tool_call").encode()
                ).hexdigest(),
                "keySha256": self._sidecar._key_sha256(),
            }
            body: JSONObject = {
                **fields,
                "proof": self._sidecar._sign_statement("authrail.approval.claim.v1", fields),
            }
            permit = await self._sidecar._request_json(
                "/approval-permits/recover" if recover else "/approval-permits/claim",
                body,
                status=200 if recover else 201,
                deadline_seconds=3.0,
                traceparent=call.traceparent,
            )
            expiry = permit.get("expiresAt")
            if (
                not _matches(_UUID, permit.get("permitId"))
                or permit.get("actionId") != decision.action_id
                or type(expiry) is not str
            ):
                raise AuthRailError("Invalid approval permit")
            deadline = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
            if deadline.tzinfo is None or deadline.timestamp() <= time.time():
                raise AuthRailError("Approval permit expired")
        except Exception:
            raise EnforceBlockedError("tool_call", False) from None
        return await self._execute(
            call,
            decision,
            execute,
            cast(str, permit["permitId"]),
            execution_checkpoint,
            released_result_checkpoint,
            continuation.original_arguments,
        )

    async def approval_status(self, continuation: ApprovalContinuation) -> ApprovalStatus:
        """Read durable waiting and freshness without claiming execution permission."""
        call, decision = self._restore(continuation)
        fields: JSONObject = {
            "approvalRequestId": decision.as_dict()["approvalRequestId"],
            "actionId": decision.action_id,
            "inputSha256": hashlib.sha256(
                encode_input(call.as_dict(), "tool_call").encode()
            ).hexdigest(),
            "keySha256": self._sidecar._key_sha256(),
        }
        value = await self._sidecar._request_json(
            "/approval-permits/status",
            {
                **fields,
                "proof": self._sidecar._sign_statement("authrail.approval.status.v1", fields),
            },
            status=200,
            deadline_seconds=3.0,
            traceparent=call.traceparent,
        )
        expiry = value.get("expiresAt")
        if (
            set(value) != {"actionId", "approvalRequestId", "state", "requiresRefresh", "expiresAt"}
            or value["actionId"] != decision.action_id
            or value["approvalRequestId"] != fields["approvalRequestId"]
            or value["state"]
            not in (
                "pending",
                "approved",
                "rejected",
                "cancelled",
                "expired",
                "consumed",
                "superseded",
                "permit_issued",
            )
            or type(value["requiresRefresh"]) is not bool
            or type(expiry) is not str
        ):
            raise AuthRailError("Invalid approval status")
        deadline = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        if deadline.tzinfo is None:
            raise AuthRailError("Invalid approval freshness deadline")
        return ApprovalStatus(
            cast(str, value["actionId"]),
            cast(str, value["approvalRequestId"]),
            cast(str, value["state"]),
            value["requiresRefresh"],
            expiry,
        )

    async def _check_call(
        self, base: PreparedCall, original: JSONObject, expected_arguments: JSONObject | None = None
    ) -> tuple[PreparedCall, Decision]:
        for attempt in range(2):
            try:
                guard = await self._process_guard(base, "tool_call", original)
                if expected_arguments is not None and snapshot(guard.output) != snapshot(
                    expected_arguments
                ):
                    raise AuthRailError("Fresh processing changed the business input")
                data = base.as_dict()
                data["arguments"], data["guardEvidence"] = guard.output, guard.evidence
                call = PreparedCall(
                    base.request_id, base.action_key, base.traceparent, snapshot(data)
                )
                decision = await self._sidecar._evaluate(
                    call,
                    "tool_call",
                    "enforce",
                    expected_bundle={"bundleId": guard.bundle_id, "sequence": guard.sequence},
                    refresh_retained_facts=expected_arguments is not None,
                )
                call = self._sidecar._data_calls.get(call, call)
                self._check_guard_bundle(guard, decision)
                return call, decision
            except ConfigurationChangedError:
                if attempt:
                    raise
        raise AuthRailError("Configuration changed repeatedly")

    async def refresh_approval_from(
        self,
        continuation: ApprovalContinuation,
        execute: Executor,
        *,
        execution_checkpoint: ExecutionCheckpoint | None = None,
        released_result_checkpoint: ReleasedResultCheckpoint | None = None,
        fact_resolutions: Sequence[JSONObject] | None = None,
        trajectory: JSONObject | None = None,
    ) -> EnforceResult:
        """Refresh stale unstarted review; prior votes never approve the fresh decision."""
        status = await self.approval_status(continuation)
        if not status.requires_refresh or status.state not in (
            "pending",
            "approved",
            "permit_issued",
        ):
            raise EnforceBlockedError("tool_call", False, continuation.decision)
        call, _ = self._restore(continuation)
        data = call.as_dict()
        if continuation.original_arguments is None and data.get("guardEvidence"):
            raise AuthRailError("Original input is required for fresh Guard processing")
        original = continuation.original_arguments or snapshot(cast(JSONObject, data["arguments"]))
        request_id = str(uuid4())
        data["requestId"] = request_id
        if fact_resolutions is not None:
            data["factResolutions"] = list(fact_resolutions)
        if trajectory is not None:
            data["trajectory"] = trajectory
        base = PreparedCall(request_id, call.action_key, call.traceparent, snapshot(data))
        call, decision = await self._check_call(
            base, parse_object(original), cast(JSONObject, data["arguments"])
        )
        if not _permitted(decision):
            fresh = (
                ApprovalContinuation(
                    self._organisation_id, self._deployment_id, call, decision, original
                )
                if _approval(decision)
                else None
            )
            raise EnforceBlockedError("tool_call", False, decision, fresh)
        if released_result_checkpoint is not None and not callable(released_result_checkpoint):
            raise EnforceBlockedError("tool_call", False, decision)
        return await self._execute(
            call, decision, execute, None, execution_checkpoint,
            released_result_checkpoint, original,
        )

    async def execution_status(self, context: ExecutionContext) -> JSONObject:
        """Read the last retained receipt for the original attempt."""
        _validate_execution(context)
        status = await self._submit_execution(context, "status")
        if (
            status.get("actionId") != context.action_id
            or status.get("attemptId") != context.attempt_id
            or not isinstance(status.get("actionState"), str)
            or type(status.get("isCurrentAttempt")) is not bool
            or not isinstance(status.get("lastReceipt"), str)
            or not isinstance(status.get("recordedAt"), str)
        ):
            raise AuthRailError("Invalid execution status response")
        return status

    async def _submit_execution(
        self, context: ExecutionContext, event: str, provider_reference: str | None = None
    ) -> JSONObject:
        fields: JSONObject = {
            "actionId": context.action_id,
            "attemptId": context.attempt_id,
            "permitId": context.permit_id,
            "event": event,
            "inputSha256": context.input_sha256,
            "providerIdempotencyKey": context.provider_idempotency_key,
            "providerReference": provider_reference,
            "keySha256": self._sidecar._key_sha256(),
        }
        return await self._sidecar._request_json(
            "/execution-receipts/status" if event == "status" else "/execution-receipts",
            {
                **fields,
                "proof": self._sidecar._sign_statement("authrail.execution.receipt.v1", fields),
            },
            status=200 if event == "status" else 201,
            deadline_seconds=3.0,
            idempotency_key=f"{context.action_id}:{context.attempt_id}:{event}",
            traceparent=context.traceparent,
        )

    async def report_execution(
        self,
        context: ExecutionContext,
        event: ExecutionEvent,
        provider_reference: str | None = None,
    ) -> ExecutionReceipt:
        """Record explicit executor knowledge; do not report failure solely from an exception."""
        _validate_execution(context)
        if (
            event
            not in (
                "started",
                "succeeded",
                "failed",
                "unknown",
                "reconciled_succeeded",
                "reconciled_failed",
            )
            or (provider_reference is not None and not valid_provider_reference(provider_reference))
            or (event.startswith("reconciled_") and provider_reference is None)
        ):
            raise AuthRailError("Invalid execution report")
        value = await self._submit_execution(context, event, provider_reference)
        if (
            not _matches(_UUID, value.get("receiptId"))
            or value.get("state") not in ("executing", "succeeded", "failed", "outcome_unknown")
            or type(value.get("replayed")) is not bool
        ):
            raise AuthRailError("Invalid execution acknowledgement")
        return ExecutionReceipt(
            cast(str, value["receiptId"]), cast(str, value["state"]), cast(bool, value["replayed"])
        )

    async def reconcile(
        self,
        context: ExecutionContext,
        outcome: Literal["succeeded", "failed"],
        provider_reference: str,
    ) -> ExecutionReceipt:
        """Call only after querying the provider with the original business idempotency key."""
        if outcome not in ("succeeded", "failed"):
            raise AuthRailError("Reconciliation needs a known provider outcome")
        event: ExecutionEvent = (
            "reconciled_succeeded" if outcome == "succeeded" else "reconciled_failed"
        )
        return await self.report_execution(context, event, provider_reference)

    async def _execute(
        self,
        call: PreparedCall,
        decision: Decision,
        execute: Executor,
        permit_id: str | None,
        execution_checkpoint: ExecutionCheckpoint | None,
        released_result_checkpoint: ReleasedResultCheckpoint | None,
        original_arguments: bytes | None = None,
    ) -> EnforceResult:
        if not _matches(_UUID, decision.action_id):
            raise EnforceBlockedError("tool_call", False, decision)
        context = ExecutionContext(
            cast(str, decision.action_id),
            call.request_id,
            permit_id,
            hashlib.sha256(encode_input(call.as_dict(), "tool_call").encode()).hexdigest(),
            f"ar-{decision.action_id}",
            call.traceparent,
        )
        # Retain recovery before start can commit, without changing the shared client.
        if execution_checkpoint is not None:
            try:
                await execution_checkpoint(context)
            except Exception:
                raise EnforceBlockedError("tool_call", False, decision) from None
        try:
            started = await self.report_execution(context, "started")
            if started.state != "executing" or started.replayed:
                raise AuthRailError("Execution start was not fresh")
        except (Exception, asyncio.CancelledError):
            # A missing or replayed start may describe retained work owned by an earlier call.
            raise EnforceOutcomeUnknownError(context, decision) from None
        try:
            result = await execute(cast(JSONObject, call.as_dict()["arguments"]), context)
        except (Exception, asyncio.CancelledError):
            try:
                await self.report_execution(context, "unknown")
            except (Exception, asyncio.CancelledError):
                pass
            raise EnforceOutcomeUnknownError(context, decision) from None
        result_bytes = None
        try:
            if type(result) is dict:
                result_bytes = snapshot(result, MAX_VALUE)
        except Exception:
            pass
        try:
            completed = await self.report_execution(context, "succeeded")
            if completed.state != "succeeded":
                raise AuthRailError("Completion not retained as succeeded")
        except (Exception, asyncio.CancelledError):
            raise EnforceOutcomeUnknownError(context, decision) from None
        if result_bytes is None:
            raise EnforceBlockedError("tool_result", True)
        result = parse_object(result_bytes)
        try:
            for attempt in range(2):
                try:
                    data = call.as_dict()
                    guard = await self._process_guard(
                        call, "tool_result", parse_object(result_bytes)
                    )
                    if original_arguments is not None and (
                        guard.bundle_id != decision.as_dict().get("bundleId")
                        or guard.sequence != decision.as_dict().get("sequence")
                    ):
                        fresh_call = await self._process_guard(
                            call, "tool_call", parse_object(original_arguments)
                        )
                        if (
                            fresh_call.bundle_id != guard.bundle_id
                            or fresh_call.sequence != guard.sequence
                        ):
                            raise ConfigurationChangedError()
                        if snapshot(fresh_call.output) != snapshot(
                            cast(JSONObject, data["arguments"])
                        ):
                            raise AuthRailError("Current processing changed executed input")
                        data["guardEvidence"] = fresh_call.evidence
                    evidence = [
                        item
                        for item in cast(list[JSONObject], data.get("guardEvidence", []))
                        if item.get("phase") == "tool_call"
                    ] + guard.evidence
                    if len(evidence) > 128:
                        raise AuthRailError("Too much Guard processing evidence")
                    data["guardEvidence"] = evidence
                    result_call = PreparedCall(
                        call.request_id, call.action_key, call.traceparent, snapshot(data)
                    )
                    checked = await self._sidecar._evaluate(
                        result_call,
                        "tool_result",
                        "enforce",
                        guard.output,
                        expected_bundle={"bundleId": guard.bundle_id, "sequence": guard.sequence},
                    )
                    self._check_guard_bundle(guard, checked)
                    result = guard.output
                    break
                except ConfigurationChangedError:
                    if attempt:
                        raise
        except (Exception, asyncio.CancelledError):
            raise EnforceBlockedError("tool_result", True) from None
        checked_value = checked.as_dict()
        allowed = _permitted(checked) or (
            permit_id is not None
            and _approval(decision)
            and checked_value.get("mode") == "enforce"
            and checked_value.get("enforced") is False
            and checked.outcome == "approval_required"
            and checked.coverage == "evaluated"
            and checked.recording_status == "retained"
            and checked_value.get("reportReplayed") is False
        )
        if not allowed or checked.action_id != decision.action_id:
            raise EnforceBlockedError("tool_result", True, checked)
        if released_result_checkpoint is not None:
            try:
                await released_result_checkpoint(context, parse_object(snapshot(result)))
            except (Exception, asyncio.CancelledError):
                raise EnforceBlockedError("tool_result", True, checked) from None
        return EnforceResult(result, decision, checked, context)
