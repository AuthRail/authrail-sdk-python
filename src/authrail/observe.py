"""Async advisory checks at the application's real tool boundary."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import time
import uuid
import weakref
from collections.abc import Awaitable, Callable, Sequence
from types import TracebackType
from typing import Self, TypeVar, cast
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._contextual import read_contextual
from ._data import DataSourceBinding, registered_data_sources, resolve_data
from ._http import response_object
from ._protocol import (
    MAX_CONTEXT,
    MAX_EVALUATION_REQUEST,
    MAX_VALUE,
    ConfigurationChangedError,
    canonical,
    encode_input,
    parse_object,
    snapshot,
    valid_provider_reference,
)
from .models import ModelsClient
from .types import (
    AuthRailError,
    Decision,
    JSONObject,
    JSONValue,
    Observation,
    ObserveRun,
    Operation,
    Phase,
    PreparedCall,
    TrajectoryMigration,
    TrajectorySession,
)

T = TypeVar("T")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
_REF = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_TRACE = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}\Z")


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


class AsyncObserveClient:
    """Observe one local deployment. This client never blocks a business action on a rule."""

    def __init__(
        self,
        *,
        sidecar_url: str,
        adapter_token: str,
        organisation_id: str,
        deployment_id: str,
        executor_private_key: bytes | Ed25519PrivateKey,
        transport: httpx.AsyncBaseTransport | None = None,
        data_sources: Sequence[DataSourceBinding] | None = None,
    ) -> None:
        if not _matches(_UUID, organisation_id) or not _matches(_UUID, deployment_id):
            raise AuthRailError("Invalid local sidecar deployment identity")
        self._initialise_connection(
            sidecar_url=sidecar_url,
            adapter_token=adapter_token,
            executor_private_key=executor_private_key,
            transport=transport,
            data_sources=data_sources,
        )
        self._organisation_id = organisation_id
        self._deployment_id = deployment_id

    @classmethod
    async def connect(
        cls,
        *,
        sidecar_url: str,
        adapter_token: str,
        executor_private_key: bytes | Ed25519PrivateKey,
        transport: httpx.AsyncBaseTransport | None = None,
        data_sources: Sequence[DataSourceBinding] | None = None,
    ) -> Self:
        """Bind identity from the local sidecar's current verified Rails."""
        from ._connection import sidecar_identity

        client = cls.__new__(cls)
        client._initialise_connection(
            sidecar_url=sidecar_url,
            adapter_token=adapter_token,
            executor_private_key=executor_private_key,
            transport=transport,
            data_sources=data_sources,
        )
        try:
            client._organisation_id, client._deployment_id = await sidecar_identity(
                client._http, client._endpoint, client._token
            )
        except BaseException:
            await client.aclose()
            raise
        return client

    def _initialise_connection(
        self,
        *,
        sidecar_url: str,
        adapter_token: str,
        executor_private_key: bytes | Ed25519PrivateKey,
        transport: httpx.AsyncBaseTransport | None,
        data_sources: Sequence[DataSourceBinding] | None,
    ) -> None:
        try:
            url = urlsplit(sidecar_url)
            port = url.port
            valid = (
                url.scheme in ("http", "https")
                and url.hostname in ("127.0.0.1", "::1")
                and url.username is None
                and url.password is None
                and url.path in ("", "/")
                and not url.query
                and not url.fragment
                and (port is None or 0 < port <= 65535)
                and "?" not in sidecar_url
                and "#" not in sidecar_url
                and not any(c.isspace() or ord(c) < 32 for c in sidecar_url)
                and _matches(_REF, adapter_token)
                and len(adapter_token) >= 32
            )
            if not valid:
                raise ValueError("configuration")
            private: object = executor_private_key
            if isinstance(executor_private_key, bytes):
                private = serialization.load_pem_private_key(executor_private_key, password=None)
            if not isinstance(private, Ed25519PrivateKey):
                raise ValueError("key")
        except (ValueError, TypeError, AttributeError):
            raise AuthRailError("Invalid local sidecar configuration or Ed25519 key") from None
        self._data_calls: weakref.WeakKeyDictionary[PreparedCall, PreparedCall] = (
            weakref.WeakKeyDictionary()
        )
        self._data_sources = registered_data_sources(data_sources)
        self._endpoint = sidecar_url.rstrip("/")
        self._token = adapter_token
        self._private = private
        # Never send a local adapter credential through an environment proxy or a redirect.
        self._http = httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False, timeout=2.0
        )
        self.models = ModelsClient(self._endpoint, self._token, self._http)
        self._pending: set[asyncio.Task[Observation]] = set()

    async def admit_trajectory_session(
        self, principal_id: str, session_id: str
    ) -> TrajectorySession:
        """Admit or inspect the current generation without replaying a business action."""
        if not _matches(_REF, principal_id) or not _matches(_REF, session_id):
            raise AuthRailError("Invalid trajectory identity")
        value = await self._request_json(
            "/trajectory/sessions",
            {"principalId": principal_id, "sessionId": session_id},
            status=200,
            deadline_seconds=2,
        )
        generation, sequence = value.get("generation"), value.get("nextSequence")
        if (
            value.get("principalId") != principal_id
            or value.get("sessionId") != session_id
            or any(
                type(counter) is not int or not 0 < counter <= 9007199254740991
                for counter in (generation, sequence)
            )
        ):
            raise AuthRailError("Invalid trajectory admission response")
        return TrajectorySession(
            principal_id, session_id, cast(int, generation), cast(int, sequence)
        )

    async def retire_trajectory_session(self, session: TrajectorySession) -> None:
        """Retire only this generation; pending reports and unknown effects stay retained."""
        if (
            not _matches(_REF, session.principal_id)
            or not _matches(_REF, session.session_id)
            or type(session.generation) is not int
            or not 0 < session.generation <= 9007199254740991
        ):
            raise AuthRailError("Invalid trajectory retirement")
        await self._request_json(
            "/trajectory/sessions/retire",
            {
                "principalId": session.principal_id,
                "sessionId": session.session_id,
                "generation": session.generation,
            },
            status=204,
            deadline_seconds=2,
        )

    async def migrate_legacy_trajectory_sessions(self) -> TrajectoryMigration:
        """Explicitly disable legacy admissions and retire only their local histories."""
        value = await self._request_json(
            "/trajectory/sessions/migrate-legacy",
            {"disableLegacy": True},
            status=200,
            deadline_seconds=2,
        )
        count = value.get("retiredLegacySessions")
        if (
            value.get("legacyDisabled") is not True
            or type(count) is not int
            or not 0 <= count <= 128
        ):
            raise AuthRailError("Invalid trajectory migration response")
        return TrajectoryMigration(True, count)

    async def __aenter__(self) -> AsyncObserveClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close connections after the application has awaited its Observe runs."""
        await self._http.aclose()

    def prepare(self, operation: Operation, arguments: JSONObject) -> PreparedCall:
        """Snapshot trusted caller context once and reuse its identity for both phases."""
        if not isinstance(operation, Operation):
            raise AuthRailError("Operation is required")
        if (
            not _matches(_UUID, operation.version_id)
            or not all(
                _matches(_REF, v)
                for v in (operation.action_key, operation.principal_id, operation.session_id)
            )
            or (operation.resource_id is not None and not _matches(_REF, operation.resource_id))
            or operation.principal_source not in ("application_session", "service_identity")
            or operation.resource_source not in ("application_lookup", "not_applicable")
            or type(arguments) is not dict
            or type(operation.fact_resolutions) is not list
        ):
            raise AuthRailError("Invalid action identity or arguments")
        if operation.traceparent is not None:
            match = _TRACE.fullmatch(operation.traceparent)
            if not match or match[1] == "0" * 32 or match[2] == "0" * 16:
                raise AuthRailError("Invalid trace context")
        snapshot(arguments, MAX_VALUE)
        body: JSONObject = {
            "requestId": str(uuid.uuid4()),
            "operationVersionId": operation.version_id,
            "arguments": arguments,
            "attribution": {
                "principalId": operation.principal_id,
                "sessionId": operation.session_id,
                "resourceId": operation.resource_id,
                "principalSource": operation.principal_source,
                "resourceSource": operation.resource_source,
            },
        }
        if operation.fact_resolutions:
            body["factResolutions"] = cast(list[JSONValue], operation.fact_resolutions)
        if operation.trajectory is not None:
            body["trajectory"] = operation.trajectory
        if operation.review_summary is not None:
            validate_review_summary(operation.review_summary)
            body["reviewSummary"] = operation.review_summary
        encoded = snapshot(body)
        # Validate contextual field names before any asynchronous work or signature.
        encode_input(parse_object(encoded), "tool_call")
        return PreparedCall(
            cast(str, body["requestId"]), operation.action_key, operation.traceparent, encoded
        )

    def _proof(
        self,
        call: PreparedCall,
        phase: Phase,
        result: object,
        issued_at: int,
    ) -> JSONObject:
        body = call.as_dict()
        attribution = cast(JSONObject, body["attribution"])
        ordered_attribution = {
            k: attribution[k]
            for k in ("principalId", "sessionId", "resourceId", "principalSource", "resourceSource")
        }
        statement: JSONObject = {
            "type": "authrail.observe.executor.v1",
            "organisationId": self._organisation_id,
            "deploymentId": self._deployment_id,
            "requestId": call.request_id,
            "actionKey": call.action_key,
            "operationVersionId": body["operationVersionId"],
            "phase": phase,
            "inputSha256": hashlib.sha256(encode_input(body, phase, result).encode()).hexdigest(),
        }
        # Statement and attribution are Go structs, whose field order differs from JSON maps.
        message = canonical(statement, ordered=True)[:-1]
        message += ',"attribution":' + canonical(ordered_attribution, ordered=True)
        if phase == "tool_call" and body.get("reviewSummary") is not None:
            summary = cast(JSONObject, body["reviewSummary"])
            fields = cast(list[JSONObject], summary["fields"])
            ordered_fields = (
                "["
                + ",".join(
                    canonical({"label": item["label"], "value": item["value"]}, ordered=True)
                    for item in fields
                )
                + "]"
            )
            encoded = (
                '{"title":' + canonical(summary["title"]) + ',"fields":' + ordered_fields + "}"
            )
            message += ',"reviewSummarySha256":' + canonical(
                hashlib.sha256(encoded.encode()).hexdigest()
            )
        message += f',"issuedAt":{issued_at},"expiresAt":{issued_at + 30}' + "}"
        signature = self._private.sign(message.encode("utf-8"))
        return {
            "issuedAt": issued_at,
            "expiresAt": issued_at + 30,
            "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
        }

    def _contextual_preflight(
        self, call: PreparedCall, phase: Phase, result: object, expected_bundle: JSONObject | None
    ) -> JSONObject:
        body = call.as_dict()
        body["formatVersion"] = 1
        body["phase"] = phase
        body["identityProof"] = self._proof(call, phase, result, int(time.time()))
        if expected_bundle:
            body["expectedBundle"] = expected_bundle
        if phase == "tool_result":
            body["result"] = cast(JSONObject, result)
            body.pop("reviewSummary", None)
        return body

    async def evaluate(
        self,
        call: PreparedCall,
        phase: Phase,
        result: object = None,
    ) -> Decision:
        """Check an Observe phase; callers must never use this as Enforce permission."""
        return await self._evaluate(call, phase, "observe", result)

    async def _evaluate(
        self,
        call: PreparedCall,
        phase: Phase,
        expected_mode: str,
        result: object = None,
        expected_bundle: JSONObject | None = None,
        refresh_retained_facts: bool = False,
    ) -> Decision:
        if phase not in ("tool_call", "tool_result"):
            raise AuthRailError("Invalid evaluation phase")
        original_call = call
        call, data_bundle, data_sequence, has_managed_requirements = await resolve_data(
            self._http,
            self._endpoint,
            self._token,
            self._data_sources,
            call,
            phase,
            refresh_retained_facts,
            expected_bundle,
        )
        if (
            expected_bundle
            and data_bundle
            and (
                expected_bundle["bundleId"] != data_bundle
                or expected_bundle["sequence"] != data_sequence
            )
        ):
            raise ConfigurationChangedError()
        if expected_bundle is None and data_bundle:
            expected_bundle = {"bundleId": data_bundle, "sequence": data_sequence}
        if call.as_dict().get("reviewSummary") is not None and expected_mode != "enforce":
            raise AuthRailError("Review summary requires Enforce")
        findings = await read_contextual(
            self._http,
            endpoint=self._endpoint,
            token=self._token,
            organisation_id=self._organisation_id,
            deployment_id=self._deployment_id,
            private_key=self._private,
            call=call,
            phase=phase,
            result=result,
            expected_bundle=expected_bundle,
            evaluation=self._contextual_preflight(call, phase, result, expected_bundle),
        )
        if has_managed_requirements and findings:
            # Interpretation can outlast a one-second source freshness window. Refresh once,
            # then bind findings again if any signed input changed; never reuse old bindings.
            previous_input = encode_input(call.as_dict(), phase, result)
            call, data_bundle, data_sequence, _ = await resolve_data(
                self._http,
                self._endpoint,
                self._token,
                self._data_sources,
                call,
                phase,
                True,
                expected_bundle,
            )
            if encode_input(call.as_dict(), phase, result) != previous_input:
                findings = await read_contextual(
                    self._http,
                    endpoint=self._endpoint,
                    token=self._token,
                    organisation_id=self._organisation_id,
                    deployment_id=self._deployment_id,
                    private_key=self._private,
                    call=call,
                    phase=phase,
                    result=result,
                    expected_bundle=expected_bundle,
                    evaluation=self._contextual_preflight(call, phase, result, expected_bundle),
                )
        body = call.as_dict()
        if expected_bundle:
            body["expectedBundle"] = expected_bundle
        if findings:
            body["contextualFindings"] = findings
        body["formatVersion"] = 1
        body["phase"] = phase
        body["identityProof"] = self._proof(call, phase, result, int(time.time()))
        if phase == "tool_result":
            body["result"] = cast(JSONObject, result)
            body.pop("reviewSummary", None)
        value = await self._request_json(
            "/evaluate",
            body,
            status=200,
            # Enforce must wait for the sidecar's durable recording window.
            deadline_seconds=10.0 if expected_mode == "enforce" else 2.0,
            idempotency_key=call.action_key,
            traceparent=call.traceparent,
        )
        if (
            value.get("requestId") != call.request_id
            or value.get("mode") != expected_mode
            or value.get("enforced") is not False
            or value.get("coverage") not in ("evaluated", "uncovered", "unavailable")
            or value.get("outcome")
            not in (
                "allow",
                "deny",
                "approval_required",
                "additional_context_required",
                "indeterminate",
            )
            or (
                "recordingStatus" in value
                and value["recordingStatus"] not in ("retained", "queued", "unavailable")
            )
            or ("reportReplayed" in value and type(value["reportReplayed"]) is not bool)
            or any(
                k in value and not _matches(_UUID, value[k])
                for k in ("actionId", "certificateId", "approvalRequestId")
            )
        ):
            raise AuthRailError("Invalid sidecar decision")
        if data_bundle and (
            value.get("bundleId") != data_bundle or value.get("sequence") != data_sequence
        ):
            raise AuthRailError("Data source bundle changed")
        if phase == "tool_call" and self._data_sources is not None:
            self._data_calls[original_call] = call
        return Decision(
            call.request_id,
            cast(str, value["outcome"]),
            cast(str, value["coverage"]),
            cast(str | None, value.get("recordingStatus")),
            cast(str | None, value.get("actionId")),
            snapshot(value),
        )

    def _sign_statement(self, kind: str, fields: JSONObject) -> JSONObject:
        """Sign ordered receipt/permit fields under this application's deployment identity."""
        now = int(time.time())
        statement: JSONObject = {
            "type": kind,
            "organisationId": self._organisation_id,
            "deploymentId": self._deployment_id,
            **fields,
            "issuedAt": now,
            "expiresAt": now + 30,
        }
        signature = self._private.sign(canonical(statement, ordered=True).encode())
        return {
            "issuedAt": now,
            "expiresAt": now + 30,
            "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode(),
        }

    def _key_sha256(self) -> str:
        public = self._private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return hashlib.sha256(public).hexdigest()

    async def _request_json(
        self,
        path: str,
        body: JSONObject | None,
        *,
        status: int,
        deadline_seconds: float,
        idempotency_key: str | None = None,
        traceparent: str | None = None,
        method: str = "POST",
    ) -> JSONObject:
        headers = {"Authorization": "Bearer " + self._token, "Content-Type": "application/json"}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        if traceparent:
            match = _TRACE.fullmatch(traceparent)
            if not match or match[1] == "0" * 32 or match[2] == "0" * 16:
                raise AuthRailError("Invalid trace context")
            headers["traceparent"] = traceparent
        try:
            async with (
                asyncio.timeout(deadline_seconds),
                self._http.stream(
                    method,
                    self._endpoint + path,
                    headers=headers,
                    content=snapshot(
                        body, MAX_EVALUATION_REQUEST if path == "/evaluate" else MAX_CONTEXT
                    )
                    if body is not None
                    else None,
                    timeout=deadline_seconds,
                ) as response,
            ):
                if path == "/evaluate" and response.status_code == 409:
                    conflict = await response_object(response, 128)
                    if conflict == {"code": "configuration_changed"}:
                        raise ConfigurationChangedError()
                if response.status_code != status:
                    raise AuthRailError(f"Sidecar returned HTTP {response.status_code}")
                if status == 204:
                    return {}
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(data) + len(chunk) > MAX_CONTEXT:
                        raise AuthRailError("Sidecar response exceeds its size limit")
                    data.extend(chunk)
                return parse_object(bytes(data))
        except (httpx.HTTPError, TimeoutError):
            raise AuthRailError("Sidecar request unavailable") from None

    async def _check(
        self,
        call: PreparedCall,
        phase: Phase,
        result: object = None,
    ) -> tuple[Decision | None, AuthRailError | None]:
        try:
            return await self.evaluate(call, phase, result), None
        except AuthRailError as error:
            return None, error
        except Exception:
            # Do not retain provider text, exception arguments or credentials in diagnostics.
            return None, AuthRailError("Advisory check unavailable or invalid")

    async def report_observed_execution(
        self,
        call: PreparedCall,
        *,
        event: str,
        provider_idempotency_key: str,
        provider_reference: str | None,
    ) -> JSONObject:
        """Report explicit executor knowledge separately from an advisory decision."""
        if (
            event
            not in ("succeeded", "failed", "unknown", "reconciled_succeeded", "reconciled_failed")
            or not _matches(_REF, provider_idempotency_key)
            or (provider_reference is not None and not valid_provider_reference(provider_reference))
            or (event.startswith("reconciled_") and provider_reference is None)
            or not _matches(_UUID, call.request_id)
            or not _matches(_REF, call.action_key)
        ):
            raise AuthRailError("Invalid observed execution report")
        call = self._data_calls.get(call, call)
        original = call.as_dict()
        version = original.get("operationVersionId")
        if not _matches(_UUID, version):
            raise AuthRailError("Invalid observed operation identity")
        fields: JSONObject = {
            "operationVersionId": version,
            "actionKey": call.action_key,
            "attemptId": call.request_id,
            "event": event,
            "inputSha256": hashlib.sha256(encode_input(original, "tool_call").encode()).hexdigest(),
            "providerIdempotencyKey": provider_idempotency_key,
            "providerReference": provider_reference,
            "keySha256": self._key_sha256(),
        }
        headers = {
            "Authorization": "Bearer " + self._token,
            "Content-Type": "application/json",
            "Idempotency-Key": f"{version}:{call.action_key}:{call.request_id}:{event}",
        }
        if call.traceparent:
            match = _TRACE.fullmatch(call.traceparent)
            if not match or match[1] == "0" * 32 or match[2] == "0" * 16:
                raise AuthRailError("Invalid trace context")
            headers["traceparent"] = call.traceparent
        try:
            async with (
                asyncio.timeout(2),
                self._http.stream(
                    "POST",
                    self._endpoint + "/execution/observed-receipts",
                    headers=headers,
                    content=snapshot(
                        {
                            **fields,
                            "proof": self._sign_statement(
                                "authrail.execution.receipt.observe.v1", fields
                            ),
                        }
                    ),
                    timeout=2,
                ) as response,
            ):
                if response.status_code not in (201, 202):
                    raise AuthRailError("Observed execution report unavailable")
                value = await response_object(response, MAX_CONTEXT)
                if response.status_code == 202 and value.get("recordingStatus") == "queued":
                    return {"recordingStatus": "queued"}
                if (
                    response.status_code != 201
                    or value.get("recordingStatus") != "retained"
                    or not _matches(_UUID, value.get("receiptId"))
                    or not _matches(_UUID, value.get("actionId"))
                    or value.get("state") not in ("succeeded", "failed", "outcome_unknown")
                    or type(value.get("replayed")) is not bool
                ):
                    raise AuthRailError("Invalid observed execution acknowledgement")
                return value
        except (httpx.HTTPError, TimeoutError):
            raise AuthRailError("Observed execution report unavailable") from None

    def observe(
        self,
        operation: Operation,
        arguments: JSONObject,
        execute: Callable[[], Awaitable[T]],
    ) -> ObserveRun[T]:
        """Start checks and an async tool independently; preserve its result and exception."""
        if not callable(execute):
            raise AuthRailError("An async tool function is required")
        call = None
        try:
            call = self.prepare(operation, arguments)
        except Exception:
            pass

        async def run_tool() -> T:
            return await execute()

        async def missing() -> tuple[Decision | None, AuthRailError | None]:
            return None, AuthRailError("Invalid advisory action context")

        check = asyncio.create_task(self._check(call, "tool_call") if call else missing())
        result_task = asyncio.create_task(run_tool())

        async def observe_result() -> Observation:
            result_bytes: bytes | None = None
            result_error: AuthRailError | None = None
            try:
                value = await asyncio.shield(result_task)
                if type(value) is not dict:
                    raise AuthRailError("Tool result must be a bounded JSON object")
                result_bytes = snapshot(value, MAX_VALUE)
            except asyncio.CancelledError:
                if not result_task.cancelled():
                    raise
                result_error = AuthRailError("Tool result unavailable after cancellation")
            except Exception:
                result_error = AuthRailError("Tool result unavailable or not a bounded JSON object")
            decision, error = await check
            if call is None:
                return Observation(None, error, None, error)
            if result_bytes is None:
                return Observation(decision, error, None, result_error)
            result_decision, result_error = await self._check(
                call, "tool_result", parse_object(result_bytes)
            )
            return Observation(decision, error, result_decision, result_error)

        observation = asyncio.create_task(observe_result())
        self._pending.add(observation)
        observation.add_done_callback(self._pending.discard)
        return ObserveRun(result_task, observation, call)


def validate_review_summary(value: JSONObject) -> None:
    """Keep human review context bounded and safe for presentation."""

    def safe(text: object, maximum: int) -> bool:
        return (
            type(text) is str
            and bool(text)
            and text.strip() == text
            and len(text.encode("utf-8")) <= maximum
            and not re.search(r"[\x00-\x1f\x7f<>&\u2028\u2029]", text)
        )

    fields = value.get("fields")
    if (
        set(value) != {"title", "fields"}
        or not safe(value.get("title"), 120)
        or type(fields) is not list
        or not 1 <= len(fields) <= 8
        or any(
            type(item) is not dict
            or set(item) != {"label", "value"}
            or not safe(item.get("label"), 60)
            or not safe(item.get("value"), 200)
            for item in fields
        )
    ):
        raise AuthRailError("Invalid approval review summary")
