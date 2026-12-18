"""FastAPI application factory for the Team 3 VA Automation backend."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import BackgroundTasks, FastAPI, Request, Response, status
from fastapi.responses import JSONResponse

from . import __version__
from .config import Settings, get_settings
from .database import build_engine, build_session_factory, check_database
from .github_webhook import PayloadError, evaluate_github_event
from .job_service import record_delivery
from .logging_config import setup_logging
from .models import Job
from .notify import send_queue_notification
from .schemas import (
    HealthResponse,
    ServiceInfo,
    WebhookResponse,
)
from .security import (
    DELIVERY_HEADER,
    EVENT_HEADER,
    SIGNATURE_HEADER,
    require_worker_token,  # noqa: F401  (re-exported for routers/tests)
    verify_github_signature,
)
from .worker_api import router as worker_router

logger = logging.getLogger(__name__)

_DELIVERY_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_ALLOWED_EVENT_NAME_RE = re.compile(r"^[a-z_]{1,64}$")


def _json_error(status_code: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"detail": detail})


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings or get_settings()
    setup_logging(resolved_settings.LOG_LEVEL, resolved_settings.secret_values())

    engine = build_engine(resolved_settings.sqlalchemy_url)
    sessionmaker = build_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if resolved_settings.DB_STARTUP_CHECK:
            check_database(engine)
            logger.info("database connection verified")
        logger.info(
            "backend started env=%s version=%s", resolved_settings.APP_ENV, __version__
        )
        try:
            yield
        finally:
            engine.dispose()
            logger.info("backend stopped")

    app = FastAPI(
        title="Team 3 Vulnerability Assessment Automation",
        description=(
            "GitHub webhook receiver and persistent job queue for Team 3's "
            "Vulnerability Assessment environment."
        ),
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if resolved_settings.APP_ENV != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if resolved_settings.APP_ENV != "production" else None,
    )
    app.state.settings = resolved_settings
    app.state.engine = engine
    app.state.sessionmaker = sessionmaker

    app.include_router(worker_router)

    # ------------------------------------------------------------------ public

    @app.get("/", response_model=ServiceInfo, tags=["public"])
    def service_info(request: Request) -> ServiceInfo:
        settings: Settings = request.app.state.settings
        return ServiceInfo(
            service="team3-va-automation-backend",
            version=__version__,
            environment=settings.APP_ENV,
            endpoints={
                "health": "GET /health",
                "github_webhook": "POST /webhook/github",
                "worker_claim": "POST /worker/jobs/claim",
                "worker_complete": "POST /worker/jobs/{job_id}/complete",
                "worker_fail": "POST /worker/jobs/{job_id}/fail",
                "worker_job": "GET /worker/jobs/{job_id}",
            },
            timestamp=datetime.now(UTC),
        )

    @app.get("/health", response_model=HealthResponse, tags=["public"])
    def health(request: Request) -> Response:
        try:
            check_database(request.app.state.engine)
        except Exception:  # pragma: no cover - exercised via monkeypatch in tests
            logger.exception("health check: database unavailable")
            payload = HealthResponse(
                status="degraded", database="unavailable", version=__version__
            )
            return JSONResponse(status_code=503, content=payload.model_dump(mode="json"))
        return JSONResponse(
            content=HealthResponse(
                status="ok", database="ok", version=__version__
            ).model_dump(mode="json")
        )

    @app.post("/webhook/github", response_model=WebhookResponse, tags=["public"])
    async def github_webhook(request: Request, background_tasks: BackgroundTasks) -> Response:
        settings: Settings = request.app.state.settings

        # ---- headers -------------------------------------------------------
        event_type = (request.headers.get(EVENT_HEADER) or "").strip().lower()
        delivery_id = (request.headers.get(DELIVERY_HEADER) or "").strip()
        signature = request.headers.get(SIGNATURE_HEADER)

        if not event_type:
            return _json_error(400, f"missing {EVENT_HEADER} header")
        if not _ALLOWED_EVENT_NAME_RE.fullmatch(event_type):
            return _json_error(400, f"invalid {EVENT_HEADER} header")
        if not delivery_id:
            return _json_error(400, f"missing {DELIVERY_HEADER} header")
        if not _DELIVERY_ID_RE.fullmatch(delivery_id):
            return _json_error(400, f"invalid {DELIVERY_HEADER} header")

        # ---- size limit ----------------------------------------------------
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except ValueError:
                return _json_error(400, "invalid Content-Length header")
            if declared > settings.WEBHOOK_MAX_BODY_BYTES:
                return _json_error(413, "payload too large")
        body = await request.body()
        if len(body) > settings.WEBHOOK_MAX_BODY_BYTES:
            return _json_error(413, "payload too large")

        # ---- signature -----------------------------------------------------
        if not signature:
            return _json_error(401, f"missing {SIGNATURE_HEADER} header")
        if not verify_github_signature(
            settings.WEBHOOK_SECRET.get_secret_value(), body, signature
        ):
            logger.warning(
                "rejected webhook with invalid signature delivery=%s event=%s",
                delivery_id,
                event_type,
            )
            return _json_error(401, "invalid webhook signature")

        # ---- payload -------------------------------------------------------
        try:
            payload: Any = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _json_error(400, "payload is not valid JSON")

        try:
            decision = evaluate_github_event(event_type, payload)
        except PayloadError as exc:
            logger.warning(
                "rejected malformed webhook delivery=%s event=%s reason=%s",
                delivery_id,
                event_type,
                exc,
            )
            return _json_error(400, f"invalid payload: {exc}")

        # ---- persist -------------------------------------------------------
        factory = request.app.state.sessionmaker
        session = factory()
        try:
            outcome = record_delivery(
                session,
                delivery_id=delivery_id,
                event_type=event_type,
                decision=decision,
                settings=settings,
            )
        except Exception:  # pragma: no cover - unexpected DB failure
            session.rollback()
            logger.exception("failed to record webhook delivery=%s", delivery_id)
            return _json_error(500, "failed to persist webhook event")
        finally:
            session.close()

        if not outcome.created:
            logger.info(
                "duplicate webhook delivery=%s event=%s", delivery_id, event_type
            )
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content=WebhookResponse(
                    status="duplicate",
                    detail="delivery already received; ignored",
                    delivery_id=delivery_id,
                ).model_dump(mode="json"),
            )

        if outcome.outcome == "ignored":
            logger.info(
                "ignored webhook delivery=%s event=%s reason=%s",
                delivery_id,
                event_type,
                decision.detail,
            )
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content=WebhookResponse(
                    status="ignored",
                    detail=decision.detail,
                    delivery_id=delivery_id,
                ).model_dump(mode="json"),
            )

        job: Job = outcome.job  # type: ignore[assignment]
        logger.info(
            "queued job id=%s delivery=%s event=%s action=%s repo=%s",
            job.id,
            delivery_id,
            job.event_type,
            job.action,
            job.repository_full_name,
        )

        if (
            settings.TELEGRAM_BOT_TOKEN is not None
            and settings.TELEGRAM_CHAT_ID
            and settings.TELEGRAM_NOTIFY_ON_QUEUE
        ):
            background_tasks.add_task(send_queue_notification, settings, job)

        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content=WebhookResponse(
                status="accepted",
                detail=decision.detail,
                delivery_id=delivery_id,
                job_id=job.id,
            ).model_dump(mode="json"),
        )

    return app


app = create_app()
