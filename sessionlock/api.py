"""SessionLock Enterprise API - FastAPI Application Entry Point"""
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import structlog

from sessionlock.config import get_settings
from sessionlock.storage import init_db, close_db
from sessionlock.analytics_api import router as analytics_router
from sessionlock.compliance import router as compliance_router
from sessionlock.integrations import router as integrations_router
from sessionlock.multitenant import router as multitenant_router
from sessionlock.threat_intel import router as threat_intel_router
from sessionlock.webauthn import router as webauthn_router
from sessionlock.device_fingerprint import router as device_fingerprint_router
from sessionlock.adaptive_policy import router as adaptive_policy_router
from sessionlock.automl import router as automl_router
from sessionlock.ensemble_detector import router as ensemble_detector_router
from sessionlock.explainable_ai import router as explainable_ai_router

logger = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    settings = get_settings()
    logger.info("starting_sessionlock_api", version="1.0.0", environment=settings.environment)
    await init_db()
    yield
    await close_db()
    logger.info("shutting_down_sessionlock_api")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title="SessionLock Enterprise API",
        description="International enterprise-grade session security platform",
        version="1.0.0",
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url="/redoc" if settings.environment != "production" else None,
        lifespan=lifespan,
    )

    # CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Request logging middleware
    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        start_time = structlog.process_time()
        response = await call_next(request)
        process_time = structlog.process_time() - start_time
        logger.info(
            "http_request",
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            process_time_ms=round(process_time * 1000, 2),
        )
        return response

    # Global exception handler
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        logger.error("unhandled_exception", path=request.url.path, error=str(exc), exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )

    # Health endpoints
    @app.get("/health/live", tags=["health"])
    async def liveness_check():
        return {"status": "alive"}

    @app.get("/health/ready", tags=["health"])
    async def readiness_check():
        return {"status": "ready"}

    @app.get("/health", tags=["health"])
    async def health_check():
        return {
            "status": "healthy",
            "service": "sessionlock-api",
            "version": "1.0.0",
        }

    # API v1 routes
    app.include_router(analytics_router, prefix="/api/v1/analytics", tags=["analytics"])
    app.include_router(compliance_router, prefix="/api/v1/compliance", tags=["compliance"])
    app.include_router(integrations_router, prefix="/api/v1/integrations", tags=["integrations"])
    app.include_router(multitenant_router, prefix="/api/v1/orgs", tags=["organizations"])
    app.include_router(threat_intel_router, prefix="/api/v1/threat-intel", tags=["threat-intelligence"])
    app.include_router(webauthn_router, prefix="/api/v1/webauthn", tags=["webauthn"])
    app.include_router(device_fingerprint_router, prefix="/api/v1/devices", tags=["device-fingerprinting"])
    app.include_router(adaptive_policy_router, prefix="/api/v1/policies", tags=["adaptive-policies"])
    app.include_router(automl_router, prefix="/api/v1/ml/automl", tags=["automl"])
    app.include_router(ensemble_detector_router, prefix="/api/v1/ml/ensemble", tags=["ensemble-detector"])
    app.include_router(explainable_ai_router, prefix="/api/v1/ml/explain", tags=["explainable-ai"])

    # Root endpoint
    @app.get("/", tags=["root"])
    async def root():
        return {
            "service": "SessionLock Enterprise API",
            "version": "1.0.0",
            "docs": "/docs",
            "health": "/health",
        }

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn
    settings = get_settings()
    uvicorn.run(
        "sessionlock.api:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.environment == "development",
        log_config=None,
    )