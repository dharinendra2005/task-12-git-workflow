"""Secured FastAPI Login and Registration Backend (Task 11).

Fixes all vulnerabilities present in `vulnerable_login.py`:
- Parameterized SQLite queries via `UserRepository` (prevents SQL injection).
- `bcrypt` password hashing (eliminates plain-text password storage).
- Strict username, email, and password validation.
- Environment-based configuration, sliding-window login rate limiting, signed JWT
  session tokens, and generic safe error responses.
"""

from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from config import Settings, load_settings
from database import DatabaseOperationError, DuplicateUserError, UserRepository
from security import (
    LoginRateLimiter,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from validators import (
    validate_email,
    validate_login_credentials,
    validate_password_strength,
    validate_username,
)


class RegisterRequest(BaseModel):
    """Request schema for user registration."""

    username: str
    email: str
    password: str


class LoginRequest(BaseModel):
    """Request schema for user authentication."""

    username: str
    password: str


class ChangePasswordRequest(BaseModel):
    """Request schema for authenticated password updates."""

    current_password: str
    new_password: str


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    """Create and configure a FastAPI application instance."""
    cfg = settings or load_settings()
    app = FastAPI(
        title="Task 11 Secure Login Backend",
        description="Security-reviewed FastAPI authentication API with bcrypt, parameterized SQLite, and rate limiting.",
        version="1.0.0",
    )

    app.state.settings = cfg
    app.state.repo = UserRepository(cfg.db_path)
    app.state.rate_limiter = LoginRateLimiter(
        max_attempts=cfg.rate_limit_max_attempts,
        window_seconds=cfg.rate_limit_window_seconds,
    )

    @app.exception_handler(DatabaseOperationError)
    async def handle_database_error(_request: Request, _exc: DatabaseOperationError):
        # Never expose internal SQLite error messages or schema details to clients.
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal service error occurred. Please try again later."},
        )

    def get_current_user(authorization: Optional[str] = Header(default=None)):
        """Authenticate caller using a Bearer JWT token and return public user info."""
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid authorization header.",
            )
        token = authorization.split(" ", 1)[1].strip()
        payload = decode_access_token(token, app.state.settings.secret_key)
        if not payload or "sub" not in payload:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired access token.",
            )
        try:
            user_id = int(str(payload["sub"]))
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid access token subject.",
            ) from exc

        user = app.state.repo.get_public_user_by_id(user_id)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authenticated user no longer exists.",
            )
        return user

    @app.get("/health")
    def health_check():
        """Return service health status."""
        return {"status": "healthy", "service": "Task 11 Secure Login Backend"}

    @app.post("/register", status_code=status.HTTP_201_CREATED)
    def register_user(payload: RegisterRequest):
        """Validate inputs, hash password with bcrypt, and register a new user."""
        try:
            username = validate_username(payload.username)
            email = validate_email(payload.email)
            password = validate_password_strength(payload.password)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        password_hash = hash_password(password)
        try:
            created_user = app.state.repo.create_user(username, email, password_hash)
        except DuplicateUserError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username or email is already registered.",
            ) from exc

        return {
            "message": "User registered successfully.",
            "user": created_user,
        }

    @app.post("/login")
    def login_user(payload: LoginRequest, request: Request):
        """Authenticate a user with rate limiting, bcrypt check, and JWT token issuance."""
        try:
            username, password = validate_login_credentials(payload.username, payload.password)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        client_host = request.client.host if request.client else "unknown"
        rate_key = f"{client_host}:{username.lower()}"

        if app.state.rate_limiter.is_blocked(rate_key):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Please wait before trying again.",
            )

        user_record = app.state.repo.get_user_for_login(username)
        # Always run generic invalid-credentials failure without revealing whether username exists.
        if not user_record or not verify_password(password, user_record["password_hash"]):
            app.state.rate_limiter.record_failure(rate_key)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        app.state.rate_limiter.reset(rate_key)
        access_token = create_access_token(
            user_id=user_record["id"],
            username=user_record["username"],
            secret_key=app.state.settings.secret_key,
            expires_minutes=app.state.settings.access_token_expire_minutes,
        )

        return {
            "message": "Login successful.",
            "access_token": access_token,
            "token_type": "bearer",
            "user": {
                "id": user_record["id"],
                "username": user_record["username"],
                "email": user_record["email"],
                "created_at": user_record["created_at"],
            },
        }

    @app.get("/me")
    def read_current_user(current_user=Depends(get_current_user)):
        """Return public profile fields for the currently authenticated user."""
        return {"user": current_user}

    @app.post("/change-password")
    def change_password(
        payload: ChangePasswordRequest,
        current_user=Depends(get_current_user),
    ):
        """Allow an authenticated user to rotate their password securely."""
        if not payload.current_password or not payload.current_password.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Current password cannot be empty.",
            )

        stored_hash = app.state.repo.get_password_hash_by_id(current_user["id"])
        if not stored_hash or not verify_password(payload.current_password, stored_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Current password is incorrect.",
            )

        try:
            new_password = validate_password_strength(payload.new_password)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        if new_password == payload.current_password:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="New password must be different from the current password.",
            )

        updated_hash = hash_password(new_password)
        app.state.repo.update_password_hash(current_user["id"], updated_hash)
        return {"message": "Password updated successfully."}

    return app


app = create_app()
