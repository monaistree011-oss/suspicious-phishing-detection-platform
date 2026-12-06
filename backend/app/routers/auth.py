from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session
from ..auth import (
    COOKIE_NAME,
    create_access_token,
    get_current_user,
    verify_password,
)
from ..database import get_db
from ..models import User
from ..schemas import LoginRequest, ProfileUpdateRequest, UserOut

router = APIRouter(tags=["auth"])


def _set_auth_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24,
        path="/",
    )


@router.post("/api/auth/login", response_model=UserOut)
def login(payload: LoginRequest, response: Response, db: Session = Depends(get_db)):
    ident = payload.username.strip().lower()
    user = db.query(User).filter(User.email.ilike(ident)).first()
    if not user and "@" not in ident:
        user = db.query(User).filter(User.email.ilike(f"{ident}@%")).first()

    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = create_access_token(user)
    _set_auth_cookie(response, token)
    return user


@router.post("/api/auth/sso", response_model=UserOut)
def sso_login(response: Response, db: Session = Depends(get_db)):
    """Dev SSO stub: signs in the seeded Monaistre account (or first admin)."""
    user = (
        db.query(User).filter(User.email == "monaistre@meridian.example").first()
        or db.query(User).filter(User.is_admin.is_(True)).first()
        or db.query(User).first()
    )
    if not user:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No seeded users found. Run python seed.py first.",
        )

    token = create_access_token(user)
    _set_auth_cookie(response, token)
    return user


@router.post("/api/auth/logout")
def logout(response: Response):
    response.delete_cookie(key=COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/api/me", response_model=UserOut)
def get_me(user: User = Depends(get_current_user)):
    return user


@router.patch("/api/me", response_model=UserOut)
def update_me(
    payload: ProfileUpdateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.name is not None and payload.name.strip():
        user.name = payload.name.strip()
    if payload.country is not None:
        user.country = payload.country.strip() or None
    db.commit()
    db.refresh(user)
    return user
