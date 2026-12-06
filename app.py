import os
import secrets
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, HTTPException, Request, status, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select, update, case, delete
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware
from pwdlib import PasswordHash
from sqlalchemy.dialects.postgresql import insert
from database import get_db
from models import User, Task, LoginAttempt


app = FastAPI(title="To-Do List")

templates = Jinja2Templates(directory="templates")

SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    raise ValueError("SECRET_KEY is not configured.")
def make_login_attempt_key(scope: str, value: str) -> str:
    message = f"{scope}:{value}".encode()
    return hmac.new(
        SECRET_KEY.encode(),
        message,
        hashlib.sha256
    ).hexdigest()
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW = timedelta(minutes=15)
LOGIN_BLOCK_DURATION = timedelta(minutes=15)
def is_login_attempt_blocked(
    db: Session,
    key_hash: str,
    now: datetime
) -> bool:
    attempt = db.get(LoginAttempt, key_hash)

    if attempt is None or attempt.blocked_until is None:
        return False

    return attempt.blocked_until > now
def record_failed_login_attempt(
    db: Session,
    key_hash: str,
    now: datetime
) -> None:
    table = LoginAttempt.__table__
    window_expired = table.c.window_started_at <= now - LOGIN_WINDOW

    statement = insert(LoginAttempt).values(
        key_hash=key_hash,
        failed_attempts=1,
        window_started_at=now,
        blocked_until=None
    )

    statement = statement.on_conflict_do_update(
        index_elements=[LoginAttempt.key_hash],
        set_={
            "failed_attempts": case(
                (window_expired, 1),
                else_=table.c.failed_attempts + 1
            ),
            "window_started_at": case(
                (window_expired, now),
                else_=table.c.window_started_at
            ),
            "blocked_until": case(
                (window_expired, None),
                (
                    table.c.failed_attempts + 1 >= LOGIN_MAX_ATTEMPTS,
                    now + LOGIN_BLOCK_DURATION
                ),
                else_=table.c.blocked_until
            )
        }
    )

    db.execute(statement)
    db.commit()
def cleanup_expired_login_attempts(
    db: Session,
    now: datetime
) -> None:
    statement = delete(LoginAttempt).where(
        LoginAttempt.window_started_at <= now - LOGIN_WINDOW,
        (
            LoginAttempt.blocked_until.is_(None)
            | (LoginAttempt.blocked_until <= now)
        )
    )

    result = db.execute(statement)

    if result.rowcount:
        db.commit()
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    session_cookie="todo_session",
    max_age=60 * 60 * 24 * 7,
    same_site="lax",
    https_only=os.getenv("ENVIRONMENT") == "production"
)
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    return response
password_hash = PasswordHash.recommended()
def verify_csrf(request: Request):
    session_token = request.session.get("csrf_token")
    request_token = request.headers.get("X-CSRF-Token")
    if (not session_token or not request_token or not secrets.compare_digest(session_token, request_token)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token.")


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(min_length=7, max_length=128)


class UserLogin(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=7, max_length=128)


class TaskCreate(BaseModel):
    task: str = Field(min_length=1, max_length=500)


class AccountDelete(BaseModel):
    password: str = Field(min_length=7, max_length=128)




def get_current_user(
    request: Request,
    db: Session = Depends(get_db)
):
    user_id = request.session.get("user_id")

    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,detail="Please log in.")

    user = db.get(User, user_id)

    if user is None:
        request.session.clear()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,detail="User session is invalid.")

    return user

@app.get("/", response_class=HTMLResponse)
def read_root(request: Request, db: Session = Depends(get_db)):
    user_id = request.session.get("user_id")

    if user_id:
        user = db.get(User, user_id)

        if user:
            request.session.setdefault("csrf_token",secrets.token_urlsafe(32))

            return templates.TemplateResponse(request=request,name="index.html",context={"user": user,"csrf_token": request.session["csrf_token"]})

        request.session.clear()

    request.session.setdefault("csrf_token",secrets.token_urlsafe(32))

    return templates.TemplateResponse(request=request,name="auth.html",context={"csrf_token": request.session["csrf_token"]})
@app.post("/register", status_code=status.HTTP_201_CREATED, dependencies=[Depends(verify_csrf)])
def register(payload: UserCreate,request: Request,db: Session = Depends(get_db)):
    username = payload.username.strip()
    email = str(payload.email).strip().lower()

    if len(username) < 3:
        raise HTTPException(status_code=400, detail="Username must contain atleast 3 character")

    if len(payload.password) < 7:
        raise HTTPException(status_code=400,detail="Password must contain at least 8 characters.")

    existing_user = db.scalar(select(User).where((User.username == username) | (User.email == email)))

    if existing_user:
        raise HTTPException(status_code=409,detail="Username or email is already registered.")

    user = User(username=username,email=email,password_hash=password_hash.hash(payload.password))

    db.add(user)

    try:
        db.commit()
        db.refresh(user)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Could not create account."
        )

    request.session.clear()
    request.session["user_id"] = user.id
    request.session["csrf_token"] = secrets.token_urlsafe(32)

    return {"message": "Account created successfully."}

@app.post("/login", dependencies=[Depends(verify_csrf)])
def login(payload: UserLogin,request: Request,db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    cleanup_expired_login_attempts(db, now)
    username = payload.username.strip()
    if request.client is None:
        raise HTTPException(
            status_code=400,
            detail="Unable to identify the client."
        )

    client_ip = request.client.host

    ip_key = make_login_attempt_key("ip", client_ip)
    user_ip_key = make_login_attempt_key(
        "username_ip",
        f"{username.lower()}:{client_ip}"
    )

    # Check both rate-limit buckets before verifying credentials.
    if (
        is_login_attempt_blocked(db, ip_key, now)
        or is_login_attempt_blocked(db, user_ip_key, now)
    ):
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Try again later."
        )

    user = db.scalar(
        select(User).where(User.username == username)
    )

    if not user or not password_hash.verify(
        payload.password,
        user.password_hash
    ):
        record_failed_login_attempt(db, ip_key, now)
        record_failed_login_attempt(db, user_ip_key, now)

        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password."
        )

   # Clear both rate-limit buckets after a successful login.
    db.execute(
        delete(LoginAttempt).where(
            LoginAttempt.key_hash.in_([ip_key, user_ip_key])
        )
    )
    db.commit()
    request.session.clear()
    request.session["user_id"] = user.id
    request.session["csrf_token"] = secrets.token_urlsafe(32)

    return {"message": "Login successful."}

@app.post("/logout", dependencies=[Depends(verify_csrf)])
def logout(request: Request):
    request.session.clear()
    return {"message": "Logged out successfully."}

@app.get("/me")
def current_account(user: User = Depends(get_current_user)):
    return {
        "username": user.username,
        "email": user.email
    }


@app.get("/tasks")
def view_tasks(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    rows = db.scalars(
        select(Task)
        .where(Task.user_id == user.id)
        .order_by(Task.id.asc())
    ).all()

    formatted_tasks = [
        {
            "number": i,
            "task": row.task,
            "completed": row.completed
        }
        for i, row in enumerate(rows, start=1)
    ]

    return {"tasks": formatted_tasks}


@app.post("/tasks", status_code=status.HTTP_201_CREATED, dependencies=[Depends(verify_csrf)])
def add_task(
    payload: TaskCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    task_text = payload.task.strip()

    if not task_text:
        raise HTTPException(
            status_code=400,
            detail="Task cannot be empty."
        )

    task = Task(
        task=task_text,
        completed=False,
        user_id=user.id
    )

    db.add(task)
    db.commit()

    return {"message": "Task added!"}


@app.put("/tasks/{task_number}/complete", dependencies=[Depends(verify_csrf)])
def complete_task(
    task_number: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    tasks = db.scalars(
        select(Task)
        .where(Task.user_id == user.id)
        .order_by(Task.id.asc())
    ).all()

    if task_number < 1 or task_number > len(tasks):
        raise HTTPException(
            status_code=400,
            detail="Invalid task number."
        )

    task = tasks[task_number - 1]
    task.completed = True

    db.commit()

    return {"message": "Task marked as completed!"}


@app.delete("/tasks/{task_number}", dependencies=[Depends(verify_csrf)])
def remove_task(
    task_number: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    tasks = db.scalars(
        select(Task)
        .where(Task.user_id == user.id)
        .order_by(Task.id.asc())
    ).all()

    if task_number < 1 or task_number > len(tasks):
        raise HTTPException(
            status_code=400,
            detail="Invalid task number."
        )

    db.delete(tasks[task_number - 1])
    db.commit()

    return {"message": "Removed successfully"}


@app.delete("/account", dependencies=[Depends(verify_csrf)])
def delete_account(
    payload: AccountDelete,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not password_hash.verify(
        payload.password,
        user.password_hash
    ):
        raise HTTPException(
            status_code=403,
            detail="Incorrect password."
        )

    db.delete(user)
    db.commit()

    request.session.clear()

    return {"message": "Account deleted successfully."}
