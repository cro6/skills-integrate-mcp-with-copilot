"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

from fastapi import Cookie, Depends, FastAPI, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
import hashlib
import hmac
import os
from pathlib import Path
import time

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")

SESSION_COOKIE_NAME = "teacher_session"
SESSION_MAX_AGE = 8 * 60 * 60
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() not in {
    "false", "0", "no"
}


class LoginRequest(BaseModel):
    username: str
    password: str


def _teacher_configuration() -> tuple[str, str, str] | None:
    username = os.getenv("TEACHER_USERNAME")
    password = os.getenv("TEACHER_PASSWORD")
    session_secret = os.getenv("SESSION_SECRET")
    if (
        not username
        or not password
        or not session_secret
        or len(session_secret.encode()) < 32
    ):
        return None
    return username, password, session_secret


def _session_signature(username: str, issued_at: int, password: str,
                       session_secret: str) -> str:
    message = f"{username}:{issued_at}:{password}".encode()
    return hmac.new(session_secret.encode(), message, hashlib.sha256).hexdigest()


def _create_session_token(username: str, password: str, session_secret: str,
                          issued_at: int | None = None) -> str:
    timestamp = int(time.time()) if issued_at is None else issued_at
    signature = _session_signature(
        username, timestamp, password, session_secret
    )
    return f"{timestamp}.{signature}"


def _is_valid_session(token: str | None,
                      configuration: tuple[str, str, str],
                      now: int | None = None) -> bool:
    if not token:
        return False
    try:
        timestamp_text, signature = token.split(".", 1)
        issued_at = int(timestamp_text)
    except ValueError:
        return False

    current_time = int(time.time()) if now is None else now
    username, password, session_secret = configuration
    if issued_at > current_time or current_time - issued_at > SESSION_MAX_AGE:
        return False

    expected_signature = _session_signature(
        username, issued_at, password, session_secret
    )
    return hmac.compare_digest(
        signature.encode(), expected_signature.encode()
    )


def require_teacher(
    session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
) -> str:
    configuration = _teacher_configuration()
    if configuration is None:
        raise HTTPException(
            status_code=503,
            detail="Teacher authentication is not configured"
        )
    if not _is_valid_session(session, configuration):
        raise HTTPException(status_code=401, detail="Teacher login required")
    return configuration[0]


# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/auth/status")
def get_auth_status(request: Request):
    configuration = _teacher_configuration()
    authenticated = configuration is not None and _is_valid_session(
        request.cookies.get(SESSION_COOKIE_NAME), configuration
    )
    return {"authenticated": authenticated}


@app.post("/auth/login")
def login(credentials: LoginRequest, response: Response):
    configuration = _teacher_configuration()
    if configuration is None:
        raise HTTPException(
            status_code=503,
            detail="Teacher authentication is not configured"
        )

    username, password, session_secret = configuration
    valid_username = hmac.compare_digest(
        credentials.username.encode(), username.encode()
    )
    valid_password = hmac.compare_digest(
        credentials.password.encode(), password.encode()
    )
    if not valid_username or not valid_password:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    session = _create_session_token(username, password, session_secret)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    return {"message": "Logged in"}


@app.post("/auth/logout")
def logout(response: Response):
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    return {"message": "Logged out"}


@app.get("/activities")
def get_activities():
    return activities


@app.post("/activities/{activity_name}/signup")
def signup_for_activity(activity_name: str, email: str,
                        _: str = Depends(require_teacher)):
    """Sign up a student for an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete("/activities/{activity_name}/unregister")
def unregister_from_activity(activity_name: str, email: str,
                             _: str = Depends(require_teacher)):
    """Unregister a student from an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
