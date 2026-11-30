# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Teacher login to sign up or unregister students

## Getting Started

1. Install the dependencies:

   ```
   pip install fastapi uvicorn
   ```

2. Configure the teacher account and session signing key in the environment. For example:

   ```
   export TEACHER_USERNAME=teacher
   export TEACHER_PASSWORD='choose-a-strong-password'
   export SESSION_SECRET='paste-at-least-32-random-characters-here'
   export COOKIE_SECURE=false # local HTTP development only
   ```

   Generate a session secret with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
   Set `COOKIE_SECURE=false` only for local development over HTTP; keep it enabled
   when serving the application over HTTPS. Credentials are not stored in the
   repository or in a plaintext JSON file.

3. Run the application:

   ```
   uvicorn src.app:app --reload
   ```

4. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities with their details and current participant count |
| GET    | `/auth/status`                                                    | Check whether the current browser has teacher access               |
| POST   | `/auth/login`                                                      | Log in with the configured teacher username and password            |
| POST   | `/auth/logout`                                                     | Clear the current teacher session                                   |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Sign up a student (teacher login required)                           |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Unregister a student (teacher login required)                   |

Activity browsing and participant lists remain public. Signup and unregister
requests require a valid teacher session, enforced by the API even if a client
bypasses the page controls. Sessions expire after eight hours.

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
