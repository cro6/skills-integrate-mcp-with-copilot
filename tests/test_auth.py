import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException, Response

from src import app as activities_app


class TeacherAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {
            "TEACHER_USERNAME": "teacher",
            "TEACHER_PASSWORD": "safe-test-password",
            "SESSION_SECRET": "test-secret-with-at-least-32-characters",
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_login_sets_http_only_session_cookie(self):
        response = Response()

        result = activities_app.login(
            activities_app.LoginRequest(
                username="teacher",
                password="safe-test-password",
            ),
            response,
        )

        self.assertEqual(result, {"message": "Logged in"})
        cookie = response.headers["set-cookie"]
        self.assertIn("teacher_session=", cookie)
        self.assertIn("httponly", cookie.lower())
        self.assertIn("samesite=strict", cookie.lower())

    def test_invalid_credentials_are_rejected(self):
        with self.assertRaises(HTTPException) as error:
            activities_app.login(
                activities_app.LoginRequest(
                    username="student",
                    password="incorrect",
                ),
                Response(),
            )

        self.assertEqual(error.exception.status_code, 401)

    def test_login_accepts_unicode_credentials(self):
        with patch.dict(os.environ, {
            "TEACHER_USERNAME": "professeur",
            "TEACHER_PASSWORD": "élève-classes",
        }):
            response = Response()
            result = activities_app.login(
                activities_app.LoginRequest(
                    username="professeur",
                    password="élève-classes",
                ),
                response,
            )

        self.assertEqual(result, {"message": "Logged in"})
        self.assertIn("teacher_session=", response.headers["set-cookie"])

    def test_session_rejects_tampering_and_expiration(self):
        configuration = (
            "teacher",
            "safe-test-password",
            "test-secret-with-at-least-32-characters",
        )
        token = activities_app._create_session_token(
            *configuration,
            issued_at=100,
        )

        self.assertTrue(
            activities_app._is_valid_session(token, configuration, now=101)
        )
        self.assertFalse(
            activities_app._is_valid_session(
                f"{token}tampered", configuration, now=101
            )
        )
        self.assertFalse(
            activities_app._is_valid_session(
                token,
                configuration,
                now=100 + activities_app.SESSION_MAX_AGE + 1,
            )
        )

    def test_teacher_dependency_accepts_only_valid_session(self):
        with self.assertRaises(HTTPException) as error:
            activities_app.require_teacher(None)
        self.assertEqual(error.exception.status_code, 401)

        token = activities_app._create_session_token(
            "teacher",
            "safe-test-password",
            "test-secret-with-at-least-32-characters",
        )
        self.assertEqual(activities_app.require_teacher(token), "teacher")

    def test_signup_and_unregister_routes_require_teacher_authentication(self):
        protected_paths = {
            "/activities/{activity_name}/signup",
            "/activities/{activity_name}/unregister",
        }
        protected_routes = {
            route.path: route
            for route in activities_app.app.routes
            if route.path in protected_paths
        }

        self.assertEqual(set(protected_routes), protected_paths)
        for route in protected_routes.values():
            self.assertIn(
                activities_app.require_teacher,
                [dependency.call for dependency in route.dependant.dependencies],
            )


if __name__ == "__main__":
    unittest.main()
