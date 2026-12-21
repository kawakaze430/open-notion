"""Run the production URL module and migrations on an isolated PostgreSQL test database."""

import os
import secrets

SECRET_KEY = secrets.token_urlsafe(48)
USE_TZ = True
TIME_ZONE = "UTC"
OPEN_NOTION_SESSION_AUTHENTICATION = "rest_framework.authentication.SessionAuthentication"
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "rest_framework",
    "posthog.open_notion_core.apps.OpenNotionCoreConfig",
]
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
ROOT_URLCONF = "posthog.open_notion_core.feature_urls_registry"
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("PGDATABASE", "postgres"),
        "HOST": os.environ.get("PGHOST", "localhost"),
        "PORT": os.environ.get("PGPORT", "5432"),
        "USER": os.environ["PGUSER"],
        "PASSWORD": os.environ["PGPASSWORD"],
        "TEST": {"NAME": "test_open_notion_core"},
    }
}

STATIC_URL = "/static/"
MEDIA_URL = "/media/"
