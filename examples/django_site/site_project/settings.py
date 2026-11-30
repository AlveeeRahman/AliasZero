"""Settings for the AliasZero Django example. Everything secret comes from the environment."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "example-only-not-for-production")
DEBUG = os.environ.get("DJANGO_DEBUG", "0") == "1"
ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "127.0.0.1,localhost,testserver").split(",")

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.staticfiles",
    "aliaszero.django",
    "contact",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "site_project.urls"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": ["django.template.context_processors.request"]},
    }
]
DATABASES = {}
STATIC_URL = "static/"
USE_TZ = True

# ALIASZERO_SECRET is the same secret the Cloudflare Worker uses. Never commit it.
ALIASZERO = {
    "ENDPOINT": os.environ.get("ALIASZERO_ENDPOINT", "http://127.0.0.1:8090/inbound"),
    "SECRET": os.environ.get("ALIASZERO_SECRET", ""),
    "SUPPORT_ADDRESS": os.environ.get("ALIASZERO_SUPPORT_ADDRESS", "support@buildforpeople.dev"),
}
