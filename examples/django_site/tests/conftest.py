import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "site_project.settings")


def pytest_configure():
    import django
    from django.test.utils import setup_test_environment

    django.setup()
    setup_test_environment()
