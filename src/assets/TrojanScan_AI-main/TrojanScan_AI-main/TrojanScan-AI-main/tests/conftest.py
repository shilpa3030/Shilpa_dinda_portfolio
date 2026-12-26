import io
import os
import shutil
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from backend.app_factory import create_app  # noqa: E402
from backend.security import limiter  # noqa: E402
from ml import train_model  # noqa: E402

CSRF = {"X-Requested-With": "TrojanScan-AI"}
ADMIN = {"username": "admin.user", "password": "Adm1n-Password!"}


@pytest.fixture(scope="session")
def trained_model(tmp_path_factory):
    """Train a small model once per test session (keeps the real ml/model.pkl untouched)."""
    d = tmp_path_factory.mktemp("model")
    model, card = str(d / "model.pkl"), str(d / "model_card.json")
    train_model.train(train_model.DATASET, train_model.META, model, card, n_estimators=25, quiet=True)
    return model, card


@pytest.fixture
def make_app(tmp_path, trained_model):
    def factory(**overrides):
        blocklist = tmp_path / "blocklist.csv"
        if not blocklist.exists():
            blocklist.write_text("sha256,name,source,added_on\n", encoding="utf-8")
        cfg = {
            "DATABASE_PATH": str(tmp_path / "test.db"), "UPLOAD_DIR": str(tmp_path / "uploads"),
            "INSTANCE_DIR": str(tmp_path / "instance"), "SECRET_KEY": "test-secret",
            "MODEL_PATH": trained_model[0], "MODEL_CARD_PATH": trained_model[1],
            "ISOLATED_WORKER": False, "RATE_LIMIT_SCANS_PER_MINUTE": 0, "RATE_LIMIT_LOGIN_PER_MINUTE": 0,
            "INTEL_LOCAL_HASH_FILE": str(blocklist), "INTEL_VT_ENABLED": False, "VT_API_KEY": "",
            "LOG_LEVEL": "WARNING", "TESTING": True,
        }
        cfg.update(overrides)
        limiter.reset()
        return create_app(cfg)
    return factory


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, username, password):
    return client.post("/api/auth/register", json={"username": username, "password": password}, headers=CSRF)


def login(client, username, password):
    return client.post("/api/auth/login", json={"username": username, "password": password}, headers=CSRF)


@pytest.fixture
def admin_client(client):
    assert register(client, **ADMIN).status_code == 201
    return client


def upload(client, name, data, headers=CSRF):
    return client.post("/api/scan", data={"file": (io.BytesIO(data), name)}, headers=headers,
                       content_type="multipart/form-data")


@pytest.fixture
def copy_model(tmp_path, trained_model):
    """A private copy of the trained model that a test may tamper with."""
    model, card = tmp_path / "m.pkl", tmp_path / "m.json"
    shutil.copy(trained_model[0], model)
    shutil.copy(trained_model[1], card)
    return str(model), str(card)
