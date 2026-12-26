"""Application factory (kept out of backend/__init__.py so the analysis worker imports stay light)."""
import os

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from backend import database
from backend.auth import init_auth
from backend.config import ROOT, load_config
from backend.logging_setup import setup_logging
from backend.ml_inference import ModelService
from backend.routes import api
from backend.security import error_response, init_security

FRONTEND = os.path.join(ROOT, "frontend")


def create_app(overrides=None):
    app = Flask(__name__, static_folder=FRONTEND, static_url_path="/static")
    app.config.update(load_config(overrides))
    logger = setup_logging(app)
    init_security(app)
    if app.config["CORS_ORIGINS"]:
        from flask_cors import CORS
        CORS(app, resources={r"/api/*": {"origins": app.config["CORS_ORIGINS"]}}, supports_credentials=True)
    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)
    with app.app_context():
        version = database.init_db()
    app.extensions["trojanscan_model"] = ModelService(app.config["MODEL_PATH"], app.config["MODEL_CARD_PATH"])
    init_auth(app)
    app.register_blueprint(api)

    @app.get("/")
    def index():
        return send_from_directory(FRONTEND, "index.html")

    @app.get("/logo.png")
    def logo():
        return send_from_directory(FRONTEND, "logo.png", mimetype="image/png")

    @app.get("/favicon.ico")
    def favicon():
        return send_from_directory(FRONTEND, "logo.png", mimetype="image/png")

    @app.errorhandler(HTTPException)
    def http_error(e):
        if request.path.startswith("/api/"):
            messages = {413: f"File too large (max {app.config['MAX_UPLOAD_MB']} MB)", 404: "Not found",
                        405: "Method not allowed"}
            return error_response(messages.get(e.code, e.description), e.code, e.name.lower().replace(" ", "_"))
        if e.code == 404:
            return send_from_directory(FRONTEND, "index.html")
        return e

    @app.errorhandler(Exception)
    def unhandled(e):
        logger.exception("unhandled error")
        return error_response("Internal server error", 500, "internal_error")

    status = app.extensions["trojanscan_model"].load()
    logger.info("startup", extra={"event": "startup", "status": f"db schema v{version}, model {status['status']}"})
    return app
