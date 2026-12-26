"""TrojanScan-AI entry point. Run: python app.py  ->  http://127.0.0.1:5000"""
from backend.app_factory import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host=app.config["HOST"], port=app.config["PORT"], debug=False, threaded=True)
