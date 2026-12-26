"""Admin CLI.
    python manage.py init-db                                  create / migrate the database
    python manage.py create-user <username> --role admin      create an account (prompts for the password)
    python manage.py model-status                             verify the trained model and print its card summary"""
import argparse
import getpass
import sys

from backend.app_factory import create_app


def main(argv=None):
    ap = argparse.ArgumentParser(description="TrojanScan-AI management commands")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db")
    cu = sub.add_parser("create-user")
    cu.add_argument("username")
    cu.add_argument("--role", default="analyst", choices=["admin", "analyst", "viewer"])
    sub.add_parser("model-status")
    args = ap.parse_args(argv)

    app = create_app()
    with app.app_context():
        if args.cmd == "init-db":
            from backend import database
            print(f"Database ready at {app.config['DATABASE_PATH']} (schema v{database.init_db()})")
        elif args.cmd == "create-user":
            from backend.auth import create_user
            from backend.security import ApiError
            password = getpass.getpass("Password: ")
            if password != getpass.getpass("Repeat password: "):
                sys.exit("Passwords do not match")
            try:
                uid = create_user(args.username, password, args.role)
            except ApiError as e:
                sys.exit(e.message)
            print(f"Created user #{uid} '{args.username}' with role {args.role}")
        elif args.cmd == "model-status":
            service = app.extensions["trojanscan_model"]
            status = service.load()
            print(f"Status : {status['status']} - {status['message']}")
            if status["status"] == "ready":
                m = service.card["metrics"]
                print(f"Version: {status['version']}  synthetic data: {status['synthetic_training_data']}")
                print(f"Test   : accuracy {m['accuracy']}  macro-F1 {m['macro_f1']}  "
                      f"malicious FNR {m['malicious_vs_rest']['false_negative_rate']}")


if __name__ == "__main__":
    main()
