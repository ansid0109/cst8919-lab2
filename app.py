import logging
import json
import os

from flask import Flask, jsonify, render_template_string, request


app = Flask(__name__)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

VALID_USERNAME = os.getenv("VALID_USERNAME", "admin")
VALID_PASSWORD = os.getenv("VALID_PASSWORD", "password")


def log_login_attempt(outcome, username):
    app.logger.log(
        logging.INFO if outcome == "success" else logging.WARNING,
        json.dumps(
            {
                "event": "login_attempt",
                "outcome": outcome,
                "username": username,
                "ip": request.remote_addr,
            }
        ),
    )


@app.route("/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True) or {}
    username = payload.get("username", "")
    password = payload.get("password", "")

    if username == VALID_USERNAME and password == VALID_PASSWORD:
        log_login_attempt("success", username)
        return jsonify({"message": "Login successful"}), 200

    log_login_attempt("failed", username)
    return jsonify({"message": "Invalid credentials"}), 401


if __name__ == "__main__":
    app.run(debug=True)