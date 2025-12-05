from flask import Flask, request, jsonify
from flask_cors import CORS
import json
from pathlib import Path

app = Flask(__name__)
CORS(app)  # permitir peticiones desde localhost:5173 (Vite por defecto)

VAULT_FILE = Path("vault.json")


@app.get("/api/vault")
def get_vault():
    """
    Devuelve la bóveda cifrada si existe.
    Formato esperado:
    {
      "salt": "...",
      "nonce": "...",
      "ciphertext": "..."
    }
    Todos en base64 (strings).
    """
    if not VAULT_FILE.exists():
        return jsonify({"exists": False, "vault": None}), 200

    with VAULT_FILE.open("r", encoding="utf-8") as f:
        data = json.load(f)

    return jsonify({"exists": True, "vault": data}), 200


@app.post("/api/vault")
def save_vault():
    """
    Guarda la bóveda cifrada.
    El frontend debe mandar:
    {
      "salt": "...",
      "nonce": "...",
      "ciphertext": "..."
    }
    """
    payload = request.get_json()
    if not payload:
        return jsonify({"error": "JSON vacío"}), 400

    required_fields = {"salt", "nonce", "ciphertext"}
    if not required_fields.issubset(payload.keys()):
        return jsonify({"error": "Faltan campos en el JSON"}), 400

    with VAULT_FILE.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    # backend en http://localhost:5000
    app.run(host="127.0.0.1", port=5000, debug=True)
