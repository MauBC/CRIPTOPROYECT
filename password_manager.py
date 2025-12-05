import os
import json
import base64
from getpass import getpass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type

CONFIG_FILE = "config.json"
VAULT_FILE = "vault.bin"


# ----------------- Utilidades base64 ----------------- #

def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def b64decode(data_str: str) -> bytes:
    return base64.b64decode(data_str.encode("utf-8"))


# ----------------- Derivación de llave (Argon2id) ----------------- #

def derive_key(master_password: str, salt: bytes, client_secret: bytes,
               time_cost: int = 3, memory_cost: int = 64 * 1024,
               parallelism: int = 1, hash_len: int = 32) -> bytes:
    """
    K = Argon2id(master_password || client_secret, salt)
    """
    secret = master_password.encode("utf-8") + client_secret
    key = hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=hash_len,
        type=Type.ID,
    )
    return key


# ----------------- Cifrado / Descifrado AES-GCM ----------------- #

def encrypt_vault(key: bytes, vault_data: dict) -> tuple[bytes, bytes]:
    """
    Cifra el JSON (vault_data) con AES-GCM.
    Devuelve (nonce, ciphertext_con_tag).
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # tamaño recomendado para GCM
    plaintext = json.dumps(vault_data).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce, ciphertext


def decrypt_vault(key: bytes, nonce: bytes, ciphertext: bytes) -> dict:
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    return json.loads(plaintext.decode("utf-8"))


# ----------------- Manejo de archivos ----------------- #

def config_exists() -> bool:
    return os.path.exists(CONFIG_FILE)


def vault_exists() -> bool:
    return os.path.exists(VAULT_FILE)


def load_config() -> dict:
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    # decodificar campos binarios
    cfg["salt"] = b64decode(cfg["salt"])
    cfg["client_secret"] = b64decode(cfg["client_secret"])
    return cfg


def save_config(cfg: dict) -> None:
    cfg_to_save = cfg.copy()
    cfg_to_save["salt"] = b64encode(cfg["salt"])
    cfg_to_save["client_secret"] = b64encode(cfg["client_secret"])
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg_to_save, f, indent=4)


def load_vault_raw() -> tuple[bytes, bytes]:
    with open(VAULT_FILE, "rb") as f:
        data = f.read()
    # Formato: nonce_len (1 byte) | nonce | ciphertext
    nonce_len = data[0]
    nonce = data[1:1 + nonce_len]
    ciphertext = data[1 + nonce_len:]
    return nonce, ciphertext


def save_vault_raw(nonce: bytes, ciphertext: bytes) -> None:
    nonce_len = len(nonce)
    with open(VAULT_FILE, "wb") as f:
        f.write(bytes([nonce_len]) + nonce + ciphertext)


# ----------------- Inicialización (primer uso) ----------------- #

def first_time_setup():
    print("=== Configuración inicial del Administrador de Contraseñas ===")
    while True:
        master1 = getpass("Crea una contraseña maestra: ")
        master2 = getpass("Repite la contraseña maestra: ")
        if master1 != master2:
            print("No coinciden. Intenta de nuevo.\n")
        elif len(master1) < 8:
            print("La contraseña debe tener al menos 8 caracteres.\n")
        else:
            master_password = master1
            break

    # Generamos salt y secreto del cliente
    salt = os.urandom(16)
    client_secret = os.urandom(16)

    # Parámetros Argon2id (podrías aumentar para más seguridad)
    argon_params = {
        "time_cost": 3,
        "memory_cost": 64 * 1024,  # 64 MiB
        "parallelism": 1,
        "hash_len": 32,
    }

    # Derivar llave K
    key = derive_key(master_password, salt, client_secret, **argon_params)

    # Crear bóveda vacía
    empty_vault = {"entries": []}

    # Cifrar y guardar
    nonce, ciphertext = encrypt_vault(key, empty_vault)
    save_vault_raw(nonce, ciphertext)

    # Guardar configuración
    cfg = {
        "salt": salt,
        "client_secret": client_secret,
        "argon_params": argon_params,
    }
    save_config(cfg)

    print("\nConfiguración completada. ¡No olvides tu contraseña maestra!")
    print("Si la pierdes, no hay forma práctica de recuperar las contraseñas.\n")


# ----------------- Funciones de negocio (CRUD de contraseñas) ----------------- #

def unlock_vault() -> tuple[dict, bytes, dict]:
    """
    Pide la contraseña maestra, deriva la llave y devuelve:
    - vault (diccionario)
    - key (bytes)
    - cfg (config)
    """
    cfg = load_config()
    salt = cfg["salt"]
    client_secret = cfg["client_secret"]
    argon_params = cfg["argon_params"]

    master_password = getpass("Introduce tu contraseña maestra: ")
    key = derive_key(master_password, salt, client_secret, **argon_params)

    if not vault_exists():
        raise RuntimeError("No se encontró la bóveda (vault.bin).")

    nonce, ciphertext = load_vault_raw()
    try:
        vault = decrypt_vault(key, nonce, ciphertext)
    except Exception:
        raise ValueError("No se pudo descifrar la bóveda. "
                         "Contraseña incorrecta o archivo alterado.")
    return vault, key, cfg


def list_entries(vault: dict):
    entries = vault.get("entries", [])
    if not entries:
        print("\nNo hay contraseñas guardadas.\n")
        return
    print("\n=== Contraseñas guardadas ===")
    for i, entry in enumerate(entries, start=1):
        print(f"{i}. {entry['nombre']} (usuario: {entry['usuario']})")
    print("")


def add_entry(vault: dict):
    print("\n=== Añadir nueva entrada ===")
    nombre = input("Nombre del servicio (ej. Gmail): ").strip()
    usuario = input("Usuario / email: ").strip()
    password = getpass("Contraseña a guardar: ")

    if "entries" not in vault:
        vault["entries"] = []

    vault["entries"].append(
        {"nombre": nombre, "usuario": usuario, "password": password}
    )
    print("Entrada añadida.\n")


def view_entry(vault: dict):
    entries = vault.get("entries", [])
    if not entries:
        print("\nNo hay contraseñas guardadas.\n")
        return

    list_entries(vault)
    try:
        idx = int(input("Número de entrada a ver: "))
        if idx < 1 or idx > len(entries):
            print("Índice inválido.\n")
            return
    except ValueError:
        print("Entrada inválida.\n")
        return

    e = entries[idx - 1]
    print("\n=== Detalle ===")
    print(f"Servicio : {e['nombre']}")
    print(f"Usuario  : {e['usuario']}")
    print(f"Password : {e['password']}\n")


def delete_entry(vault: dict):
    entries = vault.get("entries", [])
    if not entries:
        print("\nNo hay contraseñas guardadas.\n")
        return

    list_entries(vault)
    try:
        idx = int(input("Número de entrada a eliminar: "))
        if idx < 1 or idx > len(entries):
            print("Índice inválido.\n")
            return
    except ValueError:
        print("Entrada inválida.\n")
        return

    e = entries.pop(idx - 1)
    print(f"Entrada '{e['nombre']}' eliminada.\n")


def save_vault(vault: dict, key: bytes):
    nonce, ciphertext = encrypt_vault(key, vault)
    save_vault_raw(nonce, ciphertext)


# ----------------- Menú principal ----------------- #

def main_menu():
    if not config_exists():
        first_time_setup()

    while True:
        print("=== Administrador de Contraseñas ===")
        print("1. Desbloquear bóveda")
        print("2. Salir")
        choice = input("Opción: ").strip()

        if choice == "1":
            try:
                vault, key, cfg = unlock_vault()
            except ValueError as e:
                print(f"\n[ERROR] {e}\n")
                continue
            except Exception as e:
                print(f"\n[ERROR] {e}\n")
                continue

            # Submenú mientras la bóveda está abierta
            while True:
                print("=== Bóveda abierta ===")
                print("1. Listar entradas")
                print("2. Ver entrada")
                print("3. Añadir entrada")
                print("4. Eliminar entrada")
                print("5. Guardar y cerrar bóveda")
                sub = input("Opción: ").strip()

                if sub == "1":
                    list_entries(vault)
                elif sub == "2":
                    view_entry(vault)
                elif sub == "3":
                    add_entry(vault)
                elif sub == "4":
                    delete_entry(vault)
                elif sub == "5":
                    save_vault(vault, key)
                    print("Bóveda guardada y cerrada.\n")
                    break
                else:
                    print("Opción inválida.\n")

        elif choice == "2":
            print("Saliendo...")
            break
        else:
            print("Opción inválida.\n")


if __name__ == "__main__":
    main_menu()
