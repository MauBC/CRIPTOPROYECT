# Administrador de Contraseñas Seguro
### **Password Manager con React (Vite) + Flask + Cifrado local AES-GCM + PBKDF2 + Clave de Respaldo**

Este proyecto implementa un **administrador de contraseñas seguro** donde **todo el cifrado y descifrado ocurre en el navegador**, nunca en el backend.  
El backend únicamente almacena un “blob” cifrado (salt, nonce, ciphertext) y **no tiene acceso a ninguna contraseña en claro**.

El usuario puede:

- Crear una bóveda cifrada con una **contraseña maestra**.  
- Añadir, ver o eliminar contraseñas.  
- Generar una **clave de respaldo** (backup key).  
- Desbloquear usando contraseña maestra *o* clave de respaldo.  
- Cambiar la contraseña maestra (recifra toda la bóveda).  

---

# Tecnologías principales

## **Frontend**
| Librería | Uso |
|---------|-----|
| **React + Vite** | UI del cliente, estados, controles. |
| **Web Crypto API (crypto.subtle)** | Derivación PBKDF2, AES-GCM, exportación/importación de claves. |

## **Backend**
| Librería | Uso |
|---------|-----|
| **Flask** | Servidor HTTP simple. |
| **Flask-CORS** | Permite que el frontend (localhost:5173) acceda al backend (localhost:5000). |

---

# Arquitectura general

```
┌─────────────────┐       ┌───────────────────────────┐
│   FRONTEND       │       │        BACKEND            │
│ React + WebCrypto│       │ Flask (local)             │
│                  │       │                           │
│ PBKDF2 + AES-GCM │ <---> │ Guarda vault.json cifrado │
│ Cifrado local    │       │ No conoce claves ni datos │
└─────────────────┘       └───────────────────────────┘
```

El backend almacena únicamente:

```json
{
  "salt": "base64...",
  "nonce": "base64...",
  "ciphertext": "base64..."
}
```

No almacena contraseñas, llaves ni hashes de la contraseña maestra.  
La seguridad depende **completamente del cifrado local**.

---

# Fases importantes del sistema

## **1. Creación de bóveda**
Si al iniciar no existe `vault.json`, el usuario puede crear una nueva bóveda:

1. El usuario ingresa una **contraseña maestra**.
2. El frontend genera un **salt aleatorio**.
3. Se deriva una llave AES-256-GCM con:
   ```
   PBKDF2-HMAC-SHA-256
   iterations = 150000
   salt = aleatorio de 16 bytes
   ```
4. Se crea una bóveda vacía `{ entries: [] }`.
5. Se cifra usando AES-GCM en el frontend.
6. El backend almacena el resultado en `vault.json`.

## **2. Desbloqueo de bóveda con contraseña maestra**
Cuando existe `vault.json`:

1. El frontend solicita el JSON cifrado al backend.
2. Deriva la llave con PBKDF2 usando la contraseña ingresada.
3. Intenta descifrar con AES-GCM:
   - Si funciona → la contraseña es correcta.
   - Si falla → contraseña incorrecta o archivo modificado.

## **3. Desbloqueo de bóveda con clave de respaldo**
Si el usuario perdió la contraseña maestra pero guardó la **clave de respaldo**:

1. Se importa la clave AES directamente desde base64 (`extractable: false`).
2. Se usa para descifrar la bóveda.
3. No se permite volver a exportarla (por seguridad).

## **4. Gestión de entradas**
- El usuario puede añadir, ver o eliminar contraseñas.
- Estos cambios existen solo en la memoria del frontend.
- Para persistirlos, el usuario usa **“Guardar bóveda cifrada”**.
- Esto:
  - Recifra el JSON `{ entries }`.
  - Envía al backend.
  - Sobrescribe `vault.json`.

## **5. Clave de respaldo**
El usuario puede exportar la clave AES usada para cifrar la bóveda.

- Esto solo es posible cuando la llave se derivó vía PBKDF2 (es exportable).
- Permite recuperar la bóveda si se pierde la contraseña maestra.
- Debe guardarse offline.

## **6. Cambio de contraseña maestra**
Sin importar cómo se abrió la bóveda (master password o backup key):

1. Usuario ingresa dos veces la nueva contraseña.
2. Se valida coincidencia.
3. Se genera un **nuevo salt**.
4. Se deriva una **nueva llave AES** via PBKDF2.
5. Se recifra toda la bóveda con la nueva llave.
6. Se guarda en `vault.json`.
7. La sesión se cierra.
8. El usuario debe volver a desbloquear usando la nueva contraseña.

Esto revoca:

- la contraseña maestra anterior  
- la clave de respaldo anterior  

---

# Estructura del proyecto

```
project/
│
├── backend/
│   ├── main.py           # Servidor Flask simple
│   └── vault.json        # Bóveda cifrada (se genera solo)
│
├── frontend/
│   ├── src/
│   │   ├── App.jsx       # Lógica principal, UI, handlers
│   │   ├── crypto.js     # Derivación PBKDF2, AES-GCM, helpers
│   │   └── ...
│   └── index.html
│
└── README.md
```

---

# Cómo correr el proyecto

## **Backend**
```bash
cd backend
python main.py
```
Corre en: **http://127.0.0.1:5000**

## **Frontend**
```bash
cd frontend
npm install
npm run dev
```
Corre en: **http://localhost:5173**

---

# Seguridad del sistema

- La **contraseña maestra nunca sale del navegador**.  
- La llave derivada mediante PBKDF2 no se envía al backend.  
- Toda la bóveda está cifrada con AES-GCM (autenticidad + confidencialidad).  
- El backend es **ciego**: no conoce contraseñas ni llaves.  
- El usuario puede generar una **clave de respaldo** para recuperación.  
- Cambiar contraseña maestra **recifra** toda la bóveda y revoca claves previas.

---

# Conclusión

Se implemento un administrador de contraseñas robusto y seguro basado en principios reales usados por sistemas como Bitwarden o 1Password:

- Derivación fuerte de claves (PBKDF2 + salt).
- Cifrado autenticado (AES-GCM).
- Zero-knowledge backend.
- Clave de recuperación.
- Cambio de contraseña recifrando todo.
