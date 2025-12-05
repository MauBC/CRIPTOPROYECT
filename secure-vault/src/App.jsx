// src/App.jsx
import { useEffect, useState } from "react";
import {
  arrayBufferToBase64,
  base64ToArrayBuffer,
  deriveKeyFromPassword,
  encryptVault,
  decryptVault,
  exportBackupKey,
  importKeyFromBackup,
} from "./crypto";


const BACKEND_URL = "http://127.0.0.1:5000";

function App() {
  const [masterPassword, setMasterPassword] = useState("");
  const [newMasterPassword, setNewMasterPassword] = useState("");
  const [newMasterPasswordConfirm, setNewMasterPasswordConfirm] = useState("");

  const [vaultLoaded, setVaultLoaded] = useState(false); // hay vault cifrada en el backend
  const [vaultEncrypted, setVaultEncrypted] = useState(null); // {salt, nonce, ciphertext}
  const [entries, setEntries] = useState([]); // bóveda en claro
  const [isUnlocked, setIsUnlocked] = useState(false);
  const [message, setMessage] = useState("");
  const [currentKey, setCurrentKey] = useState(null);      // AES key actual
  const [backupKeyText, setBackupKeyText] = useState("");  // para mostrar la clave de respaldo
  const [backupInput, setBackupInput] = useState("");      // para pegar una backup key y desbloquear

  const [newService, setNewService] = useState("");
  const [newUser, setNewUser] = useState("");
  const [newPass, setNewPass] = useState("");
  
  // Al cargar la app, preguntar al backend si ya existe bóveda
  useEffect(() => {
    const fetchVault = async () => {
      try {
        const res = await fetch(`${BACKEND_URL}/api/vault`);
        const data = await res.json();
        if (data.exists && data.vault) {
          setVaultLoaded(true);
          setVaultEncrypted(data.vault);
          setMessage("Bóveda encontrada. Introduce tu contraseña maestra para desbloquear.");
        } else {
          setVaultLoaded(false);
          setVaultEncrypted(null);
          setMessage("No hay bóveda aún. Crea una nueva con una contraseña maestra.");
        }
      } catch (err) {
        console.error(err);
        setMessage("Error al conectar con el backend.");
      }
    };

    fetchVault();
  }, []);

  // Crear una nueva bóveda vacía
const handleCreateVault = async () => {
  // 1. Validar que haya contraseña maestra
  if (!masterPassword) {
    setMessage("Introduce una contraseña maestra para crear la bóveda.");
    return;
  }

  try {
    // 2. Generar un salt nuevo (16 bytes)
    const saltBytes = window.crypto.getRandomValues(new Uint8Array(16));

    // 3. Derivar la llave AES-GCM a partir de la contraseña + salt
    //    (extractable = true para poder exportarla como clave de respaldo)
    const key = await deriveKeyFromPassword(masterPassword, saltBytes, true);

    // 4. Bóveda inicial vacía
    const initialVault = { entries: [] };

    // 5. Cifrar la bóveda
    const { nonceB64, ciphertextB64 } = await encryptVault(key, initialVault);

    // 6. Preparar payload para el backend
    const payload = {
      salt: arrayBufferToBase64(saltBytes.buffer),
      nonce: nonceB64,
      ciphertext: ciphertextB64,
    };

    // 7. Guardar en backend
    const res = await fetch(`${BACKEND_URL}/api/vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      setMessage("Error al guardar la bóveda en el backend.");
      return;
    }

    // 8. Actualizar estado en el front
    setVaultEncrypted(payload);
    setVaultLoaded(true);
    setEntries(initialVault.entries);
    setIsUnlocked(true);
    setCurrentKey(key);
    setBackupKeyText("");
    setMessage("Bóveda creada y desbloqueada.");
  } catch (err) {
    console.error(err);
    setMessage("Error al crear la bóveda.");
  }
};


  // Desbloquear bóveda existente
  const handleUnlock = async () => {
    if (!vaultEncrypted) {
      setMessage("No hay bóveda en el backend. Crea una nueva.");
      return;
    }
    if (!masterPassword) {
      setMessage("Introduce tu contraseña maestra.");
      return;
    }

    try {
      const saltBytes = new Uint8Array(base64ToArrayBuffer(vaultEncrypted.salt));
      const key = await deriveKeyFromPassword(masterPassword, saltBytes);

      const vaultObj = await decryptVault(
        key,
        vaultEncrypted.nonce,
        vaultEncrypted.ciphertext
      );

      setEntries(vaultObj.entries || []);
      setIsUnlocked(true);
      setCurrentKey(key);
      setMessage("Bóveda desbloqueada correctamente.");
    } catch (err) {
      console.error(err);
      // Si falla, puede ser contraseña incorrecta o archivo modificado
      setMessage("No se pudo desbloquear la bóveda. Contraseña incorrecta o datos dañados.");
    }
  };

  // Añadir una entrada en memoria
  const handleAddEntry = () => {
    if (!newService || !newUser || !newPass) {
      setMessage("Completa todos los campos para añadir una entrada.");
      return;
    }

    const updated = [
      ...entries,
      {
        service: newService,
        user: newUser,
        password: newPass,
      },
    ];
    setEntries(updated);
    setNewService("");
    setNewUser("");
    setNewPass("");
    setMessage("Entrada añadida (recuerda Guardar bóveda).");
  };

  // Eliminar una entrada en memoria
  const handleDeleteEntry = (index) => {
    const updated = entries.filter((_, i) => i !== index);
    setEntries(updated);
    setMessage("Entrada eliminada (recuerda Guardar bóveda).");
  };

  // Guardar bóveda cifrada en backend
  const handleSaveVault = async () => {
  if (!isUnlocked || !entries) {
    setMessage("La bóveda debe estar desbloqueada.");
    return;
  }

  try {
    let key = currentKey;

    // Si por alguna razón no la tenemos en estado, la derivamos de nuevo
    if (!key) {
      if (!masterPassword || !vaultEncrypted) {
        setMessage("Falta contraseña maestra o salt.");
        return;
      }
      const saltBytes = new Uint8Array(base64ToArrayBuffer(vaultEncrypted.salt));
      key = await deriveKeyFromPassword(masterPassword, saltBytes);
      setCurrentKey(key);
    }

    // Necesitamos un salt (si no había, generamos uno nuevo)
    let saltBytes;
    if (vaultEncrypted && vaultEncrypted.salt) {
      saltBytes = new Uint8Array(base64ToArrayBuffer(vaultEncrypted.salt));
    } else {
      saltBytes = window.crypto.getRandomValues(new Uint8Array(16));
    }

    const vaultObj = { entries };
    const { nonceB64, ciphertextB64 } = await encryptVault(key, vaultObj);

    const payload = {
      salt: arrayBufferToBase64(saltBytes.buffer),
      nonce: nonceB64,
      ciphertext: ciphertextB64,
    };

    const res = await fetch(`${BACKEND_URL}/api/vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      setMessage("Error al guardar la bóveda en el backend.");
      return;
    }

    setVaultEncrypted(payload);
    setMessage("Bóveda cifrada y guardada correctamente.");
  } catch (err) {
    console.error(err);
    setMessage("Error al cifrar/guardar la bóveda.");
  }
};
const handleChangeMasterPassword = async () => {
  if (!isUnlocked || !entries) {
    setMessage("La bóveda debe estar desbloqueada.");
    return;
  }

  if (!newMasterPassword || !newMasterPasswordConfirm) {
    setMessage("Completa ambos campos de nueva contraseña.");
    return;
  }

  if (newMasterPassword !== newMasterPasswordConfirm) {
    setMessage("Las contraseñas nuevas no coinciden.");
    return;
  }

  try {
    // 1. Generar nuevo salt
    const newSaltBytes = window.crypto.getRandomValues(new Uint8Array(16));

    // 2. Derivar nueva llave desde la nueva contraseña maestra
    const newKey = await deriveKeyFromPassword(
      newMasterPassword,
      newSaltBytes,
      true
    );

    // 3. Recifrar la bóveda con la nueva llave
    const vaultObj = { entries };
    const { nonceB64, ciphertextB64 } = await encryptVault(newKey, vaultObj);

    // 4. Guardar en el backend
    const payload = {
      salt: arrayBufferToBase64(newSaltBytes.buffer),
      nonce: nonceB64,
      ciphertext: ciphertextB64,
    };

    const res = await fetch(`${BACKEND_URL}/api/vault`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      setMessage("Error al actualizar la bóveda con la nueva contraseña.");
      return;
    }

    // 5. Actualizar estado interno
    setVaultEncrypted(payload);
    setCurrentKey(null);           // limpiamos llave en memoria
    setIsUnlocked(false);          // cerramos la bóveda
    setEntries([]);                // limpiamos vista de entradas

    // 6. Limpiar campos
    setNewMasterPassword("");
    setNewMasterPasswordConfirm("");
    setMasterPassword("");         // para que la escriba de nuevo en la parte de arriba

    setMessage(
      "Contraseña maestra cambiada correctamente. Vuelve a desbloquear la bóveda usando la nueva contraseña."
    );
  } catch (err) {
    console.error(err);
    setMessage("Error al cambiar la contraseña maestra.");
  }
};



return (
  <div style={{ maxWidth: "900px", margin: "0 auto", padding: "1rem" }}>
    <h1>Administrador de Contraseñas Seguro</h1>

    {message && (
      <p>
        <strong>Estado:</strong> {message}
      </p>
    )}

    {/* Sección contraseña maestra */}
    <div style={{ border: "1px solid #ccc", padding: "1rem", borderRadius: "8px" }}>
      <h2>Contraseña maestra</h2>
      <p>
        La contraseña maestra nunca se envía al servidor, solo se usa localmente
        para derivar la llave de cifrado.
      </p>
      <input
        type="password"
        placeholder="Contraseña maestra"
        value={masterPassword}
        onChange={(e) => setMasterPassword(e.target.value)}
        style={{ width: "100%", padding: ".4rem" }}
      />
      <div style={{ marginTop: ".5rem" }}>
        {!vaultLoaded && (
          <button onClick={handleCreateVault}>Crear nueva bóveda</button>
        )}
        {vaultLoaded && (
          <button onClick={handleUnlock}>Desbloquear bóveda</button>
        )}
      </div>

      {/* Desbloquear usando clave de respaldo */}
      <div
        style={{
          marginTop: "1rem",
          borderTop: "1px solid #ddd",
          paddingTop: "1rem",
        }}
      >
        <h3>Desbloquear con clave de respaldo</h3>
        <p style={{ fontSize: ".9rem" }}>
          Si olvidaste tu contraseña maestra pero guardaste la clave de respaldo,
          puedes usarla aquí.
        </p>
        <textarea
          placeholder="Pega aquí tu clave de respaldo (base64)"
          style={{ width: "100%", height: "60px" }}
          value={backupInput}
          onChange={(e) => setBackupInput(e.target.value)}
        />
        <button
          onClick={async () => {
            if (!vaultEncrypted) {
              setMessage("No hay bóveda guardada en el backend.");
              return;
            }
            if (!backupInput.trim()) {
              setMessage("Pega una clave de respaldo.");
              return;
            }
            try {
              const key = await importKeyFromBackup(backupInput.trim());
              const vaultObj = await decryptVault(
                key,
                vaultEncrypted.nonce,
                vaultEncrypted.ciphertext
              );
              setEntries(vaultObj.entries || []);
              setIsUnlocked(true);
              setCurrentKey(key);
              setMessage("Bóveda desbloqueada usando la clave de respaldo.");
            } catch (err) {
              console.error(err);
              setMessage("No se pudo desbloquear con la clave de respaldo.");
            }
          }}
        >
          Desbloquear con clave de respaldo
        </button>
      </div>
    </div>

    {/* Sección de la bóveda (solo si está desbloqueada) */}
    {isUnlocked && (
      <div
        style={{
          border: "1px solid #ccc",
          padding: "1rem",
          borderRadius: "8px",
          marginTop: "1rem",
        }}
      >
        <h2>Bóveda</h2>

        <h3>Entradas</h3>
        {entries.length === 0 ? (
          <p>No hay contraseñas guardadas.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Servicio</th>
                <th>Usuario</th>
                <th>Contraseña</th>
                <th>Acciones</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((e, i) => (
                <tr key={i}>
                  <td>{i + 1}</td>
                  <td>{e.service}</td>
                  <td>{e.user}</td>
                  <td>{e.password}</td>
                  <td>
                    <button onClick={() => handleDeleteEntry(i)}>Eliminar</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <h3>Añadir entrada</h3>
        <div style={{ display: "grid", gap: ".5rem", maxWidth: "400px" }}>
          <input
            placeholder="Servicio (ej. Gmail)"
            value={newService}
            onChange={(e) => setNewService(e.target.value)}
          />
          <input
            placeholder="Usuario / email"
            value={newUser}
            onChange={(e) => setNewUser(e.target.value)}
          />
          <input
            placeholder="Contraseña"
            value={newPass}
            onChange={(e) => setNewPass(e.target.value)}
          />
          <button onClick={handleAddEntry}>Añadir</button>
        </div>

        {/* Cambiar contraseña maestra */}
        <div
          style={{
            marginTop: "1rem",
            padding: "1rem",
            border: "1px solid #bbb",
            borderRadius: "8px",
          }}
        >
          <h3>Cambiar contraseña maestra</h3>
          <p style={{ fontSize: ".9rem" }}>
            Esto recifrará tu bóveda con una nueva llave derivada de la nueva
            contraseña maestra. Después tendrás que volver a desbloquear usando
            esa nueva contraseña.
          </p>
          <input
            type="password"
            placeholder="Nueva contraseña maestra"
            value={newMasterPassword}
            onChange={(e) => setNewMasterPassword(e.target.value)}
            style={{ width: "100%", padding: ".4rem", marginBottom: ".5rem" }}
          />
          <input
            type="password"
            placeholder="Repite la nueva contraseña maestra"
            value={newMasterPasswordConfirm}
            onChange={(e) => setNewMasterPasswordConfirm(e.target.value)}
            style={{ width: "100%", padding: ".4rem" }}
          />
          <button
            style={{ marginTop: ".5rem" }}
            onClick={handleChangeMasterPassword}
          >
            Cambiar contraseña maestra
          </button>
        </div>


        {/* Clave de respaldo: generar y mostrar */}
        <div
          style={{
            marginTop: "1rem",
            padding: ".5rem",
            border: "1px dashed #aaa",
          }}
        >
          <h3>Clave de respaldo</h3>
          <p style={{ fontSize: ".9rem" }}>
            La clave de respaldo equivale a la llave de cifrado. Cualquiera que la
            tenga puede descifrar tu bóveda. Guárdala en un lugar seguro (offline).
          </p>
          <button
            onClick={async () => {
              try {
                if (!currentKey) {
                  setMessage("No hay llave de cifrado en memoria.");
                  return;
                }
                const b64 = await exportBackupKey(currentKey);
                setBackupKeyText(b64);
                setMessage("Clave de respaldo generada. Guárdala de forma segura.");
              } catch (err) {
                console.error(err);
                setMessage("Error al generar la clave de respaldo.");
              }
            }}
          >
            Mostrar clave de respaldo
          </button>

          {backupKeyText && (
            <textarea
              style={{ width: "100%", height: "80px", marginTop: ".5rem" }}
              readOnly
              value={backupKeyText}
            />
          )}
        </div>

        <hr />
        <button onClick={handleSaveVault}>Guardar bóveda cifrada</button>
      </div>
    )}
  </div>
);


}

export default App;
