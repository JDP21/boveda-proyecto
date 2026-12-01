# attacks — scripts Red Team (Hito E5)

**Responsable: Persona 4.** Cada ataque debe ser **reproducible**: un script, su salida guardada en `attacks/evidencias/` y una captura del cliente rechazando el ataque.

| Script | Ataque | Mecanismo que lo detiene |
|---|---|---|
| `01_db_dump.py` | Volcado de `data/db/database.db` y `data/objects/*.enc` | Solo hay cifrados, DEK envueltas y claves públicas |
| `02_mitm_pubkey.py` | El servidor sustituye la clave pública del destinatario en `user_keys` | Verificación de la huella en el cliente |
| `03_tamper_ciphertext.py` | Cambiar un byte de un `*.enc` | SHA-256 del manifiesto firmado y etiqueta GCM |
| `04_rollback_version.py` | Volver a servir una versión antigua del archivo (tabla `files`) | Versión en el manifiesto firmado y última versión vista |
| `05_replay_webauthn.py` | Reenvío de una respuesta WebAuthn capturada | Reto de un solo uso |

Opcional: alteración de `audit_log` (se rompe la cadena de hashes).

## Ejecutar los 7 ataques de una vez (evidencias E5)
Con el servidor corriendo sobre una base de datos **limpia** (vacía `data/db` y `data/objects`):
```bash
pip install -r server/requirements.txt httpx
python attacks/ejecutar_ataques.py              # API en http://localhost:8000, datos en ./data
```
Crea los usuarios de ejemplo `jonathan`, `cesar`, `daniel` y `atacante`, ejecuta los 7 ataques y deja una evidencia por ataque en `attacks/evidencias/` (ver su README). El `ORIGIN` del `.env` debe incluir `http://localhost:8080`, que es el valor por defecto.

## Uso rápido (TK-08.1)
Desde la raíz del repo, con el sistema arriba y un archivo ya subido:
```bash
python attacks/01_db_dump.py "TEXTO-SECRETO-DEL-ARCHIVO"
python attacks/03_tamper_ciphertext.py <file_id>   # luego descarga en el navegador
python attacks/05_replay_webauthn.py               # requiere deps de server/
```
Guarda capturas del front rechazando el ataque en `attacks/evidencias/`.

## Datos útiles
- Base de datos SQLite: `data/db/database.db`. Se puede abrir con Python (`sqlite3`) o con DB Browser for SQLite.
- Tablas: `users`, `credentials`, `challenges`, `sessions`, `user_keys`, `files`, `file_keys`, `audit_log` (ver `server/app/models/`).
- Archivos cifrados: `data/objects/<id>.v<versión>.enc`.
- Los scripts deben usar solo la biblioteca estándar de Python o las bibliotecas permitidas por el enunciado.
