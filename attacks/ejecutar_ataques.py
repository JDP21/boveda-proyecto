# ruff: noqa: E501
"""Ejecuta los 7 ataques de la Alternativa B y deja una evidencia por ataque (Hito E5).

Escenario de ejemplo:
  - jonathan: propietario de un contrato confidencial (contiene "CUENTA-123456")
  - cesar:    destinatario con quien jonathan comparte el contrato
  - daniel:   usuario al que se le comparte y luego se le revoca (genera la versión 2).
              Si ya existe en tu base, cambia el nombre con --tercero (ej. --tercero camilo)
  - atacante: usuario controlado por el atacante (se usa en la sustitución de clave)

Los usuarios usan un autenticador WebAuthn virtual y criptografía real (server/scripts/sim_client.py):
hacen exactamente lo mismo que el navegador. Cada ataque DEBE fallar.

Uso (desde la raíz del repositorio, con el servidor corriendo sobre una base de datos LIMPIA):
    pip install -r server/requirements.txt httpx
    python attacks/ejecutar_ataques.py                       # API en http://localhost:8000, datos en ./data
    python attacks/ejecutar_ataques.py --base-url http://localhost:8000 --data-dir data --origin http://localhost:8080

El ORIGIN configurado en el servidor (.env) debe incluir el valor de --origin.
Las evidencias quedan en attacks/evidencias/.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server" / "scripts"))
from sim_client import VaultUser  # noqa: E402

EVID = ROOT / "attacks" / "evidencias"
SECRETO = "CUENTA-123456"
CONTRATO = f"CONTRATO CONFIDENCIAL\nCuenta bancaria: {SECRETO}\nValor: 50.000.000 COP\n".encode()


def hexdump(b: bytes, n: int = 48) -> str:
    out = []
    for i in range(0, min(len(b), n), 16):
        c = b[i:i + 16]
        out.append(f"{i:08x}  {' '.join(f'{x:02x}' for x in c):<48}  {''.join(chr(x) if 32 <= x < 127 else '.' for x in c)}")
    return "\n".join(out)


class Evidencia:
    """Arma el texto de una evidencia y lo guarda en attacks/evidencias/."""

    def __init__(self, archivo: str, titulo: str, escenario: str, mecanismo: str):
        self.archivo, self.lineas = archivo, []
        self.add(f"ATAQUE: {titulo}")
        self.add(f"Fecha: {dt.datetime.now().isoformat(timespec='seconds')}")
        self.add(f"Escenario: {escenario}")
        self.add(f"Mecanismo esperado: {mecanismo}")
        self.add("=" * 78)

    def add(self, *txt: str):
        for t in txt:
            self.lineas.append(t)

    def paso(self, n: int, txt: str):
        self.add("", f"[{n}] {txt}")

    def resultado(self, fallo: bool, detalle: str):
        self.add("", "=" * 78, f"RESULTADO: {'ATAQUE FALLIDO ✔' if fallo else 'ATAQUE EXITOSO ✘ (¡revisar!)'}", detalle)
        (EVID / self.archivo).write_text("\n".join(self.lineas) + "\n", encoding="utf-8")
        print(f"  {'✔' if fallo else '✘'} {self.archivo}")
        return fallo


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default="http://localhost:8000")
    ap.add_argument("--data-dir", default=str(ROOT / "data"))
    ap.add_argument("--origin", default="http://localhost:8080")
    ap.add_argument("--tercero", default="daniel", help="nombre del usuario al que se comparte y revoca (por defecto daniel)")
    a = ap.parse_args()
    db_path, obj_dir = Path(a.data_dir) / "db" / "database.db", Path(a.data_dir) / "objects"
    EVID.mkdir(parents=True, exist_ok=True)

    http = httpx.Client(base_url=a.base_url.rstrip("/"), timeout=60)
    http.get("/health").raise_for_status()
    con = sqlite3.connect(db_path)
    T = a.tercero
    nombres = ("jonathan", "cesar", T, "atacante")
    existentes = [r[0] for r in con.execute(f"SELECT username FROM users WHERE username IN ({','.join('?' * len(nombres))})", nombres)]
    if existentes:
        sys.exit(f"Ya existen en la base: {', '.join(existentes)}. Usa otra base de datos o cambia el tercer usuario con --tercero <nombre>.")

    def user(name):
        return VaultUser(http, name, origin=a.origin)

    uid = lambda n: con.execute("SELECT id FROM users WHERE username=?", (n,)).fetchone()[0]  # noqa: E731

    # ------------------------------------------------------------------ escenario
    print(f"Preparando escenario: jonathan, cesar, {T} y atacante…")
    jonathan, cesar, daniel = user("jonathan").register(), user("cesar").register(), user(T).register()
    for u in (jonathan, cesar, daniel):
        u.upload_keys(phrase=f"frase de recuperacion de {u.username}")
    fid = jonathan.upload("contrato_confidencial.txt", CONTRATO)
    jonathan.share(fid, "cesar")                       # jonathan verifica (y recuerda) la huella de cesar
    assert cesar.download(fid)[0] == CONTRATO          # cesar ve la versión 1
    resultados = []

    # ------------------------------------------------------------------ 1. volcado de la BD
    e = Evidencia("01_volcado_bd.txt", "Robo / volcado de la base de datos y del almacenamiento",
                  f"jonathan subió 'contrato_confidencial.txt' con el texto '{SECRETO}' y lo compartió con cesar",
                  "Solo se almacenan claves públicas, claves privadas envueltas, DEK envueltas y archivos cifrados")
    e.paso(1, "El atacante copia data/db/database.db y lee todas las tablas:")
    for tabla, q in [("credentials (passkeys)", "SELECT u.username, hex(substr(c.public_key,1,20)) FROM credentials c JOIN users u ON u.id=c.user_id"),
                     ("user_keys", "SELECT u.username, substr(k.enc_public_key,1,36), substr(k.wrapped_private_keys,1,40) FROM user_keys k JOIN users u ON u.id=k.user_id"),
                     ("file_keys (DEK envueltas)", "SELECT u.username, substr(f.wrapped_dek,1,44) FROM file_keys f JOIN users u ON u.id=f.user_id"),
                     ("sessions (hash del token)", "SELECT substr(token,1,40) FROM sessions LIMIT 3"),
                     ("files (manifiesto)", "SELECT substr(manifest,1,90) FROM files")]:
        e.add(f"  == {tabla}")
        e.add(*[f"     {' | '.join(str(c) for c in r)} …" for r in con.execute(q)])
    e.paso(2, "El atacante copia data/objects/*.enc:")
    blobs = b""
    for p in sorted(obj_dir.glob("*.enc")):
        blobs += p.read_bytes()
        e.add(f"  {p.name}:", hexdump(p.read_bytes(), 32))
    todo = db_path.read_bytes() + blobs
    e.paso(3, "Busca el contenido y claves privadas en claro:")
    e.add(f"  grep '{SECRETO}'   -> {'ENCONTRADO' if SECRETO.encode() in todo else 'sin resultados'}",
          f"  grep 'PRIVATE KEY'    -> {'ENCONTRADO' if b'PRIVATE KEY' in todo else 'sin resultados'}")
    resultados.append(e.resultado(SECRETO.encode() not in todo and b"PRIVATE KEY" not in todo,
                                  "El volcado solo contiene material público, envuelto o cifrado; sin la frase de "
                                  "cada usuario no se puede abrir ninguna clave privada ni DEK."))

    # ------------------------------------------------------------------ 2. sustitución de clave pública (MITM)
    e = Evidencia("02_sustitucion_clave_publica.txt", "El servidor sustituye la clave pública del destinatario (MITM)",
                  "jonathan ya verificó la huella de cesar; el servidor intenta que comparta con el atacante",
                  "Verificación de la huella SHA-256 en el cliente (TOFU): si cambia, se cancela")
    atacante = user("atacante").register()
    atacante.upload_keys(phrase="frase del atacante")
    original = con.execute("SELECT enc_public_key, sig_public_key FROM user_keys WHERE user_id=?", (uid("cesar"),)).fetchone()
    falsa = con.execute("SELECT enc_public_key, sig_public_key FROM user_keys WHERE user_id=?", (uid("atacante"),)).fetchone()
    e.paso(1, f"Huella de cesar verificada por jonathan: {jonathan.trusted['cesar']}")
    con.execute("UPDATE user_keys SET enc_public_key=?, sig_public_key=? WHERE user_id=?", (*falsa, uid("cesar")))
    con.commit()
    e.paso(2, "El servidor ejecuta: UPDATE user_keys SET <claves del atacante> WHERE user = 'cesar'")
    e.add(f"  sha256(clave de cesar ANTES) = {hashlib.sha256(original[0].encode()).hexdigest()[:40]}…",
          f"  sha256(clave de cesar AHORA) = {hashlib.sha256(falsa[0].encode()).hexdigest()[:40]}… (del atacante)")
    e.paso(3, "jonathan sube otro archivo e intenta compartirlo con cesar:")
    fid2 = jonathan.upload("anexo.txt", b"anexo confidencial")
    try:
        jonathan.share(fid2, "cesar")
        bloqueado, msg = False, "Se compartió (la DEK quedó envuelta para el atacante)"
    except PermissionError as ex:
        bloqueado, msg = True, str(ex)
    e.add(f"  Cliente de jonathan: {msg}")
    con.execute("UPDATE user_keys SET enc_public_key=?, sig_public_key=? WHERE user_id=?", (*original, uid("cesar")))
    con.commit()
    e.add("", "(Se restauraron las claves reales de cesar)")
    resultados.append(e.resultado(bloqueado, "El navegador de jonathan detectó que la huella de cesar cambió y no "
                                             "envolvió la DEK con la clave del atacante."))

    # ------------------------------------------------------------------ 3. modificar el archivo cifrado
    e = Evidencia("03_modificacion_archivo.txt", "Modificación de un archivo cifrado almacenado",
                  "El atacante altera un bit del contrato cifrado de jonathan en data/objects/",
                  "SHA-256 del blob dentro del manifiesto firmado + etiqueta de autenticación AES-GCM")
    path = max(obj_dir.glob(f"{fid}.v*.enc"), key=os.path.getmtime)
    raw = bytearray(path.read_bytes())
    backup = bytes(raw)
    e.paso(1, f"Archivo: {path.name}  ANTES:")
    e.add(hexdump(bytes(raw)))
    raw[20] ^= 0x01
    path.write_bytes(raw)
    e.paso(2, "Se invierte 1 bit del byte 20 (dentro del texto cifrado). DESPUÉS:")
    e.add(hexdump(bytes(raw)))
    e.paso(3, "cesar intenta descargar el contrato:")
    try:
        cesar.download(fid)
        detectado, msg = False, "Se descifró sin detectar la alteración"
    except ValueError as ex:
        detectado, msg = True, str(ex)
    e.add(f"  Cliente de cesar: {msg}")
    path.write_bytes(backup)
    e.add("", "(Se restauró el archivo original)")
    resultados.append(e.resultado(detectado, "El hash SHA-256 del blob no coincide con el del manifiesto firmado; "
                                             "la descarga se bloquea antes de descifrar."))

    # ------------------------------------------------------------------ 4. rollback de versión
    e = Evidencia("04_rollback_version.txt", "El servidor entrega una versión antigua del archivo (rollback)",
                  f"jonathan comparte con {T} y luego lo revoca (re-cifrado → v2); el servidor intenta volver a servir v1",
                  "Número de versión dentro del manifiesto firmado + última versión vista por el cliente")
    v1_blob = path.read_bytes()
    v1_file = con.execute("SELECT version, manifest, manifest_signature, size, blob_path FROM files WHERE id=?",
                          (fid,)).fetchone()
    v1_keys = con.execute("SELECT user_id, wrapped_dek FROM file_keys WHERE file_id=?", (fid,)).fetchall()
    e.paso(1, f"Versión 1 guardada por el servidor malicioso: {v1_file[1][:80]}…")
    jonathan.share(fid, T)
    v2 = jonathan.revoke(fid, T)
    cesar.download(fid)
    e.paso(2, f"jonathan revoca a {T} → archivo re-cifrado con DEK nueva, versión {v2}. cesar descarga y ve la v{v2}.")
    e.paso(3, "El servidor intenta aceptar de nuevo la versión 1 (PUT /files/{id} con version=1):")
    dek, blob, manifest, sig = jonathan.encrypt(fid, 1, "contrato_confidencial.txt", b"version vieja")
    own = jonathan.wrap(dek, jonathan.req("GET", "/keys/me").json()["enc_public_key"])
    r = http.put(f"/files/{fid}", headers=jonathan._h(), files={"blob": ("b", blob)},
                 data={"version": "1", "manifest": manifest, "manifest_signature": sig,
                       "wrapped_deks": json.dumps([{"username": "jonathan", "wrapped_dek": own}])})
    e.add(f"  Servidor: HTTP {r.status_code} {r.json().get('detail')}")
    e.paso(4, "Un servidor malicioso restaura la v1 directamente en su base de datos y su disco:")
    (obj_dir / Path(v1_file[4]).name).write_bytes(v1_blob)      # el servidor había borrado la v1
    con.execute("UPDATE files SET version=?, manifest=?, manifest_signature=?, size=?, blob_path=? WHERE id=?",
                (*v1_file, fid))
    con.execute("DELETE FROM file_keys WHERE file_id=?", (fid,))
    con.executemany("INSERT INTO file_keys (file_id, user_id, wrapped_dek) VALUES (?,?,?)", [(fid, u, w) for u, w in v1_keys])
    con.commit()
    e.add("  UPDATE files SET version=1, manifest=<v1 firmado> …; file_keys <- DEK de la v1")
    e.paso(5, "cesar vuelve a descargar:")
    try:
        cesar.download(fid)
        detectado, msg = False, "Aceptó la versión antigua"
    except ValueError as ex:
        detectado, msg = True, str(ex)
    e.add(f"  Cliente de cesar: {msg}")
    resultados.append(e.resultado(detectado and r.status_code == 409,
                                  "El servidor no acepta versiones no crecientes, y aunque un servidor malicioso "
                                  "sirva la v1 (con firma válida), el cliente recuerda que ya vio la v2 y la rechaza."))

    # ------------------------------------------------------------------ 5. replay WebAuthn
    e = Evidencia("05_replay_webauthn.txt", "Replay de una respuesta WebAuthn capturada",
                  "El atacante captura la respuesta del inicio de sesión de cesar y la reenvía",
                  "Reto aleatorio de 32 bytes, de un solo uso, consumido antes de verificar la firma")
    capturada = cesar.login()
    e.paso(1, f"Inicio de sesión legítimo de cesar (credencial {capturada['id'][:24]}…): HTTP 200")
    r = http.post("/auth/login/verify", json={"username": "cesar", "credential": capturada})
    e.paso(2, "El atacante reenvía exactamente la misma respuesta a POST /auth/login/verify:")
    e.add(f"  Servidor: HTTP {r.status_code} {r.text}")
    resultados.append(e.resultado(r.status_code == 400, "El reto ya había sido consumido: la respuesta capturada no "
                                                        "sirve para iniciar sesión."))

    # ------------------------------------------------------------------ 6. phishing (otro origen)
    e = Evidencia("06_phishing_otro_origen.txt", "Sitio de phishing en otro dominio solicita la autenticación",
                  "Una copia falsa de la bóveda en https://boveda-falsa.example intenta usar la passkey de cesar",
                  "La credencial está ligada al rpId; el servidor valida el origen de la respuesta firmada")
    opts = cesar.req("POST", "/auth/login/options", json={"username": "cesar"}).json()
    resp = cesar.authenticator.get(opts, origin="https://boveda-falsa.example")
    e.paso(1, "La página falsa obtiene un reto y hace que la passkey firme desde su origen:")
    e.add("  clientDataJSON.origin = https://boveda-falsa.example")
    r = http.post("/auth/login/verify", json={"username": "cesar", "credential": resp})
    e.paso(2, "La respuesta se envía al servidor real:")
    e.add(f"  Servidor: HTTP {r.status_code} {r.text}")
    e.add("", "Nota: en un navegador real la passkey ni siquiera se ofrece fuera del dominio registrado",
          "(error del navegador: 'is an invalid domain'), como se muestra en el video y el informe.")
    resultados.append(e.resultado(r.status_code == 401, "El servidor rechaza respuestas firmadas desde un origen "
                                                        "distinto al autorizado."))

    # ------------------------------------------------------------------ 7. alterar el log de auditoría
    e = Evidencia("07_alteracion_log.txt", "Alteración de una entrada antigua del log de auditoría",
                  "El servidor reescribe un evento pasado de jonathan en audit_log",
                  "Cadena de hashes h_i = SHA-256(h_{i-1} ‖ evento_i) y firma ECDSA de cada entrada")
    antes = jonathan.req("GET", "/audit/verify-chain").json()
    e.paso(1, f"Verificación de la cadena ANTES: {antes}")
    seq, evento = con.execute("SELECT seq, event FROM audit_log ORDER BY seq LIMIT 1 OFFSET 1").fetchone()
    falso = evento.replace('"upload"', '"delete"') if '"upload"' in evento else evento.replace('"action":"', '"action":"x')
    con.execute("UPDATE audit_log SET event=? WHERE seq=?", (falso, seq))
    con.commit()
    e.paso(2, f"El servidor modifica la entrada #{seq}:")
    e.add(f"  antes:   {evento}", f"  después: {falso}")
    despues = jonathan.req("GET", "/audit/verify-chain").json()
    e.paso(3, f"Verificación de la cadena DESPUÉS: {despues}")
    con.execute("UPDATE audit_log SET event=? WHERE seq=?", (evento, seq))
    con.commit()
    e.add("", "(Se restauró la entrada original)")
    resultados.append(e.resultado(antes.get("ok") and not despues.get("ok"),
                                  f"La cadena se rompe en la entrada #{despues.get('broken_at')}: cualquier cambio en "
                                  "un evento pasado queda en evidencia (el cliente hace la misma verificación)."))

    print(f"\n{sum(resultados)}/{len(resultados)} ataques fallaron como se esperaba. Evidencias en {EVID}")
    return 0 if all(resultados) else 1


if __name__ == "__main__":
    sys.exit(main())
