# Evidencias de ataques (E5)

Generadas con `python attacks/ejecutar_ataques.py` sobre el sistema real, con una base de datos limpia.

**Escenario:** `jonathan` sube un contrato confidencial (contiene `CUENTA-123456`) y lo comparte con `cesar`. `daniel` recibe el archivo y luego se le revoca el acceso. `atacante` es un usuario controlado por el atacante. Todos los ataques **fallaron**, que es lo esperado.

| Evidencia | Ataque | Resultado | Mecanismo que lo detiene |
|---|---|---|---|
| [01_volcado_bd.txt](01_volcado_bd.txt) | Robo de la base de datos y del almacenamiento | El secreto y las claves privadas no aparecen | Solo hay material público, envuelto o cifrado |
| [02_sustitucion_clave_publica.txt](02_sustitucion_clave_publica.txt) | El servidor cambia la clave pública de cesar | «La huella de cesar CAMBIÓ» | Huella SHA-256 verificada en el cliente |
| [03_modificacion_archivo.txt](03_modificacion_archivo.txt) | Se altera 1 bit del archivo cifrado | «Hash no coincide» | SHA-256 en el manifiesto firmado y etiqueta GCM |
| [04_rollback_version.txt](04_rollback_version.txt) | Se vuelve a servir la versión 1 | HTTP 409 y «Rollback detectado» | Versión en el manifiesto firmado y última versión vista |
| [05_replay_webauthn.txt](05_replay_webauthn.txt) | Se reenvía un inicio de sesión capturado | HTTP 400 «Reto inválido, expirado o ya utilizado» | Reto de un solo uso |
| [06_phishing_otro_origen.txt](06_phishing_otro_origen.txt) | Sitio falso en otro dominio | HTTP 401 «Unexpected client data origin» | Origen y rpId verificados |
| [07_alteracion_log.txt](07_alteracion_log.txt) | Se reescribe un evento pasado del log | Cadena rota en la entrada alterada | Cadena de hashes y firma por entrada |

Las capturas del navegador rechazando los ataques están en el informe técnico (E4) y en el video (E6).
