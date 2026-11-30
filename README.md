# Sistema de Mensajería Segura Extremo a Extremo (E2EE)

Proyecto final para la asignatura de **Criptología** — Ingeniería Telemática, Universidad Distrital Francisco José de Caldas (2026).

Implementación en Python de un sistema de mensajería cifrada extremo a extremo inspirado en el **Protocolo Signal (X3DH + Ratchet Simétrico)** sobre una arquitectura cliente-servidor de conocimiento cero.


## Arquitectura y primitivas Criptográficas

* **Identidad y firma:** `Ed25519` ($IK_{sig}$) para firmar la *Signed PreKey* ($SPK$) y mitigar ataques de MITM en el directorio del server.
* **Acuerdo de claves (X3DH):** `X25519` ($IK_{dh}$, $SPK$, $EK$), con triple intercambio diffie-hellman y derivacion de clave raiz mediante el `HKDF-SHA256`
* **Ratchet Simétrico(*Forward Secrecy*):** Avance unidireccional por mensaje usando el `HMAC-SHA256` con (`0x01` para la clave de mensaje y `0x02` para la clave de cadena) con destrucción inmediata de claves usadas y control anti-replay por contador
* **Cifrado Autenticado (AEAD):** `AES-256-GCM`vinculado identidades y secuencia como *Associated Data*
* **Almacenamiento y autenticación:** `Argon2ID` (64 MiB, 3 iteraciones y 4 hilos) para bóvedas locales cifradas y contraseñas en servidor, tokens de sesión de 256 bits almacenados como hash `SHA-256`.


## Estructura del Proyecto

```text
├── client/
│   ├── crypto_utils.py   # Primitivas: Ed25519, X25519, HKDF, HMAC, AES-256-GCM, Argon2id
│   ├── session.py        # Motor del protocolo: acuerdo X3DH, ratchet simétrico y anti-replay
│   └── cli.py            # Cliente de consola, gestión de bóveda cifrada y Safety Number
├── ui/
│   ├── app.py            # Cliente web (FastAPI) que usa el mismo motor del cliente
│   └── static/           # Interfaz HTML del chat
├── server/
│   ├── database.py       # Esquema SQLite (bundles públicos, hashes de sesión y buzón cifrado)
│   └── main.py           # API REST en FastAPI (registro, autenticación Bearer y buzón)
├── attacks/
│   └── stride_attacks.py # Simulación y validación de defensas frente a amenazas STRIDE
├── scripts/
│   └── gen_cert.py       # Genera el certificado TLS autofirmado en certs/ (si no existe)
├── test/                 # Suite de pruebas unitarias y de integración (pytest)
├── Dockerfile            # Imagen del servidor FastAPI con soporte TLS
└── docker-compose.yml    # Servidor + 3 clientes web (puertos 8082, 8083 y 8084)
```




## Puesta en marcha desde cero

Sigue los pasos en este orden. Cada paso trae el comando para **Windows (PowerShell)** y para **Linux/macOS (bash)**. Todos se ejecutan desde la raíz del proyecto. Requisito: Python 3.12 o superior (y Docker solo si eliges la opción A del paso 5).

### 1. Clonar el repositorio

```bash
git clone https://github.com/KThellez/Crypto_Mensajeria_Segura.git
cd Crypto_Mensajeria_Segura
```

### 2. Crear el entorno virtual

```powershell
# Windows (PowerShell)
python -m venv venv
```

```bash
# Linux/macOS (bash)
python3 -m venv venv
```

### 3. Instalar dependencias

```powershell
# Windows (PowerShell)
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

```bash
# Linux/macOS (bash)
venv/bin/python -m pip install -r requirements.txt
```

### 4. Generar el certificado TLS

Crea `certs/cert.pem` y `certs/key.pem` (RSA 2048, autofirmado, válido 365 días para `localhost`, `server` y `127.0.0.1`). Si ya existen, no los sobrescribe. Los `.pem` están en `.gitignore` y nunca se suben al repositorio.

```powershell
# Windows (PowerShell)
.\venv\Scripts\python.exe scripts\gen_cert.py
```

```bash
# Linux/macOS (bash)
venv/bin/python scripts/gen_cert.py
```

Con Docker (opción A) este paso es opcional: el contenedor del servidor genera el certificado si falta y lo deja en `./certs` del host.

### 5. Levantar el servidor (elige A o B)

**A. Con Docker:** levanta el servidor en `https://127.0.0.1:8000` y tres clientes web en http://127.0.0.1:8082, http://127.0.0.1:8083 y http://127.0.0.1:8084.

```bash
docker compose up --build
```

**B. En local:** deja esta terminal abierta; el servidor queda en `https://127.0.0.1:8000`.

```powershell
# Windows (PowerShell)
.\venv\Scripts\python.exe -m uvicorn server.main:app --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem
```

```bash
# Linux/macOS (bash)
venv/bin/python -m uvicorn server.main:app --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem
```

Para comprobar que responde, abre https://127.0.0.1:8000/docs (el navegador avisará que el certificado es autofirmado) o usa `curl -k https://127.0.0.1:8000/docs`.

### 6. Conectar clientes

Abre una terminal nueva por cada usuario.

**Cliente de consola:**

```powershell
# Windows (PowerShell)
$env:SERVER_URL="https://127.0.0.1:8000"
$env:SSL_CERT_FILE="certs\cert.pem"
.\venv\Scripts\python.exe -m client.cli
```

```bash
# Linux/macOS (bash)
export SERVER_URL="https://127.0.0.1:8000"
export SSL_CERT_FILE="certs/cert.pem"
venv/bin/python -m client.cli
```

**Cliente web (solo con la opción B; en Docker ya están en 8082, 8083 y 8084):** cada proceso atiende a un usuario, así que usa un puerto distinto por usuario (8082, 8083...) y abre http://127.0.0.1:8082 en el navegador.

```powershell
# Windows (PowerShell)
$env:SERVER_URL="https://127.0.0.1:8000"
$env:SSL_CERT_FILE="certs\cert.pem"
$env:WEB_UI_PORT="8082"
.\venv\Scripts\python.exe -m ui.app
```

```bash
# Linux/macOS (bash)
export SERVER_URL="https://127.0.0.1:8000"
export SSL_CERT_FILE="certs/cert.pem"
WEB_UI_PORT=8082 venv/bin/python -m ui.app
```

### 7. Correr las pruebas

No necesitan el servidor levantado: usan un `TestClient` en memoria y una base de datos temporal. Funcionan aunque `SSL_CERT_FILE` esté definido.

```powershell
# Windows (PowerShell)
.\venv\Scripts\python.exe -m pytest test -v
```

```bash
# Linux/macOS (bash)
venv/bin/python -m pytest test -v
```

### 8. Correr la simulación de ataques STRIDE

```powershell
# Windows (PowerShell)
.\venv\Scripts\python.exe -m attacks.stride_attacks
```

```bash
# Linux/macOS (bash)
venv/bin/python -m attacks.stride_attacks
```

Cada ataque imprime `MITIGADO` si la defensa funciona:

| Ataque | Amenaza STRIDE | Defensa |
|---|---|---|
| 1. El servidor sustituye la SPK de Bob | Spoofing | Firma Ed25519 de la Signed PreKey |
| 2. Se altera 1 byte del paquete cifrado | Tampering | Etiqueta de autenticación de AES-256-GCM |
| 3. Se reenvía un mensaje capturado | Tampering (Replay) | Contador anti-replay del ratchet |
| 4. Volcado de la base de datos del servidor | Information Disclosure | Argon2id, hash SHA-256 de tokens y buzón solo con AES-256-GCM |
| 5. Eva lee el buzón de Bob con su token | Elevation of Privilege | El buzón se filtra por el dueño del token |
| 6. Se filtra la clave del mensaje actual | Information Disclosure (forward secrecy) | Ratchet de un solo sentido: los mensajes anteriores siguen protegidos |
| Extra: paquete falso con contador adelantado | Tampering / DoS | El estado de la sesión no cambia si falla el descifrado |
| Extra: el servidor sustituye IK_sig de Bob | Spoofing | El Safety Number cubre IK_sig y IK_dh y delata el MITM |
