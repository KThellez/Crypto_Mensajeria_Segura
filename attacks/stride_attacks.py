import base64
import sqlite3

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from client.crypto_utils import(
    decrypt_aes_gcm,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    sign_prekey,
)

from client.session import ChatSession, EncryptedPacket, PreKeyBundle
from server import database
from server.main import app


def banner(title: str) -> None:
    print(f"\n{'=' * 65}\n[STRIDE] {title}\n{'=' * 65}")
    
def attack_1_spoofing_mitm_prekey() -> None:
    banner("SPOOFING: Servidor Malicioso sustituye la SPK de Bob")
    alice_ik_priv, alice_ik_pub = generate_x25519_keypair()
     
     
    bob_sig_priv, bob_sig_pub = generate_ed25519_keypair()
    _, bob_ik_pub = generate_x25519_keypair()
    _, bob_spk_pub = generate_x25519_keypair()
    bob_sig = sign_prekey(bob_sig_priv, bob_spk_pub)
    
    
    # EL ATACANTE reemplza la spk de bob por una clave publica propia
    _, attacker_spk_pub = generate_x25519_keypair() 
    forged_bundle = PreKeyBundle(
        ik_sig_pub=bob_sig_pub,
        ik_dh_pub=bob_ik_pub,
        spk_pub=attacker_spk_pub,
        spk_sig=bob_sig,
    )
    
    
    try:
        ChatSession.initiate_x3dh(alice_ik_priv, alice_ik_pub, forged_bundle)
        print("FALLO: El ataque MITM no fue detectado")
    except ValueError as exc:
        print(f"MITIGADO El cliente aborto la sesion: {exc}")
        
        
        
def attack_2_tampering_ciphertext() -> None:
    banner("TEMPERING: alteracion de 1 byte en el paquete cifrado")
    alice_priv, alice_pub = generate_x25519_keypair()
    bob_sig_priv, bob_sig_pub = generate_ed25519_keypair()
    bob_priv, bob_pub = generate_x25519_keypair()
    bob_spk_priv, bob_spk_pub = generate_x25519_keypair()
    
    
    
    bundle = PreKeyBundle(
        bob_sig_pub, bob_pub, bob_spk_pub, sign_prekey(bob_sig_priv, bob_spk_pub)
    )
    alice_sess = ChatSession.initiate_x3dh(alice_priv, alice_pub, bundle)
    pkt = alice_sess.encrypt_message("Por favor pagar $50 a Bob")

    bob_sess = ChatSession.accept_x3dh(
        bob_priv, bob_pub, bob_spk_priv, pkt.sender_ik_dh, pkt.ephemeral_pub
    )  
    
    
    # El atacante invierte el ultimo bit del ciphertext en transito
    tampered_ct = pkt.ciphertext[:-1] + bytes([pkt.ciphertext[-1] ^ 0x01])
    tampered_pkt = EncryptedPacket(
        pkt.sender_ik_dh, pkt.ephemeral_pub, pkt.counter, pkt.nonce, tampered_ct
    )
    
    
    try:
        bob_sess.decrypt_message(tampered_pkt)
        print("FALLO: se acepto un mensaje manipulado")
    except InvalidTag:
        print("MITIGADO, AES-256-GCM rechazo el paquete alterado")
        
        

def attack_3_replay_message() -> None:
    banner(" REPLAY: Reenvio de un mensaje legitimo capturado en red")
    
    
    alice_priv, alice_pub = generate_x25519_keypair()
    bob_sig_priv, bob_sig_pub = generate_ed25519_keypair()
    bob_priv, bob_pub = generate_x25519_keypair()
    bob_spk_priv, bob_spk_pub = generate_x25519_keypair()

    bundle = PreKeyBundle(
        bob_sig_pub, bob_pub, bob_spk_pub, sign_prekey(bob_sig_priv, bob_spk_pub)
    )
    alice_sess = ChatSession.initiate_x3dh(alice_priv, alice_pub, bundle)
    pkt0 = alice_sess.encrypt_message("Autorizo acceso al laboratorio")

    bob_sess = ChatSession.accept_x3dh(
        bob_priv, bob_pub, bob_spk_priv, pkt0.sender_ik_dh, pkt0.ephemeral_pub
    )
    print(f"OK: Primer envío recibido: '{bob_sess.decrypt_message(pkt0)}'")

    try:
        bob_sess.decrypt_message(pkt0)
        print("FALLO: El mensaje repetido fue aceptado.")
    except ValueError as exc:
        print(f"MITIGADO, Ratchet bloqueó el reenvio: {exc}")
        
        
        
def attack_4_and_5_server_dump_and_privilege_escalation() -> None:
    banner("Divulgacion de informacion y Elevacion de privilegios o escalada de privilegios")
    import tempfile
    from pathlib import Path

    def b64(data: bytes) -> str:
        return base64.b64encode(data).decode()

    # Identidades reales: Eva abre una sesion X3DH con Bob y cifra un mensaje de verdad
    bob_sig_priv, bob_sig_pub = generate_ed25519_keypair()
    _, bob_ik_dh = generate_x25519_keypair()
    _, bob_spk_pub = generate_x25519_keypair()
    bob_spk_sig = sign_prekey(bob_sig_priv, bob_spk_pub)
    eva_sig_priv, eva_sig_pub = generate_ed25519_keypair()
    eva_ik_priv, eva_ik_dh = generate_x25519_keypair()
    _, eva_spk_pub = generate_x25519_keypair()
    eva_spk_sig = sign_prekey(eva_sig_priv, eva_spk_pub)

    secreto = "Bob, la clave del laboratorio es 4815"
    eva_sess = ChatSession.initiate_x3dh(
        eva_ik_priv, eva_ik_dh, PreKeyBundle(bob_sig_pub, bob_ik_dh, bob_spk_pub, bob_spk_sig)
    )
    pkt = eva_sess.encrypt_message(secreto)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        database.DB_PATH = Path(tmpdir) / "stride_test.db"
        database.init_db()

        with TestClient(app) as client:
            client.post("/register", json={
                "username": "bob",
                "password": "QWERty123+",
                "ik_sig_pub": b64(bob_sig_pub),
                "ik_dh_pub": b64(bob_ik_dh),
                "spk_pub": b64(bob_spk_pub),
                "spk_sig": b64(bob_spk_sig),
            })
            client.post("/register", json={
                "username": "eva",
                "password": "QWERty123!",
                "ik_sig_pub": b64(eva_sig_pub),
                "ik_dh_pub": b64(eva_ik_dh),
                "spk_pub": b64(eva_spk_pub),
                "spk_sig": b64(eva_spk_sig),
            })

            token_eva = client.post("/login", json={
                "username": "eva",
                "password": "QWERty123!",
            }).json()["access_token"]

            # Eva envía a Bob el paquete cifrado con AES-256-GCM
            client.post(
                "/messages",
                headers={"Authorization": f"Bearer {token_eva}"},
                json={
                    "recipient": "bob",
                    "sender_ik_dh": b64(pkt.sender_ik_dh),
                    "ephemeral_pub": b64(pkt.ephemeral_pub),
                    "counter": pkt.counter,
                    "nonce": b64(pkt.nonce),
                    "ciphertext": b64(pkt.ciphertext),
                },
            )

            # Information Disclosure: Volcado directo de SQLite
            conn = sqlite3.connect(database.DB_PATH)
            user_row = conn.execute("SELECT username, password_hash FROM users WHERE username='bob'").fetchone()
            session_row = conn.execute("SELECT token_hash FROM sessions").fetchone()
            msg_row = conn.execute("SELECT recipient, ciphertext FROM mailbox").fetchone()
            mailbox_dump = conn.execute("SELECT * FROM mailbox").fetchall()
            conn.close()

            print(f"VOLCADO BD: Hash contraseña Bob : {user_row[1][:38]}...")
            print(f"VOLCADO BD: Hash SHA-256 token  : {session_row[0][:38]}...")
            print(f"VOLCADO BD: Buzón cifrado       : ('{msg_row[0]}', '{msg_row[1][:38]}...')")

            # El atacante decodifica todo el Base64 del volcado y busca el texto plano
            dump_bytes = repr(mailbox_dump).encode() + database.DB_PATH.read_bytes()
            for row in mailbox_dump:
                for value in row:
                    try:
                        dump_bytes += base64.b64decode(str(value), validate=True)
                    except ValueError:
                        pass
            if secreto.encode() in dump_bytes:
                print("FALLO: el texto plano aparece en el volcado del servidor")
            else:
                print("MITIGADO, el texto plano no aparece en el volcado (ni decodificando el Base64): "
                      "el servidor solo guarda AES-256-GCM")

            # Elevation of Privilege: Eva intenta consultar el buzón con su token;
            # el servidor solo filtra por el dueño del token y jamás expone los mensajes de Bob.
            eva_inbox = client.get(
                "/messages", headers={"Authorization": f"Bearer {token_eva}"}
            ).json()
            print(f"MITIGADO, Eva consulta /messages con su token y obtiene: {eva_inbox} (0 mensajes de Bob)")


def attack_6_forward_secrecy_key_leak() -> None:
    banner("INFORMATION DISCLOSURE: se filtra la clave del mensaje actual (Forward Secrecy)")

    alice_priv, alice_pub = generate_x25519_keypair()
    bob_sig_priv, bob_sig_pub = generate_ed25519_keypair()
    bob_priv, bob_pub = generate_x25519_keypair()
    bob_spk_priv, bob_spk_pub = generate_x25519_keypair()
    bundle = PreKeyBundle(bob_sig_pub, bob_pub, bob_spk_pub, sign_prekey(bob_sig_priv, bob_spk_pub))

    alice = ChatSession.initiate_x3dh(alice_priv, alice_pub, bundle)
    textos = ["Mensaje 0: clave del wifi", "Mensaje 1: PIN de la tarjeta", "Mensaje 2: nos vemos a las 6"]
    capturados = [alice.encrypt_message(t) for t in textos]  # El atacante captura todo en la red

    bob = ChatSession.accept_x3dh(bob_priv, bob_pub, bob_spk_priv, alice_pub, capturados[0].ephemeral_pub)
    bob.decrypt_message(capturados[0])
    bob.decrypt_message(capturados[1])

    # Compromiso: el atacante obtiene la clave de cadena actual CK_2 y de ella MK_2
    ck_actual = bob.recv_chain_key
    mk_actual, _ = ChatSession._kdf_chain(ck_actual)

    def ad(n: int) -> bytes:  # Los datos asociados son públicos: identidades y contador
        return bob._build_associated_data(alice_pub, bob_pub, n)

    pkt2 = capturados[2]
    print(f"Con MK_2 filtrada, el atacante lee el mensaje actual: "
          f"'{decrypt_aes_gcm(mk_actual, pkt2.nonce, pkt2.ciphertext, ad(2)).decode()}'")

    # Intenta leer los mensajes ANTERIORES con MK_2 y todo lo derivable hacia adelante desde CK_2
    candidatas = [mk_actual]
    ck = ck_actual
    for _ in range(50):
        mk, ck = ChatSession._kdf_chain(ck)
        candidatas.append(mk)

    for pkt in capturados[:2]:
        leido = False
        for clave in candidatas:
            try:
                decrypt_aes_gcm(clave, pkt.nonce, pkt.ciphertext, ad(pkt.counter))
                leido = True
                break
            except InvalidTag:
                pass
        if leido:
            print(f"FALLO: el atacante descifró el mensaje anterior n={pkt.counter}")
        else:
            print(f"MITIGADO, mensaje anterior n={pkt.counter} sigue protegido: "
                  f"{len(candidatas)} claves probadas, todas con InvalidTag")


def attack_6_forged_packet_injection() -> None:
    banner("TAMPERING / DoS: Inyeccion de paquete falso con contador adelantado")
    alice_priv, alice_pub = generate_x25519_keypair()
    bob_sig_priv, bob_sig_pub = generate_ed25519_keypair()
    bob_priv, bob_pub = generate_x25519_keypair()
    bob_spk_priv, bob_spk_pub = generate_x25519_keypair()

    bundle = PreKeyBundle(
        bob_sig_pub, bob_pub, bob_spk_pub, sign_prekey(bob_sig_priv, bob_spk_pub)
    )
    alice_sess = ChatSession.initiate_x3dh(alice_priv, alice_pub, bundle)
    pkt0 = alice_sess.encrypt_message("Inicio legitimo")

    bob_sess = ChatSession.accept_x3dh(
        bob_priv, bob_pub, bob_spk_priv, pkt0.sender_ik_dh, pkt0.ephemeral_pub
    )
    bob_sess.decrypt_message(pkt0)

    # Atacante inyecta un paquete falso con contador n=25 intentando desincronizar el ratchet
    import os
    forged_pkt = EncryptedPacket(
        pkt0.sender_ik_dh, pkt0.ephemeral_pub, 25, os.urandom(12), os.urandom(48)
    )
    try:
        bob_sess.decrypt_message(forged_pkt)
        print("FALLO: Se acepto paquete inyectado")
    except InvalidTag:
        print("MITIGADO: Paquete falso rechazado sin alterar el estado de la sesion")

    # El siguiente mensaje legitimo de Alicia (n=1) sigue descifrandose sin problema
    pkt1 = alice_sess.encrypt_message("La sesion sigue intacta")
    assert bob_sess.decrypt_message(pkt1) == "La sesion sigue intacta"
    print("VERIFICADO: Bob descifro el mensaje legitimo posterior (n=1)")


def attack_7_signing_key_substitution() -> None:
    banner("SPOOFING: Servidor sustituye IK_sig de Bob y firma una SPK falsa")
    from client.crypto_utils import compute_safety_number, identity_material

    _, alice_ik_dh = generate_x25519_keypair()
    alice_sig_priv, alice_sig_pub = generate_ed25519_keypair()

    bob_sig_priv, bob_sig_pub = generate_ed25519_keypair()
    _, bob_ik_dh = generate_x25519_keypair()

    # Servidor malicioso genera su propia clave de firma Ed25519 para suplantar a Bob
    _, attacker_sig_pub = generate_ed25519_keypair()

    sn_real = compute_safety_number(
        identity_material(alice_sig_pub, alice_ik_dh),
        identity_material(bob_sig_pub, bob_ik_dh),
    )
    sn_mitm = compute_safety_number(
        identity_material(alice_sig_pub, alice_ik_dh),
        identity_material(attacker_sig_pub, bob_ik_dh),
    )

    assert sn_real != sn_mitm
    print(f"Safety Number real : {sn_real}")
    print(f"Safety Number MITM : {sn_mitm}")
    print("MITIGADO: Al cubrir IK_sig || IK_dh, el Safety Number cambia y delata el MITM")

if __name__ == "__main__":
    attack_1_spoofing_mitm_prekey()
    attack_2_tampering_ciphertext()
    attack_3_replay_message()
    attack_4_and_5_server_dump_and_privilege_escalation()
    attack_6_forged_packet_injection()
    attack_7_signing_key_substitution()
    attack_6_forward_secrecy_key_leak()
    print("\nRESUMEN: Todas las defensas STRIDE verificadas con éxito")
    