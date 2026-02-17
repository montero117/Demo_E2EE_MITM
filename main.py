import os
import binascii
import secrets
import gradio as gr

from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ============================================================
# Helpers
# ============================================================
def hx(b: bytes, n: int = 12) -> str:
    return binascii.hexlify(b).decode()[: n * 2]


def fp(pub_bytes: bytes) -> str:
    return hx(pub_bytes, 10)


def add_msg(chat, role: str, content: str):
    if chat is None:
        chat = []
    chat.append({"role": role, "content": content})
    return chat


def hkdf_derive(shared_secret: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(shared_secret)


def aes_encrypt(key: bytes, plaintext: str):
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce, ct


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> str:
    pt = AESGCM(key).decrypt(nonce, ciphertext, None)
    return pt.decode("utf-8")


def gen_x25519_keypair_bytes():
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    return priv.private_bytes_raw(), pub.public_bytes_raw()


def x25519_priv_from_bytes(b: bytes):
    return x25519.X25519PrivateKey.from_private_bytes(b)


def x25519_pub_from_bytes(b: bytes):
    return x25519.X25519PublicKey.from_public_bytes(b)


def gen_ed25519_keypair_bytes():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    return priv.private_bytes_raw(), pub.public_bytes_raw()


def ed25519_priv_from_bytes(b: bytes):
    return ed25519.Ed25519PrivateKey.from_private_bytes(b)


def ed25519_pub_from_bytes(b: bytes):
    return ed25519.Ed25519PublicKey.from_public_bytes(b)


# ============================================================
# Mode 1: WEAK DH (breakable)
# - Small prime DH; attacker brute-forces discrete log to recover secret.
# ============================================================
def dh_weak_params():
    # Intencionalmente pequeño (DEBIL) para demostrar el rompimiento
    p = 7919
    g = 10
    return p, g


def dh_pub(g, a, p):
    return pow(g, a, p)


def dh_shared(peer_pub, a, p):
    return pow(peer_pub, a, p)


def dh_discrete_log_bruteforce(g, y, p):
    # Fuerza bruta porque p es pequeño. En real: impracticable.
    cur = 1
    for x in range(0, p):
        if cur == y:
            return x
        cur = (cur * g) % p
    return None


def int_to_key_material(x: int) -> bytes:
    # convierto int a bytes (mínimo 32 bytes)
    b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
    return hashes.Hash(hashes.SHA256()).finalize() if False else b  # no-op
    # (dejamos el b; HKDF ya lo estira)


# ============================================================
# Session state (deepcopy-safe)
# ============================================================
def new_session_state(mode: str) -> dict:
    """
    mode in {"WEAK_BREAKABLE", "MITM_NO_AUTH", "INDUSTRY_AUTH"}
    Guardamos solo bytes/primitivos.
    """
    st = {"mode": mode}

    # Identities (for INDUSTRY_AUTH) — long-term identity keys
    a_id_priv, a_id_pub = gen_ed25519_keypair_bytes()
    b_id_priv, b_id_pub = gen_ed25519_keypair_bytes()

    # Ephemeral keys for ECDH modes
    a_eph_priv, a_eph_pub = gen_x25519_keypair_bytes()
    b_eph_priv, b_eph_pub = gen_x25519_keypair_bytes()
    m_eph_priv, m_eph_pub = gen_x25519_keypair_bytes()

    st.update(
        {
            "alice": {
                "id_priv": a_id_priv,
                "id_pub": a_id_pub,
                "eph_priv": a_eph_priv,
                "eph_pub": a_eph_pub,
            },
            "bob": {
                "id_priv": b_id_priv,
                "id_pub": b_id_pub,
                "eph_priv": b_eph_priv,
                "eph_pub": b_eph_pub,
            },
            "mallory": {
                "eph_priv": m_eph_priv,
                "eph_pub": m_eph_pub,
            },
        }
    )

    # Weak DH secrets (for WEAK_BREAKABLE)
    if mode == "WEAK_BREAKABLE":
        p, g = dh_weak_params()
        a = secrets.randbelow(p - 2) + 1
        b = secrets.randbelow(p - 2) + 1
        A = dh_pub(g, a, p)
        B = dh_pub(g, b, p)
        st["weak_dh"] = {"p": p, "g": g, "a": a, "b": b, "A": A, "B": B}

    return st


def compute_debug(st: dict) -> str:
    mode = st["mode"]
    lines = []
    lines.append("✅ Estado / Modo")
    lines.append(f"- mode: {mode}")
    lines.append("")

    if mode == "WEAK_BREAKABLE":
        p = st["weak_dh"]["p"]
        g = st["weak_dh"]["g"]
        A = st["weak_dh"]["A"]
        B = st["weak_dh"]["B"]
        lines.append("⚠️ WEAK_BREAKABLE (DH con parámetros pequeños)")
        lines.append(f"- p={p}, g={g}")
        lines.append(f"- Public A={A}, B={B} (un atacante pasivo los ve)")
        lines.append("- Con p pequeño, el atacante puede resolver discrete log por fuerza bruta y leer todo.")
        return "\n".join(lines)

    a_pub = st["alice"]["eph_pub"]
    b_pub = st["bob"]["eph_pub"]
    m_pub = st["mallory"]["eph_pub"]
    lines.append("🔎 Fingerprints (X25519 public keys)")
    lines.append(f"- Alice eph fp:   {fp(a_pub)}")
    lines.append(f"- Bob eph fp:     {fp(b_pub)}")
    lines.append(f"- Mallory eph fp: {fp(m_pub)}")
    lines.append("")

    if mode == "MITM_NO_AUTH":
        lines.append("🚨 MITM_NO_AUTH (X25519 ECDH sin autenticación)")
        lines.append("- Mallory puede reemplazar pubkeys y crear 2 secretos (A↔M y M↔B).")
        lines.append("- Resultado: Mallory lee y re-cifra, Alice/Bob no detectan.")
        return "\n".join(lines)

    lines.append("🏭 INDUSTRY_AUTH (X25519 ECDH + firmas Ed25519)")
    lines.append("- Alice y Bob firman sus claves efímeras con sus claves de identidad.")
    lines.append("- Mallory no puede falsificar firmas ⇒ el handshake falla y se bloquea.")
    return "\n".join(lines)


# ============================================================
# Key derivation per mode
# ============================================================
def keys_for_mode(st: dict):
    mode = st["mode"]

    if mode == "WEAK_BREAKABLE":
        p = st["weak_dh"]["p"]
        a = st["weak_dh"]["a"]
        b = st["weak_dh"]["b"]
        A = st["weak_dh"]["A"]
        B = st["weak_dh"]["B"]
        shared = dh_shared(B, a, p)  # same as dh_shared(A, b, p)
        shared_bytes = int_to_key_material(shared)
        # Directional keys:
        k_a2b = hkdf_derive(shared_bytes, b"dir:A->B")
        k_b2a = hkdf_derive(shared_bytes, b"dir:B->A")
        return {"ok": True, "mode": mode, "A_to_B": k_a2b, "B_to_A": k_b2a}

    # ECDH modes:
    a_priv = x25519_priv_from_bytes(st["alice"]["eph_priv"])
    a_pub = x25519_pub_from_bytes(st["alice"]["eph_pub"])
    b_priv = x25519_priv_from_bytes(st["bob"]["eph_priv"])
    b_pub = x25519_pub_from_bytes(st["bob"]["eph_pub"])
    m_priv = x25519_priv_from_bytes(st["mallory"]["eph_priv"])
    m_pub = x25519_pub_from_bytes(st["mallory"]["eph_pub"])

    if mode == "MITM_NO_AUTH":
        # Mallory swaps keys: Alice uses M_pub as "Bob", Bob uses M_pub as "Alice"
        shared_am = a_priv.exchange(m_pub)
        shared_bm = b_priv.exchange(m_pub)
        shared_ma = m_priv.exchange(a_pub)
        shared_mb = m_priv.exchange(b_pub)

        # Derive strict directional keys per link:
        A_to_M = hkdf_derive(shared_am, b"link:AM dir:A->M")
        M_to_A = hkdf_derive(shared_ma, b"link:AM dir:M->A")
        B_to_M = hkdf_derive(shared_bm, b"link:BM dir:B->M")
        M_to_B = hkdf_derive(shared_mb, b"link:BM dir:M->B")

        return {
            "ok": True,
            "mode": mode,
            "A_to_M": A_to_M,
            "M_to_A": M_to_A,
            "B_to_M": B_to_M,
            "M_to_B": M_to_B,
        }

    # INDUSTRY_AUTH: authenticate ephemeral pubkeys with Ed25519 identity keys
    a_id_priv = ed25519_priv_from_bytes(st["alice"]["id_priv"])
    a_id_pub = ed25519_pub_from_bytes(st["alice"]["id_pub"])
    b_id_priv = ed25519_priv_from_bytes(st["bob"]["id_priv"])
    b_id_pub = ed25519_pub_from_bytes(st["bob"]["id_pub"])

    a_eph_pub_bytes = st["alice"]["eph_pub"]
    b_eph_pub_bytes = st["bob"]["eph_pub"]

    # Sign eph pubs (what would be sent alongside)
    sig_a = a_id_priv.sign(a_eph_pub_bytes)
    sig_b = b_id_priv.sign(b_eph_pub_bytes)

    # Verify (this is the critical “anti-MITM” step)
    try:
        a_id_pub.verify(sig_a, a_eph_pub_bytes)
        b_id_pub.verify(sig_b, b_eph_pub_bytes)
        verified = True
    except Exception:
        verified = False

    if not verified:
        return {"ok": False, "mode": mode, "reason": "Signature verification failed"}

    # Now do real ECDH AB
    shared_ab_a = a_priv.exchange(b_pub)
    shared_ab_b = b_priv.exchange(a_pub)

    # Directional keys (must match)
    A_to_B = hkdf_derive(shared_ab_a, b"dir:A->B")
    B_to_A = hkdf_derive(shared_ab_a, b"dir:B->A")
    A_to_B_b = hkdf_derive(shared_ab_b, b"dir:A->B")
    B_to_A_b = hkdf_derive(shared_ab_b, b"dir:B->A")

    if A_to_B != A_to_B_b or B_to_A != B_to_A_b:
        return {"ok": False, "mode": mode, "reason": "Key mismatch (unexpected)"}

    return {
        "ok": True,
        "mode": mode,
        "A_to_B": A_to_B,
        "B_to_A": B_to_A,
        "sig_a_fp": fp(sig_a),
        "sig_b_fp": fp(sig_b),
        "a_id_fp": fp(st["alice"]["id_pub"]),
        "b_id_fp": fp(st["bob"]["id_pub"]),
    }


# ============================================================
# Attacker view for WEAK_BREAKABLE
# ============================================================
def weak_attacker_recovers_keys(st: dict):
    p = st["weak_dh"]["p"]
    g = st["weak_dh"]["g"]
    A = st["weak_dh"]["A"]
    B = st["weak_dh"]["B"]

    a_guess = dh_discrete_log_bruteforce(g, A, p)
    b_guess = dh_discrete_log_bruteforce(g, B, p)

    if a_guess is None or b_guess is None:
        return None

    shared = pow(B, a_guess, p)
    shared_bytes = int_to_key_material(shared)
    k_a2b = hkdf_derive(shared_bytes, b"dir:A->B")
    k_b2a = hkdf_derive(shared_bytes, b"dir:B->A")
    return {"A_to_B": k_a2b, "B_to_A": k_b2a, "a": a_guess, "b": b_guess, "shared": shared}


# ============================================================
# Send functions (bidirectional)
# ============================================================
def send_a_to_b(msg, alice_chat, bob_chat, mallory_chat, st):
    if not msg:
        return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)

    mode = st["mode"]
    keys = keys_for_mode(st)

    if not keys["ok"]:
        alice_chat = add_msg(alice_chat, "user", f"Alice: {msg}")
        bob_chat = add_msg(bob_chat, "assistant", "🚫 Handshake failed / bloqueado (autenticación).")
        mallory_chat = add_msg(mallory_chat, "system", f"Blocked: {keys.get('reason','handshake failed')}")
        return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)

    if mode == "WEAK_BREAKABLE":
        # Normal delivery
        nonce, ct = aes_encrypt(keys["A_to_B"], msg)
        received = aes_decrypt(keys["A_to_B"], nonce, ct)
        alice_chat = add_msg(alice_chat, "user", f"Alice: {msg}")
        bob_chat = add_msg(bob_chat, "assistant", f"Alice: {received}")

        # Attacker passively breaks and reads
        atk = weak_attacker_recovers_keys(st)
        if atk:
            m_plain = aes_decrypt(atk["A_to_B"], nonce, ct)
            mallory_chat = add_msg(
                mallory_chat,
                "assistant",
                f"📉 WEAK BREAK: recovered a={atk['a']} b={atk['b']} shared={atk['shared']}\nMallory reads: {m_plain}",
            )
        else:
            mallory_chat = add_msg(mallory_chat, "system", "Attacker failed (unexpected).")

        return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)

    if mode == "MITM_NO_AUTH":
        # Alice -> Mallory (A->M)
        nonce1, ct1 = aes_encrypt(keys["A_to_M"], msg)
        m_plain = aes_decrypt(keys["A_to_M"], nonce1, ct1)

        # Mallory -> Bob (M->B)
        nonce2, ct2 = aes_encrypt(keys["M_to_B"], m_plain)
        received = aes_decrypt(keys["M_to_B"], nonce2, ct2)

        alice_chat = add_msg(alice_chat, "user", f"Alice: {msg}")
        bob_chat = add_msg(bob_chat, "assistant", f"Alice: {received}")

        mallory_chat = add_msg(mallory_chat, "system", f"Intercept A→? nonce={hx(nonce1)} ct={hx(ct1,16)}...")
        mallory_chat = add_msg(mallory_chat, "assistant", f"Mallory reads: {m_plain}")
        mallory_chat = add_msg(mallory_chat, "system", f"Relay M→B nonce={hx(nonce2)} ct={hx(ct2,16)}...")

        return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)

    # INDUSTRY_AUTH: direct AB, authenticated
    nonce, ct = aes_encrypt(keys["A_to_B"], msg)
    received = aes_decrypt(keys["A_to_B"], nonce, ct)

    alice_chat = add_msg(alice_chat, "user", f"Alice: {msg}")
    bob_chat = add_msg(bob_chat, "assistant", f"Alice: {received}")

    mallory_chat = add_msg(mallory_chat, "system", f"Network A→B ct nonce={hx(nonce)} ct={hx(ct,16)}...")
    mallory_chat = add_msg(
        mallory_chat,
        "system",
        f"Auth OK. AliceID fp={keys['a_id_fp']} BobID fp={keys['b_id_fp']} sigA fp={keys['sig_a_fp']} sigB fp={keys['sig_b_fp']}",
    )

    return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)


def send_b_to_a(msg, alice_chat, bob_chat, mallory_chat, st):
    if not msg:
        return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)

    mode = st["mode"]
    keys = keys_for_mode(st)

    if not keys["ok"]:
        bob_chat = add_msg(bob_chat, "user", f"Bob: {msg}")
        alice_chat = add_msg(alice_chat, "assistant", "🚫 Handshake failed / bloqueado (autenticación).")
        mallory_chat = add_msg(mallory_chat, "system", f"Blocked: {keys.get('reason','handshake failed')}")
        return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)

    if mode == "WEAK_BREAKABLE":
        nonce, ct = aes_encrypt(keys["B_to_A"], msg)
        received = aes_decrypt(keys["B_to_A"], nonce, ct)

        bob_chat = add_msg(bob_chat, "user", f"Bob: {msg}")
        alice_chat = add_msg(alice_chat, "assistant", f"Bob: {received}")

        atk = weak_attacker_recovers_keys(st)
        if atk:
            m_plain = aes_decrypt(atk["B_to_A"], nonce, ct)
            mallory_chat = add_msg(mallory_chat, "assistant", f"📉 WEAK BREAK Mallory reads: {m_plain}")
        else:
            mallory_chat = add_msg(mallory_chat, "system", "Attacker failed (unexpected).")

        return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)

    if mode == "MITM_NO_AUTH":
        # Bob -> Mallory (B->M)
        nonce1, ct1 = aes_encrypt(keys["B_to_M"], msg)
        m_plain = aes_decrypt(keys["B_to_M"], nonce1, ct1)

        # Mallory -> Alice (M->A)
        nonce2, ct2 = aes_encrypt(keys["M_to_A"], m_plain)
        received = aes_decrypt(keys["M_to_A"], nonce2, ct2)

        bob_chat = add_msg(bob_chat, "user", f"Bob: {msg}")
        alice_chat = add_msg(alice_chat, "assistant", f"Bob: {received}")

        mallory_chat = add_msg(mallory_chat, "system", f"Intercept B→? nonce={hx(nonce1)} ct={hx(ct1,16)}...")
        mallory_chat = add_msg(mallory_chat, "assistant", f"Mallory reads: {m_plain}")
        mallory_chat = add_msg(mallory_chat, "system", f"Relay M→A nonce={hx(nonce2)} ct={hx(ct2,16)}...")

        return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)

    # INDUSTRY_AUTH
    nonce, ct = aes_encrypt(keys["B_to_A"], msg)
    received = aes_decrypt(keys["B_to_A"], nonce, ct)

    bob_chat = add_msg(bob_chat, "user", f"Bob: {msg}")
    alice_chat = add_msg(alice_chat, "assistant", f"Bob: {received}")

    mallory_chat = add_msg(mallory_chat, "system", f"Network B→A ct nonce={hx(nonce)} ct={hx(ct,16)}...")
    mallory_chat = add_msg(
        mallory_chat,
        "system",
        f"Auth OK. AliceID fp={keys['a_id_fp']} BobID fp={keys['b_id_fp']}",
    )
    return alice_chat, bob_chat, mallory_chat, st, compute_debug(st)


def reset(mode: str):
    st = new_session_state(mode)
    return [], [], [], st, compute_debug(st)


# ============================================================
# UI
# ============================================================
with gr.Blocks() as demo:
    gr.Markdown("# 🔐 Demo: 3 escenarios (WEAK / MITM sin auth / INDUSTRIA con auth)")

    mode = gr.Radio(
        choices=[
            ("WEAK_BREAKABLE (DH pequeño, atacante pasivo rompe)", "WEAK_BREAKABLE"),
            ("MITM_NO_AUTH (X25519 sin autenticación, Mallory lee/relay)", "MITM_NO_AUTH"),
            ("INDUSTRY_AUTH (X25519 + Ed25519, MITM bloqueado)", "INDUSTRY_AUTH"),
        ],
        value="MITM_NO_AUTH",
        label="Modo",
    )

    st = gr.State(None)

    with gr.Row():
        alice_chat = gr.Chatbot(label="Alice", height=320)
        bob_chat = gr.Chatbot(label="Bob", height=320)
        mallory_chat = gr.Chatbot(label="Mallory (attacker view)", height=320)

    with gr.Row():
        alice_msg = gr.Textbox(label="Alice → Bob", placeholder="Escribe como Alice…")
        btn_a = gr.Button("Enviar A → B")

    with gr.Row():
        bob_msg = gr.Textbox(label="Bob → Alice", placeholder="Escribe como Bob…")
        btn_b = gr.Button("Enviar B → A")

    with gr.Row():
        btn_reset = gr.Button("🔄 Nuevo handshake")
        debug = gr.Textbox(label="Transparencia (qué pasa y por qué)", lines=12)

    demo.load(reset, inputs=[mode], outputs=[alice_chat, bob_chat, mallory_chat, st, debug])
    mode.change(reset, inputs=[mode], outputs=[alice_chat, bob_chat, mallory_chat, st, debug])
    btn_reset.click(reset, inputs=[mode], outputs=[alice_chat, bob_chat, mallory_chat, st, debug])

    btn_a.click(
        send_a_to_b,
        inputs=[alice_msg, alice_chat, bob_chat, mallory_chat, st],
        outputs=[alice_chat, bob_chat, mallory_chat, st, debug],
    ).then(lambda: "", None, alice_msg)

    btn_b.click(
        send_b_to_a,
        inputs=[bob_msg, alice_chat, bob_chat, mallory_chat, st],
        outputs=[alice_chat, bob_chat, mallory_chat, st, debug],
    ).then(lambda: "", None, bob_msg)

demo.launch()
