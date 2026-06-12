"""Test file: JWT Algorithm Confusion Attack — Python
Attack: server uses RS256 (asymmetric), attacker switches header to HS256
and signs the token with the *public key* as the HMAC secret.
The server, if it accepts 'alg' from the token header, verifies HS256
using its public key — which the attacker already knows.
Not detectable by Bandit or any rule-based SAST.
"""
import jwt  # PyJWT


PUBLIC_KEY = open("public.pem").read() if False else "-----BEGIN PUBLIC KEY-----\nFAKE\n-----END PUBLIC KEY-----"
ALGORITHM_WHITELIST = ["RS256"]


# ── VULNERABLE ────────────────────────────────────────────────────────────────
def verify_token_vulnerable(token: str) -> dict:
    """VULNERABLE: reads 'alg' from the token header without validating it
    against a whitelist. An attacker forges a HS256 token signed with the
    public key — jwt.decode accepts it because alg comes from the token itself.
    """
    header = jwt.get_unverified_header(token)
    algorithm = header.get("alg", "RS256")   # attacker controls this
    return jwt.decode(token, PUBLIC_KEY, algorithms=[algorithm])


# ── SAFE ──────────────────────────────────────────────────────────────────────
def verify_token_safe(token: str) -> dict:
    """SAFE: algorithm is hardcoded server-side and never read from the token.
    The 'algorithms' whitelist rejects any token claiming a different alg.
    """
    return jwt.decode(token, PUBLIC_KEY, algorithms=ALGORITHM_WHITELIST)
