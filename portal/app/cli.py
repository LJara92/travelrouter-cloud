"""Mantenimiento: python -m app.cli reset-user <usuario>
Pone una contraseña temporal nueva, borra el MFA (se reconfigura al entrar) y cierra sus sesiones."""
import sys
import time

from . import security as sec
from .db import audit, q1, x


def reset_user(username):
    u = q1("SELECT * FROM users WHERE username=?", (username,))
    if not u:
        sys.exit(f"no existe el usuario {username}")
    pw = sec.new_token(12)
    x("UPDATE users SET pw_hash=?, totp_enabled=0, totp_secret=NULL, disabled=0 WHERE id=?", (sec.hash_pw(pw), u["id"]))
    sec.drop_user_sessions(u["id"])
    audit("cli", "usuario_reset_cli", username, "", "")
    print(pw)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "reset-user":
        reset_user(sys.argv[2])
    else:
        sys.exit(__doc__)
