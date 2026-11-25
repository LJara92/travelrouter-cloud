# End-to-end tests

They run **inside the portal container**, against a local stack (`./setup.sh --local && docker compose up -d --build`)
and simulated routers built from `sim/Dockerfile` (the real agent plus fake GL.iNet data). Each file's docstring
says which simulated router or fixture it needs (most use `lab/simgui1`).

```bash
docker compose cp tests/<test>.py portal:/tmp/t.py
docker compose exec portal sh -c 'cd /srv && PYTHONPATH=/srv python /tmp/t.py'
```

| Test | What it checks |
|---|---|
| `e2e_security.py` | Open redirect, origin/CSRF checks, headers, TOTP anti-replay, GUI isolation (cookies, service workers, storage) |
| `e2e_multicliente.py` | Customer isolation, reseller users with several customers |
| `e2e_remote.py`, `e2e_gui_ws.py` | Web console and router GUI proxy, including WebSockets |
| `e2e_password.py` | Encrypted router passwords: reveal, copy, audit, permissions |
| `e2e_support.py` | Support role and VPN-server inventory parsing |
| `e2e_speed_rename.py` | Device renaming by customers and the router speed test |
| `e2e_maint.py` | Extended inventory, agent repair and firmware upgrade flows |
| `e2e_i18n.py` | No untranslated Spanish left in the English UI |
| `e2e_setup.py`, `e2e_check.py` | Original pilot: enrollment, batch commands, rttys API lockdown |
