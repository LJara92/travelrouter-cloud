"""Comandos en lote: un trabajo = un comando en N equipos, en paralelo, con resultado por equipo."""
import asyncio
import logging
import time

from .db import q, q1, x

log = logging.getLogger("trc.jobs")
PARALLEL = 20
_tasks = set()


def create_job(username, cmd, scope, targets):
    """targets: lista de (grp, devid). Devuelve el id del trabajo."""
    jid = x("INSERT INTO jobs (ts, username, cmd, scope, total) VALUES (?,?,?,?,?)",
            (int(time.time()), username, cmd, scope, len(targets)))
    for grp, devid in targets:
        x("INSERT OR IGNORE INTO job_results (job_id, grp, devid) VALUES (?,?,?)", (jid, grp, devid))
    return jid


async def run_job(api, jid):
    job = q1("SELECT * FROM jobs WHERE id=?", (jid,))
    rows = q("SELECT r.grp, r.devid, d.online, d.revoked FROM job_results r "
             "LEFT JOIN devices d ON d.grp=r.grp AND d.devid=r.devid WHERE r.job_id=?", (jid,))
    sem = asyncio.Semaphore(PARALLEL)

    async def one(r):
        if not r["online"] or r["revoked"]:
            x("UPDATE job_results SET state='offline', done_at=? WHERE job_id=? AND grp=? AND devid=?",
              (int(time.time()), jid, r["grp"], r["devid"]))
            return
        async with sem:
            x("UPDATE job_results SET state='running' WHERE job_id=? AND grp=? AND devid=?", (jid, r["grp"], r["devid"]))
            try:
                code, out, err = await api.cmd(r["grp"], r["devid"], job["cmd"], wait=30)
                state = "ok" if code == 0 else "error"
            except Exception as e:
                code, out, err, state = None, "", str(e), "error"
            x("UPDATE job_results SET state=?, code=?, out=?, err=?, done_at=? WHERE job_id=? AND grp=? AND devid=?",
              (state, code, (out or "")[:65536], (err or "")[:16384], int(time.time()), jid, r["grp"], r["devid"]))

    try:
        await asyncio.gather(*(one(r) for r in rows))
    finally:
        x("UPDATE jobs SET status='done', finished_at=? WHERE id=?", (int(time.time()), jid))
        log.info("trabajo %s terminado", jid)


def launch(api, jid):
    t = asyncio.create_task(run_job(api, jid))
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


def summary(jid):
    rows = q("SELECT state, COUNT(*) AS n FROM job_results WHERE job_id=? GROUP BY state", (jid,))
    return {r["state"]: r["n"] for r in rows}
