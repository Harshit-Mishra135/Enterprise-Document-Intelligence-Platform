"""Periodic encrypted backups and immutable audit exports.
Run as a separate service; never schedule heavy backups in a Flask request worker.
"""
from __future__ import annotations
import os, time, logging, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
ROOT=Path(__file__).resolve().parent
BACKUP_INTERVAL=max(3600,int(os.getenv("BACKUP_INTERVAL_SECONDS","86400")))
AUDIT_INTERVAL=max(300,int(os.getenv("AUDIT_EXPORT_INTERVAL_SECONDS","3600")))

def run_job(script: str) -> bool:
    path=ROOT/script
    try:
        result=subprocess.run([sys.executable,str(path)],cwd=str(ROOT),capture_output=True,text=True,
                              timeout=int(os.getenv("OPS_JOB_TIMEOUT_SECONDS","7200")))
        if result.stdout.strip(): logging.info("%s: %s",script,result.stdout.strip()[-2500:])
        if result.returncode:
            logging.error("%s failed (exit %s): %s",script,result.returncode,(result.stderr or "")[-2500:])
            return False
        return True
    except Exception:
        logging.exception("%s execution failed",script)
        return False

def main():
    last_backup=0.0;last_audit=0.0
    logging.info("DocuSense operations scheduler started. backup=%ss audit=%ss",BACKUP_INTERVAL,AUDIT_INTERVAL)
    while True:
        now=time.time()
        if now-last_backup>=BACKUP_INTERVAL:
            if run_job("backup.py"):last_backup=now
            else:last_backup=now-max(0,BACKUP_INTERVAL-900)  # retry in 15 minutes
        if now-last_audit>=AUDIT_INTERVAL:
            if run_job("export_audit_worm.py"):last_audit=now
            else:last_audit=now-max(0,AUDIT_INTERVAL-300)  # retry in 5 minutes
        time.sleep(max(15,int(os.getenv("OPS_POLL_SECONDS","60"))))

if __name__=="__main__": main()
