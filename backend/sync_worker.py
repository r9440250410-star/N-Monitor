"""Dedicated Background Sync & RAM DEK Vault Worker for N-Monitor / CloudPulseOps.

Runs independently of the Uvicorn API workers so heavy OCI, AWS, Firewall, and SNMP
polling never blocks user interface requests across 10-30+ customer workspaces.
"""

import asyncio
import signal
import sys

from dek_vault import start_dek_vault_server
from main import (
    periodic_oci_sync_loop,
    periodic_instance_metrics_loop,
    periodic_ipsec_status_loop,
    periodic_backup_loop,
    start_firewall_engine,
    stop_firewall_engine,
    start_snmp_engine,
    stop_snmp_engine,
    start_costing_scheduler,
    stop_costing_scheduler,
    start_aws_sync,
    stop_aws_sync,
)


async def run_worker() -> None:
    start_dek_vault_server()
    tasks = [
        asyncio.create_task(periodic_oci_sync_loop()),
        asyncio.create_task(periodic_instance_metrics_loop()),
        asyncio.create_task(periodic_ipsec_status_loop()),
        asyncio.create_task(periodic_backup_loop()),
    ]
    await start_firewall_engine()
    await start_snmp_engine()
    start_costing_scheduler()
    await start_aws_sync()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    print("[SyncWorker] Dedicated background sync & RAM DEK vault started.", flush=True)
    await stop_event.wait()

    await stop_aws_sync()
    await stop_costing_scheduler()
    await stop_snmp_engine()
    await stop_firewall_engine()
    for t in tasks:
        t.cancel()
        try:
            await t
        except asyncio.CancelledError:
            pass


if __name__ == "__main__":
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        sys.exit(0)
