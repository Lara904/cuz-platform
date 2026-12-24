# packages/connectors/network_physical/snmp.py
"""P2.22 (DEC-053) : collecte SNMP v2c générique (OID standard, aucun MIB constructeur).

- SNMPv2-MIB : sysName, sysDescr ;
- IF-MIB : ifDescr, ifOperStatus (interfaces up / total) ;
- LLDP-MIB : lldpRemSysName, lldpRemPortId (voisins), lldpLocPortId (port local).

Le « walker » est injectable : `CliSnmpWalker` appelle `snmpbulkwalk` (net-snmp) ; les tests
passent un walker en mémoire. Aucune dépendance Python SNMP ajoutée au dépôt. Communauté en
lecture seule uniquement (le plan : « communauté read-only »).
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable
from typing import Any

SYS_NAME = "1.3.6.1.2.1.1.5.0"
SYS_DESCR = "1.3.6.1.2.1.1.1.0"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"

Walker = Callable[[str, str], dict[str, str]]  # (hôte, oid racine) -> {oid complet: valeur}


class CliSnmpWalker:
    def __init__(self, community: str, timeout: int = 5) -> None:
        if shutil.which("snmpbulkwalk") is None:
            raise FileNotFoundError("snmpbulkwalk (net-snmp) introuvable sur cette machine")
        self.community = community
        self.timeout = timeout

    def __call__(self, host: str, oid: str) -> dict[str, str]:
        result = subprocess.run(
            [
                "snmpbulkwalk",
                "-v2c",
                "-c",
                self.community,
                "-On",
                "-Oq",
                "-t",
                str(self.timeout),
                host,
                oid,
            ],
            capture_output=True,
            text=True,
            timeout=self.timeout * 6,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"SNMP {host} {oid} : {result.stderr.strip()[:200]}")
        out: dict[str, str] = {}
        for line in result.stdout.splitlines():
            if " " not in line:
                continue
            key, value = line.split(" ", 1)
            out[key.lstrip(".")] = value.strip().strip('"')
        return out


def _suffix(oid: str, root: str) -> str:
    return oid[len(root) + 1 :] if oid.startswith(root + ".") else oid


def collect_device(host: str, walk: Walker) -> dict[str, Any]:
    """Un équipement : identité, interfaces, voisins LLDP. Lève si l'équipement ne répond
    pas (un équipement muet n'est pas « sans voisins »)."""
    system = walk(host, "1.3.6.1.2.1.1")
    name = system.get(SYS_NAME) or host
    statuses = walk(host, IF_OPER_STATUS)
    up = sum(1 for v in statuses.values() if v.strip() in ("1", "up", "up(1)"))
    loc_ports = {_suffix(k, LLDP_LOC_PORT_ID): v for k, v in walk(host, LLDP_LOC_PORT_ID).items()}
    rem_ports = {_suffix(k, LLDP_REM_PORT_ID): v for k, v in walk(host, LLDP_REM_PORT_ID).items()}
    neighbors = []
    for oid, remote in walk(host, LLDP_REM_SYS_NAME).items():
        index = _suffix(oid, LLDP_REM_SYS_NAME)  # timeMark.localPortNum.remIndex
        parts = index.split(".")
        local_num = parts[1] if len(parts) >= 3 else ""
        neighbors.append(
            {
                "local_port": loc_ports.get(local_num, local_num),
                "remote_name": remote,
                "remote_port": rem_ports.get(index, ""),
            }
        )
    return {
        "hostname": name,
        "mgmt_ip": host,
        "sys_descr": system.get(SYS_DESCR, ""),
        "interfaces_total": len(statuses),
        "interfaces_up": up,
        "neighbors": neighbors,
    }
