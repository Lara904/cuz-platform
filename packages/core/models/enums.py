# packages/core/models/enums.py
from enum import StrEnum


class NodeType(StrEnum):
    # Infrastructure
    SERVER = "SERVER"
    VIRTUAL_MACHINE = "VIRTUAL_MACHINE"
    CONTAINER = "CONTAINER"
    CLUSTER = "CLUSTER"
    NETWORK = "NETWORK"
    # Applications
    APPLICATION = "APPLICATION"
    API = "API"
    DATABASE = "DATABASE"
    QUEUE = "QUEUE"
    # Identités
    USER = "USER"
    SERVICE_ACCOUNT = "SERVICE_ACCOUNT"
    GROUP = "GROUP"
    ROLE = "ROLE"
    # Cloud
    CLOUD_ACCOUNT = "CLOUD_ACCOUNT"
    STORAGE = "STORAGE"
    FUNCTION = "FUNCTION"
    # Développement
    REPOSITORY = "REPOSITORY"
    PIPELINE = "PIPELINE"
    ARTIFACT = "ARTIFACT"
    # Sécurité
    VULNERABILITY = "VULNERABILITY"
    THIRD_PARTY = "THIRD_PARTY"
    CERTIFICATE = "CERTIFICATE"  # P2.10 bis : aws_acm_certificate (CERT-EXPIRED-001)
    CRYPTO_ASSET = "CRYPTO_ASSET"  # P2.16 : ajout pur, inventaire cryptographique (CBOM)
    # Contract legacy
    CONTRACT = "CONTRACT"
    # P1.16 : réconciliation métier↔IT
    BUSINESS_PROCESS = "BUSINESS_PROCESS"
    BUSINESS_FUNCTION = "BUSINESS_FUNCTION"


class EdgeType(StrEnum):
    HOSTS = "HOSTS"
    RUNS_ON = "RUNS_ON"
    DEPENDS_ON = "DEPENDS_ON"
    CALLS = "CALLS"
    EXPOSES = "EXPOSES"
    STORES_DATA_IN = "STORES_DATA_IN"
    PRODUCES = "PRODUCES"
    CONSUMES = "CONSUMES"
    TRANSFERS_TO = "TRANSFERS_TO"
    DEPLOYS = "DEPLOYS"
    MONITORS = "MONITORS"
    SECURES = "SECURES"
    HAS_ROLE = "HAS_ROLE"
    MEMBER_OF = "MEMBER_OF"
    ALLOWS = "ALLOWS"
    BLOCKS = "BLOCKS"
    AFFECTS = "AFFECTS"
    SUPPORTS = "SUPPORTS"
    OWNED_BY = "OWNED_BY"
    PART_OF = "PART_OF"
    GOVERNED_BY = "GOVERNED_BY"
    COVERS = "COVERS"
    OWNS = "OWNS"
    # DEC-052 : pod -> compte de service dont il peut utiliser le jeton (Kubernetes)
    RUNS_AS = "RUNS_AS"
    # P2.22 (DEC-053) : lien physique/L2-L3 entre équipements réseau (tables LLDP/CDP, export)
    CONNECTS_TO = "CONNECTS_TO"
