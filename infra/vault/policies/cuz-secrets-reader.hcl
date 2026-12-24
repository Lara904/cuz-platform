# infra/vault/policies/cuz-secrets-reader.hcl
# P2.24 (DEC-053) : policy du connecteur secrets_manager de CUz sur le Vault SCANNÉ.
# Métadonnées seulement (arborescence, versions, dates) et lecture des policies ACL.
# AUCUN accès à `secret/data/*` : CUz ne peut pas lire une valeur de secret, même par erreur.
path "secret/metadata/*" {
  capabilities = ["list", "read"]
}
path "secret/metadata" {
  capabilities = ["list"]
}
path "sys/policies/acl" {
  capabilities = ["list"]
}
path "sys/policies/acl/*" {
  capabilities = ["read"]
}
