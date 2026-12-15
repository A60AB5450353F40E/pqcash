// Dependency-free loaders for canonical v6.0 Libauth wallet templates.
import { readFileSync } from 'node:fs';

const VAULT_TEMPLATE_URL = new URL(
  '../templates/pq-vault-v6-slhdsa-128s.template.json',
  import.meta.url,
);

const MMR_TEMPLATE_URL = new URL(
  '../templates/pq-vault-v6-mmr-multisig.template.json',
  import.meta.url,
);

export const loadVaultTemplate = () =>
  JSON.parse(readFileSync(VAULT_TEMPLATE_URL, 'utf8'));

export const loadMmrTemplate = () =>
  JSON.parse(readFileSync(MMR_TEMPLATE_URL, 'utf8'));
