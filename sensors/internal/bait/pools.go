// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package bait

// Value pools the profile picks from. Every name is generic; the org-specific
// part always comes from the configured domains (or the decoy settings).

type localePools struct {
	regions, services, archiveBuckets, first, last []string
}

// brPools apply when the public domain ends in ".br" (the compose demo world).
var brPools = localePools{
	regions:        []string{"sa-east-1"},
	services:       []string{"pix-core", "pix-gateway", "ledger-core", "cards-auth", "open-finance-api", "boleto-svc", "credit-engine", "settlement-core"},
	archiveBuckets: []string{"pix-ledger-archive", "ledger-archive", "statements-archive", "audit-archive", "bacen-reports"},
	first:          []string{"Ana", "Bruno", "Carla", "Diego", "Fernanda", "Gustavo", "Helena", "Igor", "Larissa", "Lucas", "Mariana", "Pedro", "Renata", "Sergio", "Tatiana", "Vinicius"},
	last:           []string{"Silva", "Costa", "Souza", "Oliveira", "Pereira", "Almeida", "Ribeiro", "Carvalho", "Gomes", "Martins", "Rocha", "Barbosa", "Teixeira", "Moreira", "Cardoso", "Freitas"},
}

var enPools = localePools{
	regions:        []string{"us-east-1", "us-east-2", "us-west-2", "eu-west-1", "eu-central-1"},
	services:       []string{"payments-core", "ledger-svc", "billing-core", "orders-api", "checkout-svc", "accounts-core", "settlement-svc", "risk-engine"},
	archiveBuckets: []string{"ledger-archive", "invoices-archive", "audit-archive", "exports-archive", "statements-archive"},
	first:          []string{"Alice", "Brian", "Chloe", "Daniel", "Emma", "Frank", "Grace", "Henry", "Isabel", "Jack", "Laura", "Mark", "Nina", "Oliver", "Paula", "Ryan"},
	last:           []string{"Smith", "Johnson", "Brown", "Taylor", "Miller", "Wilson", "Moore", "Clark", "Walker", "Hall", "Young", "King", "Wright", "Scott", "Green", "Baker"},
}

var (
	bastionFmts = []string{"bastion-%02d", "jump-%02d", "bastion-prod-%02d", "jumphost-%02d", "ops-bastion-%02d"}
	dbPairs     = [][2]string{{"db-primary", "db-replica"}, {"pg-primary-01", "pg-replica-01"}, {"db-prod-01", "db-prod-02"},
		{"pgsql-main", "pgsql-ro"}, {"postgres-01", "postgres-02"}, {"pg-core-a", "pg-core-b"}}
	vaultHosts      = []string{"vault", "vault-01", "vault-prod", "secrets-01", "hcv-01"}
	ciHosts         = []string{"jenkins", "jenkins-02", "ci-01", "build-01", "gitlab-runner-01", "ci-runner-03"}
	backupHosts     = []string{"backup-store", "backup-01", "bkp-nas-01", "minio-backup", "archive-01"}
	backupBuckets   = []string{"prod-backups", "backups-prod", "db-backups", "prod-db-snapshots"}
	artifactBuckets = []string{"ci-artifacts", "build-artifacts", "release-artifacts", "deploy-artifacts"}
	deployUsers     = []string{"deploy", "ops", "release", "ciuser", "svc-deploy"}
	// %s is the database name (service with underscores).
	appUsers = []string{"app_rw", "svc_app", "%s_rw", "app_user", "api_rw", "%s_app"}
	// %s is the org short name.
	iamUsers = []string{"svc-deploy", "ci-deploy", "deploy-bot", "svc-release", "github-actions", "%s-deploy"}
	banners  = []string{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4",
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8"}
	kernels = []string{"6.8.0-31-generic", "6.8.0-41-generic", "6.8.0-45-generic", "6.8.0-47-generic", "6.8.0-49-generic", "6.8.0-51-generic"}
)
