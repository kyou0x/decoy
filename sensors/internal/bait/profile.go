// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package bait derives the per-install, per-decoy bait profile: the org names,
// hosts, network, AWS account, buckets, users and fake keys that the SSH, AWS
// and MCP decoys serve. Everything is a pure function of the decoy's
// `bait_seed` (from the control plane), the configured domains and the decoy
// settings, so two installs never serve the same bait text and the same decoy
// is stable across restarts. See docs/bait.md.
package bait

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/config"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/registry"
)

// Customer is one fake customer row on the public domain.
type Customer struct{ Name, Email string }

// Profile is the rendered bait of one decoy. Hostnames are short labels; use FQDN.
type Profile struct {
	Org, Domain, InternalDomain string
	Region                      string
	Service                     string // main application, e.g. "pix-core"
	DBName                      string

	// Short hostnames and their private IPs (one RFC 1918 /16, see Net).
	Bastion, DBPrimary, DBReplica, Vault, CI, Backup             string
	BastionIP, DBPrimaryIP, DBReplicaIP, VaultIP, CIIP, BackupIP string
	Net                                                          string // e.g. "10.37"
	ClientIP                                                     string // operator workstation (VPN), last login source

	AccountID string
	// Buckets are backups, CI artifacts and the archive bucket, in that order.
	Buckets []string

	DeployUser, AppUser, IAMUser string
	DBPassword                   string
	// AccessKeyID/SecretAccessKey are a fake pair accepted nowhere (the decoy's
	// own key id for aws_credentials decoys; their secret is never on the sensor).
	AccessKeyID, SecretAccessKey string

	Customers []Customer
	Banner    string // SSH server version string
	Kernel    string // uname release, e.g. "6.8.0-45-generic"
	LastLogin time.Time

	seed string
	key  string
}

// FQDN qualifies a short hostname with the internal domain.
func (p Profile) FQDN(host string) string { return host + "." + p.InternalDomain }

// Key identifies the rendered values (cache key for rendered trees).
func (p Profile) Key() string { return p.key }

// Token is a deterministic string of n characters from alphabet, for bait
// values local to one surface (ARN suffixes, version ids, extra passwords).
func (p Profile) Token(label string, n int, alphabet string) string {
	return chars(p.seed, label, n, alphabet)
}

// Num is a deterministic integer in [0, m) for bait values local to one surface.
func (p Profile) Num(label string, m int) int { return num(p.seed, label, m) }

// Date is a deterministic timestamp in 2023-2024 for bait creation dates.
func (p Profile) Date(label string) time.Time {
	base := time.Date(2023, 1, 9, 8, 0, 0, 0, time.UTC)
	return base.Add(time.Duration(num(p.seed, "date|"+label, 700*24*3600)) * time.Second)
}

// Alphabets for Profile.Token.
const (
	// B32 is the uppercase base32 alphabet of AWS key and user ids.
	B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	// PasswordChars is alphanumeric plus a few shell-safe symbols, for fake passwords.
	PasswordChars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789#%@!"
	// Hex is lowercase hex, for ids.
	Hex = "0123456789abcdef"

	b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

var (
	labelRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	userRe    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	domainRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	bucketRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	networkRe = regexp.MustCompile(`^[0-9./]{4,18}$`)
	personRe  = regexp.MustCompile(`^[\p{L}][\p{L} .'-]{1,60}$`)
)

// For derives the profile of a decoy. d may be nil (anonymous surfaces).
func For(d *contract.SensorDecoyConfig) Profile {
	seed := ""
	if d != nil {
		seed = d.BaitSeed
		if seed == "" { // control plane older than bait_seed: still per decoy
			seed = "canary|" + d.CanaryID
		}
	}
	p := Profile{seed: seed}
	set := func(key string, re *regexp.Regexp) string {
		v := strings.ToLower(strings.TrimSpace(registry.SettingString(d, key, "")))
		if re.MatchString(v) {
			return v
		}
		return ""
	}

	p.Domain = or(set("bait_domain", domainRe), strings.ToLower(config.Domain()))
	p.InternalDomain = or(set("bait_internal_domain", domainRe), strings.ToLower(config.InternalDomain()))
	p.Org = or(set("bait_org", labelRe), orgOf(p.InternalDomain, p.Domain))
	br := strings.HasSuffix(p.Domain, ".br")
	pools := enPools
	if br {
		pools = brPools
	}

	p.Region = pick(seed, "region", pools.regions)
	p.Service = pick(seed, "service", pools.services)
	p.DBName = strings.ReplaceAll(p.Service, "-", "_")

	if d != nil && d.Type == contract.DecoyTypeSSHService {
		p.Bastion = shortHost(registry.SettingString(d, "hostname", ""))
		if p.Bastion == "" && d.Hostname != nil {
			p.Bastion = shortHost(*d.Hostname)
		}
	}
	if p.Bastion == "" {
		p.Bastion = fmt.Sprintf(pick(seed, "bastion", bastionFmts), 1+num(seed, "bastion-n", 9))
	}
	pair := num(seed, "db", len(dbPairs))
	p.DBPrimary, p.DBReplica = dbPairs[pair][0], dbPairs[pair][1]
	p.Vault = pick(seed, "vault", vaultHosts)
	p.CI = pick(seed, "ci", ciHosts)
	p.Backup = pick(seed, "backup", backupHosts)

	p.Net = netPrefix(set("bait_network", networkRe))
	if p.Net == "" {
		if num(seed, "net-kind", 4) == 3 {
			p.Net = "172." + strconv.Itoa(16+num(seed, "net", 16))
		} else {
			p.Net = "10." + strconv.Itoa(1+num(seed, "net", 254))
		}
	}
	// Hosts sharing a subnet get distinct addresses: the second is above the first.
	ip := func(subnet, host int) string { return fmt.Sprintf("%s.%d.%d", p.Net, subnet, host) }
	host := func(label string) int { return 10 + num(seed, "ip|"+label, 200) }
	app, data, ops := num(seed, "subnet-app", 8), 8+num(seed, "subnet-data", 8), 16+num(seed, "subnet-ops", 8)
	db, sec := host("db"), host("ops")
	p.BastionIP = ip(app, host("bastion"))
	p.DBPrimaryIP, p.DBReplicaIP = ip(data, db), ip(data, db+1+num(seed, "ip|db-replica", 40))
	p.VaultIP, p.CIIP = ip(ops, sec), ip(ops, sec+1+num(seed, "ip|ci", 40))
	p.BackupIP = ip(24+num(seed, "subnet-backup", 8), host("backup"))
	p.ClientIP = fmt.Sprintf("10.%d.%d.%d", 200+num(seed, "vpn", 50), num(seed, "vpn-sub", 16), 20+num(seed, "vpn-host", 200))

	p.AccountID = set("account_id", accountRe)
	if p.AccountID == "" {
		b := sum(seed, "account", 0)
		p.AccountID = strconv.FormatUint(100000000000+binary.BigEndian.Uint64(b[:8])%900000000000, 10)
	}

	p.Buckets = listSetting(d, "bait_buckets", bucketRe)
	if len(p.Buckets) == 0 {
		style := num(seed, "bucket-style", 3)
		suffix := ""
		switch style {
		case 1:
			suffix = "-" + p.AccountID[8:]
		case 2:
			suffix = "-" + p.Region
		}
		for _, pool := range [][]string{backupBuckets, artifactBuckets, pools.archiveBuckets} {
			p.Buckets = append(p.Buckets, p.Org+"-"+pick(seed, "bucket|"+pool[0], pool)+suffix)
		}
	}

	p.DeployUser = or(set("username", userRe), firstCredUser(d), pick(seed, "deploy-user", deployUsers))
	if p.DeployUser == "root" {
		p.DeployUser = pick(seed, "deploy-user", deployUsers)
	}
	p.AppUser = or(set("bait_db_user", userRe), strings.ReplaceAll(pick(seed, "app-user", appUsers), "%s", p.DBName))
	p.IAMUser = or(set("iam_username", userRe), strings.ReplaceAll(pick(seed, "iam-user", iamUsers), "%s", p.Org))
	p.DBPassword = chars(seed, "db-password", 16, PasswordChars)

	if d != nil && d.Type == contract.DecoyTypeAWSCredentials && len(d.AWSAccessKeyIDs) > 0 {
		p.AccessKeyID = d.AWSAccessKeyIDs[0] // the decoy's own key, already accepted
	} else {
		p.AccessKeyID = "AKIA" + chars(seed, "akid", 16, B32)
	}
	p.SecretAccessKey = chars(seed, "aws-secret", 40, b64)

	names := listSetting(d, "bait_customers", personRe)
	if len(names) == 0 {
		for i := 0; len(names) < 3; i++ {
			n := pick(seed, fmt.Sprintf("first|%d", i), pools.first) + " " + pick(seed, fmt.Sprintf("last|%d", i), pools.last)
			if !contains(names, n) {
				names = append(names, n)
			}
		}
	}
	for _, n := range names {
		p.Customers = append(p.Customers, Customer{Name: n, Email: emailLocal(n) + "@" + p.Domain})
	}

	p.Banner = pick(seed, "banner", banners)
	if b := registry.SettingString(d, "banner", ""); strings.HasPrefix(b, "SSH-2.0-") && len(b) <= 200 && !strings.ContainsAny(b, "\r\n") {
		p.Banner = b
	}
	p.Kernel = pick(seed, "kernel", kernels)
	p.LastLogin = time.Date(2024, 11, 1, 7, 0, 0, 0, time.UTC).Add(time.Duration(num(seed, "last-login", 40*24*3600)) * time.Second)

	digest := sha256.Sum256([]byte(fmt.Sprintf("%v", p)))
	p.key = hex.EncodeToString(digest[:12])
	return p
}

// Vars are the `{{NAME}}` placeholders of the SSH fsroot templates.
func (p Profile) Vars() map[string]string {
	return map[string]string{
		"ORG": p.Org, "DOMAIN": p.Domain, "INTERNAL_DOMAIN": p.InternalDomain, "REGION": p.Region,
		"SERVICE": p.Service, "DB_NAME": p.DBName,
		"HOSTNAME": p.Bastion, "BASTION_IP": p.BastionIP,
		"DB_PRIMARY": p.DBPrimary, "DB_PRIMARY_IP": p.DBPrimaryIP,
		"DB_REPLICA": p.DBReplica, "DB_REPLICA_IP": p.DBReplicaIP,
		"VAULT": p.Vault, "VAULT_IP": p.VaultIP, "CI": p.CI, "CI_IP": p.CIIP,
		"BACKUP_HOST": p.Backup, "BACKUP_IP": p.BackupIP, "CLIENT_IP": p.ClientIP,
		"ACCOUNT_ID":     p.AccountID,
		"BUCKET_BACKUPS": p.Buckets[0], "BUCKET_ARTIFACTS": bucketAt(p.Buckets, 1), "BUCKET_ARCHIVE": bucketAt(p.Buckets, 2),
		"DEPLOY_USER": p.DeployUser, "APP_USER": p.AppUser, "IAM_USER": p.IAMUser,
		"AWS_ACCESS_KEY_ID": p.AccessKeyID, "AWS_SECRET_ACCESS_KEY": p.SecretAccessKey,
		"LOGIN_DAY": p.LastLogin.Format("Jan _2"), "LOGIN_TIME": p.LastLogin.Format("15:04:05"),
		"LOGIN_TIME_2": p.LastLogin.Add(29*time.Minute + 54*time.Second).Format("15:04:05"),
	}
}

func bucketAt(b []string, i int) string {
	if i < len(b) {
		return b[i]
	}
	return b[len(b)-1]
}

func sum(seed, label string, block int) [32]byte {
	return sha256.Sum256([]byte("bait|" + seed + "|" + label + "|" + strconv.Itoa(block)))
}

func num(seed, label string, m int) int {
	b := sum(seed, label, 0)
	return int(binary.BigEndian.Uint64(b[:8]) % uint64(m)) // #nosec G115 -- m > 0 is a pool size; the result is < m
}

func pick(seed, label string, pool []string) string { return pool[num(seed, label, len(pool))] }

func chars(seed, label string, n int, alphabet string) string {
	out := make([]byte, 0, n)
	for block := 0; len(out) < n; block++ {
		for _, c := range sum(seed, label, block) {
			if len(out) == n {
				break
			}
			out = append(out, alphabet[int(c)%len(alphabet)])
		}
	}
	return string(out)
}

func or(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// shortHost is the first DNS label of a hostname setting ("" when not a label).
func shortHost(h string) string {
	h, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(h)), ".")
	if labelRe.MatchString(h) {
		return h
	}
	return ""
}

// orgOf is the short org name: the first label of the internal domain, else of the public one.
func orgOf(internal, public string) string {
	for _, dom := range []string{internal, public} {
		if l := shortHost(dom); l != "" {
			return l
		}
	}
	return "corp"
}

func firstCredUser(d *contract.SensorDecoyConfig) string {
	if d == nil || len(d.Credentials) == 0 {
		return ""
	}
	if u := strings.ToLower(d.Credentials[0].Username); userRe.MatchString(u) {
		return u
	}
	return ""
}

// netPrefix accepts "10.20", "10.20.0.0/16" or "10.20.0.0" and returns the RFC 1918
// /16 prefix ("10.20"), or "" when the value is not a private IPv4 network.
func netPrefix(v string) string {
	if v == "" {
		return ""
	}
	v, _, _ = strings.Cut(v, "/")
	parts := strings.Split(v, ".")
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	ip := net.ParseIP(strings.Join(parts[:4], "."))
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() {
		return ""
	}
	return parts[0] + "." + parts[1]
}

func listSetting(d *contract.SensorDecoyConfig, key string, re *regexp.Regexp) []string {
	if d == nil {
		return nil
	}
	raw, _ := d.Settings[key].([]any)
	var out []string
	for _, v := range raw {
		if s, ok := v.(string); ok && re.MatchString(strings.TrimSpace(s)) && len(out) < 8 {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

var deaccent = strings.NewReplacer("á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a", "é", "e", "ê", "e", "è", "e",
	"í", "i", "ì", "i", "ó", "o", "ô", "o", "õ", "o", "ö", "o", "ú", "u", "ü", "u", "ç", "c", "ñ", "n")

// emailLocal turns "João Silva" into "joao.silva" (ASCII letters only).
func emailLocal(name string) string {
	var parts []string
	for _, w := range strings.Fields(deaccent.Replace(strings.ToLower(name))) {
		var b strings.Builder
		for _, r := range w {
			if r >= 'a' && r <= 'z' {
				b.WriteRune(r)
			}
		}
		if b.Len() > 0 {
			parts = append(parts, b.String())
		}
	}
	if len(parts) == 0 {
		return "customer"
	}
	return strings.Join(parts, ".")
}
