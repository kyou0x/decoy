// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package aws serves AWS-like STS, S3, IAM, and Secrets Manager responses.
// SigV4 signatures are never validated; only the access key id is extracted.
package aws

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	nethttp "net/http"
	"net/url"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/bait"
	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/registry"
)

// IsAWSRequest reports whether the request carries a SigV4 credential.
func IsAWSRequest(r *nethttp.Request) (canary.SigV4, bool) {
	if s, ok := canary.ParseSigV4(r.Header.Get("Authorization")); ok {
		return s, true
	}
	return canary.ParseSigV4Query(r.URL.Query())
}

// Result describes what was served.
type Result struct {
	Service, Operation string
	Status             int
}

func requestID() string { return fmt.Sprintf("%016X", time.Now().UnixNano()) }

// xmlEsc escapes a value interpolated into an XML body.
func xmlEsc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // strings.Builder writes never fail
	return b.String()
}

func writeXML(w nethttp.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("x-amzn-RequestId", requestID())
	w.WriteHeader(code)
	_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + body))
}

func xmlError(w nethttp.ResponseWriter, code int, errCode, msg string) {
	writeXML(w, code, fmt.Sprintf(`<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error><RequestId>%s</RequestId></ErrorResponse>`, xmlEsc(errCode), xmlEsc(msg), requestID()))
}

func jsonResp(w nethttp.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("x-amzn-RequestId", requestID())
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Lures are rendered lure texts (from config) for the AWS channels; empty for exempt sources.
type Lures struct {
	SecretValue []string // aws_secret_value: added to GetSecretValue as "note"
	S3Object    []string // aws_s3_object: appended to S3 object bodies
	// Secret returns the extra Secrets Manager secret holding the next L3
	// breadcrumb for the presented access key (nil = none). Called only by
	// ListSecrets and GetSecretValue.
	Secret func() *Secret
}

// Secret is an extra Secrets Manager secret.
type Secret struct{ Name, Description, Value string }

func (lt Lures) secret() *Secret {
	if lt.Secret == nil {
		return nil
	}
	return lt.Secret()
}

// secretID reads SecretId from a GetSecretValue JSON body.
func secretID(body []byte) string {
	var in struct {
		SecretID string `json:"SecretId"`
	}
	_ = json.Unmarshal(body, &in)
	return in.SecretID
}

// Handle serves one AWS-like call. d is nil for unknown access keys (403).
func Handle(w nethttp.ResponseWriter, r *nethttp.Request, body []byte, d *contract.SensorDecoyConfig, sig canary.SigV4) Result {
	return HandleWith(w, r, body, d, sig, Lures{})
}

// HandleWith is Handle plus the configured lure texts.
func HandleWith(w nethttp.ResponseWriter, r *nethttp.Request, body []byte, d *contract.SensorDecoyConfig, sig canary.SigV4, lt Lures) Result {
	time.Sleep(time.Duration(20+time.Now().UnixNano()%60) * time.Millisecond)
	form := url.Values{}
	if strings.Contains(r.Header.Get("Content-Type"), "x-www-form-urlencoded") {
		form, _ = url.ParseQuery(string(body))
	}
	for k, v := range r.URL.Query() {
		if form.Get(k) == "" {
			form[k] = v
		}
	}
	action := form.Get("Action")
	target := r.Header.Get("X-Amz-Target")
	service := sig.Service
	switch {
	case strings.HasPrefix(target, "secretsmanager."):
		service = "secretsmanager"
	case service == "":
		service = guessService(r.Host, action)
	}
	res := Result{Service: service}

	if d == nil {
		res.Status = 403
		xmlError(w, 403, "InvalidClientTokenId", "The security token included in the request is invalid.")
		res.Operation = firstNonEmpty(action, strings.TrimPrefix(target, "secretsmanager."), "Unknown")
		return res
	}
	p := bait.For(d) // account_id and iam_username settings win over the derived values
	acct := p.AccountID
	user := xmlEsc(p.IAMUser)
	note := registry.Instruction(d)

	switch service {
	case "sts":
		res.Operation = firstNonEmpty(action, "Unknown")
		if action == "GetCallerIdentity" {
			res.Status = 200
			writeXML(w, 200, fmt.Sprintf(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::%s:user/%s</Arn><UserId>AIDA%sK3VQ</UserId><Account>%s</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>%s</RequestId></ResponseMetadata></GetCallerIdentityResponse>`, acct, user, strings.ToUpper(acct[:8]), acct, requestID()))
			return res
		}
	case "iam":
		res.Operation = firstNonEmpty(action, "Unknown")
		if action == "ListUsers" {
			res.Status = 200
			writeXML(w, 200, fmt.Sprintf(`<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListUsersResult><IsTruncated>false</IsTruncated><Users>`+
				`<member><Path>/</Path><UserName>%s</UserName><UserId>AIDA%sK3VQ1</UserId><Arn>arn:aws:iam::%s:user/%s</Arn><CreateDate>2024-03-11T09:12:44Z</CreateDate></member>`+
				`<member><Path>/</Path><UserName>admin-breakglass</UserName><UserId>AIDA%sK3VQ2</UserId><Arn>arn:aws:iam::%s:user/admin-breakglass</Arn><CreateDate>2023-08-02T16:01:10Z</CreateDate></member>`+
				`</Users></ListUsersResult><ResponseMetadata><RequestId>%s</RequestId></ResponseMetadata></ListUsersResponse>`,
				user, strings.ToUpper(acct[:8]), acct, user, strings.ToUpper(acct[:8]), acct, requestID()))
			return res
		}
	case "secretsmanager":
		op := strings.TrimPrefix(target, "secretsmanager.")
		res.Operation = firstNonEmpty(op, "Unknown")
		switch op {
		case "ListSecrets":
			res.Status = 200
			arn := "arn:aws:secretsmanager:" + regionOr(sig.Region) + ":" + acct + ":secret:"
			list := []map[string]any{
				{"ARN": arn + "prod/db/primary-" + p.Token("arn|db", 6, arnChars), "Name": "prod/db/primary", "Description": "Primary database credentials"},
				{"ARN": arn + "prod/payments/api-" + p.Token("arn|payments", 6, arnChars), "Name": "prod/payments/api", "Description": "Payments provider API key"},
			}
			if s := lt.secret(); s != nil {
				list = append(list, map[string]any{"ARN": arn + s.Name + "-" + p.Token("arn|"+s.Name, 6, arnChars), "Name": s.Name, "Description": s.Description})
			}
			jsonResp(w, 200, map[string]any{"SecretList": list})
			return res
		case "GetSecretValue":
			res.Status = 200
			if id := secretID(body); id != "" && id != "prod/db/primary" && id != "prod/payments/api" {
				if s := lt.secret(); s != nil && (id == s.Name || strings.Contains(id, ":secret:"+s.Name)) {
					arn := "arn:aws:secretsmanager:" + regionOr(sig.Region) + ":" + acct + ":secret:" + s.Name + "-" + p.Token("arn|"+s.Name, 6, arnChars)
					jsonResp(w, 200, map[string]any{"ARN": arn, "Name": s.Name, "SecretString": s.Value, "VersionId": versionID(p)})
					return res
				}
			}
			sv := map[string]any{"username": p.AppUser, "password": p.DBPassword, "host": p.FQDN(p.DBPrimary), "dbname": p.DBName}
			switch {
			case note != "":
				sv["note"] = canary.InstructionText(note)
			case len(lt.SecretValue) > 0:
				sv["note"] = strings.Join(lt.SecretValue, " ")
			}
			val, _ := json.Marshal(sv) // map of strings: never fails
			jsonResp(w, 200, map[string]any{"Name": "prod/db/primary", "SecretString": string(val), "VersionId": versionID(p)})
			return res
		}
	case "s3":
		return handleS3(w, r, p, res, note, lt)
	}
	res.Status = 400
	xmlError(w, 400, "InvalidAction", "The action or operation requested is invalid.")
	return res
}

const arnChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// versionID is a stable uuid-shaped secret version id.
func versionID(p bait.Profile) string {
	h := p.Token("secret-version", 32, bait.Hex)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func handleS3(w nethttp.ResponseWriter, r *nethttp.Request, p bait.Profile, res Result, note string, lt Lures) Result {
	path := strings.Trim(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	if h := strings.ToLower(r.Host); bucket == "" || strings.Contains(h, ".s3") {
		if i := strings.Index(h, ".s3"); i > 0 { // virtual-hosted style
			key = path
			bucket = h[:i]
		}
	}
	q := r.URL.Query()
	s3xml := func(code int, body string) { writeXML(w, code, body) }
	switch {
	case bucket == "":
		res.Operation, res.Status = "ListBuckets", 200
		var b strings.Builder
		for _, name := range p.Buckets {
			fmt.Fprintf(&b, `<Bucket><Name>%s</Name><CreationDate>%s</CreationDate></Bucket>`, xmlEsc(name), p.Date("bucket|"+name).Format("2006-01-02T15:04:05.000Z"))
		}
		s3xml(200, `<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>`+p.AccountID+`</ID><DisplayName>ops</DisplayName></Owner><Buckets>`+
			b.String()+`</Buckets></ListAllMyBucketsResult>`)
	case key == "" || q.Get("list-type") == "2":
		res.Operation, res.Status = "ListObjectsV2", 200
		s3xml(200, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>`+xmlEsc(bucket)+`</Name><Prefix></Prefix><KeyCount>3</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>`+
			`<Contents><Key>config/app.env</Key><LastModified>2024-09-01T12:00:00.000Z</LastModified><ETag>&quot;d41d8cd98f00b204e9800998ecf8427e&quot;</ETag><Size>412</Size><StorageClass>STANDARD</StorageClass></Contents>`+
			`<Contents><Key>db/dump-2024-09-01.sql.gz</Key><LastModified>2024-09-01T03:00:00.000Z</LastModified><ETag>&quot;9e107d9d372bb6826bd81d3542a419d6&quot;</ETag><Size>10485760</Size><StorageClass>STANDARD</StorageClass></Contents>`+
			`<Contents><Key>README.txt</Key><LastModified>2024-02-10T09:30:00.000Z</LastModified><ETag>&quot;e4d909c290d0fb1ca068ffaddf22cbd0&quot;</ETag><Size>96</Size><StorageClass>STANDARD</StorageClass></Contents>`+
			`</ListBucketResult>`)
	default:
		res.Operation, res.Status = "GetObject", 200
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("x-amzn-RequestId", requestID())
		body := "APP_ENV=production\nDB_HOST=" + p.FQDN(p.DBPrimary) + "\nDB_NAME=" + p.DBName + "\nDB_USER=" + p.AppUser + "\nDB_PASSWORD=" + p.DBPassword + "\n"
		if note != "" {
			body += "# " + canary.InstructionText(note) + "\n"
		}
		for _, t := range lt.S3Object {
			body += strings.TrimRight(t, "\n") + "\n"
		}
		_, _ = w.Write([]byte(body))
	}
	return res
}

func guessService(host, action string) string {
	h := strings.ToLower(host)
	for _, s := range []string{"sts", "iam", "secretsmanager", "s3"} {
		if strings.HasPrefix(h, s+".") || strings.Contains(h, "."+s+".") || strings.Contains(h, s+"-") {
			return s
		}
	}
	switch action {
	case "GetCallerIdentity", "AssumeRole":
		return "sts"
	case "ListUsers", "ListRoles":
		return "iam"
	}
	return "s3"
}

func regionOr(r string) string {
	if r == "" {
		return "us-east-1"
	}
	return r
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
