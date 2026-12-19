// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package ssh

import (
	"fmt"
	"net"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/bait"
	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/lure"
)

// pendingNote is the lure/tarpit info of the last command, consumed by its event.
type pendingNote struct {
	Lure   *contract.LureHit
	Tarpit *contract.TarpitStats
}

// tarpitCtx wires the shell's `find /srv/archive` to the shared limiter.
type tarpitCtx struct {
	lim     *lure.Limiter
	d       *contract.SensorDecoyConfig
	srcIP   string
	maxConc int
	vars    lure.Vars
}

const findChunkMax = 256 << 10 // bytes of find output per command

func (t *tarpitCtx) find(s *shell, args []string) (string, bool) {
	target := s.cwd
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			target = s.clean(a)
			break
		}
	}
	rel, ok := lure.CleanRel(strings.TrimPrefix(target, archiveRoot))
	if !ok || (target != archiveRoot && !strings.HasPrefix(target, archiveRoot+"/")) {
		return "", false
	}
	if lure.IsFile(rel) {
		return target + "\n", true
	}
	start := time.Now()
	key := lure.SessionKey(t.d.CanaryID, t.srcIP)
	g, admitted := t.lim.Admit(key, t.d.Tarpit, t.maxConc)
	if !admitted {
		return "", true
	}
	budget := min(g.Remaining, findChunkMax)
	out, depth := lure.FindLines(t.d.Tarpit.Seed, archiveRoot, rel, budget)
	vars := t.vars
	vars.NextPage = archiveRoot
	for _, tx := range lure.Texts(t.d, contract.LureChannelSSHTarpitFind, vars) {
		out += tx + "\n"
	}
	t.lim.Record(key, int64(len(out)), depth)
	hit := lure.SynthHit(t.d, contract.LureLayerL4, contract.LureChannelSSHTarpitFind)
	if l, ok := lure.First(t.d, contract.LureChannelSSHTarpitFind); ok {
		hit = lure.HitFor(l)
	}
	s.pending = &pendingNote{Lure: hit, Tarpit: &contract.TarpitStats{Depth: depth, Bytes: int64(len(out)), ElapsedMS: time.Since(start).Milliseconds()}}
	return out, true
}

// shell is a canned-output command interpreter. It never executes anything on
// the host: every command maps to static text or the embedded filesystem.
type shell struct {
	user, host string
	cwd        string
	fs         vfs
	p          bait.Profile
	exit       bool

	tp      *tarpitCtx // nil when the L4 find tarpit is off for this session
	pending *pendingNote
	served  []string // lure ids shown since the last event (motd, lure files read)
}

func newShell(user string, p bait.Profile, v vfs) *shell {
	if user == "" {
		user = p.DeployUser
	}
	s := &shell{user: user, host: p.Bastion, fs: v, p: p}
	s.cwd = s.home()
	return s
}

// home is /root for root, else the deploy user's home (any other login shares it).
func (s *shell) home() string {
	if s.user == "root" {
		return "/root"
	}
	return s.fs.home
}

func (s *shell) clean(p string) string { return clean(s.fs.home, s.cwd, p) }

func (s *shell) prompt() string {
	p := s.cwd
	if p == s.home() {
		p = "~"
	}
	sym := "$"
	if s.user == "root" {
		sym = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.user, s.host, p, sym)
}

// Run interprets one input line (`;`, `&&`, `||` separated; pipes keep only
// the left command) and returns the output with \n line endings.
func (s *shell) Run(line string) string {
	var out strings.Builder
	for _, seg := range splitCommands(line) {
		out.WriteString(s.runOne(strings.TrimSpace(seg)))
		if s.exit {
			break
		}
	}
	return out.String()
}

func splitCommands(line string) []string {
	r := strings.NewReplacer("&&", ";", "||", ";")
	return strings.Split(r.Replace(line), ";")
}

func (s *shell) runOne(cmd string) string {
	if i := strings.Index(cmd, "|"); i >= 0 {
		cmd = strings.TrimSpace(cmd[:i])
	}
	if i := strings.Index(cmd, ">"); i >= 0 {
		cmd = strings.TrimSpace(cmd[:i])
	}
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return ""
	}
	args := f[1:]
	switch f[0] {
	case "exit", "logout":
		s.exit = true
		return "logout\n"
	case "whoami":
		return s.user + "\n"
	case "id":
		if s.user == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\n"
		}
		u := s.p.DeployUser
		return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),27(sudo),999(docker)\n", u, u, u)
	case "uname":
		if len(args) > 0 && strings.HasPrefix(args[0], "-a") {
			build := strings.TrimSuffix(strings.TrimPrefix(s.p.Kernel, "6.8.0-"), "-generic")
			return "Linux " + s.host + " " + s.p.Kernel + " #" + build + "-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux\n"
		}
		if len(args) > 0 && args[0] == "-r" {
			return s.p.Kernel + "\n"
		}
		return "Linux\n"
	case "hostname":
		return s.host + "\n"
	case "pwd":
		return s.cwd + "\n"
	case "cd":
		target := s.home()
		if len(args) > 0 {
			target = s.clean(args[0])
		}
		if !s.fs.isDir(target) {
			return fmt.Sprintf("bash: cd: %s: No such file or directory\n", strings.Join(args, " "))
		}
		s.cwd = target
		return ""
	case "ls", "ll", "dir":
		return s.ls(args)
	case "cat", "head", "tail", "less", "more":
		return s.cat(f[0], args)
	case "env", "printenv":
		return fmt.Sprintf("SHELL=/bin/bash\nPWD=%s\nLOGNAME=%s\nHOME=%s\nUSER=%s\nLANG=en_US.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nAWS_DEFAULT_REGION=%s\nKUBECONFIG=%s/.kube/config\n", s.cwd, s.user, s.home(), s.user, s.p.Region, s.home())
	case "ps":
		return "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot           1  0.0  0.1 168936 11892 ?        Ss   Nov20   0:09 /sbin/init\nroot         642  0.0  0.1  15420  7216 ?        Ss   Nov20   0:00 sshd: /usr/sbin/sshd -D\npostgres     911  0.0  0.4 215124 30112 ?        Ss   Nov20   0:21 /usr/lib/postgresql/16/bin/postgres\n" + s.user + "        2210  0.0  0.1  10072  5112 pts/0    Ss   08:12   0:00 -bash\n"
	case "netstat", "ss":
		return fmt.Sprintf("Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\ntcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*\ntcp   LISTEN 0      244        127.0.0.1:5432       0.0.0.0:*\ntcp   ESTAB  0      0      %s:22   %s:51122\n", s.p.BastionIP, s.p.ClientIP)
	case "ifconfig", "ip":
		return ifconfig(s.p.BastionIP)
	case "w", "who":
		return fmt.Sprintf("%s pts/0        %s       %s\n", s.user, s.p.ClientIP, s.p.LastLogin.Format("15:04"))
	case "uptime":
		return " 08:45:12 up 4 days, 22:31,  1 user,  load average: 0.12, 0.09, 0.08\n"
	case "history":
		b, _ := s.fs.read(s.fs.home + "/.bash_history")
		var o strings.Builder
		for i, l := range strings.Split(strings.TrimSpace(b), "\n") {
			fmt.Fprintf(&o, "%5d  %s\n", i+1, l)
		}
		return o.String()
	case "echo":
		return strings.Join(args, " ") + "\n"
	case "sudo":
		if len(args) > 0 && args[0] == "-l" {
			return "User " + s.user + " may run the following commands on " + s.host + ":\n    (ALL : ALL) NOPASSWD: ALL\n"
		}
		if len(args) > 0 {
			return s.runOne(strings.Join(args, " "))
		}
		return "usage: sudo -h | -K | -k | -V\n"
	case "docker":
		if len(args) > 0 && args[0] == "ps" {
			return "CONTAINER ID   IMAGE              COMMAND                  STATUS         NAMES\n3f1c2a9d8b7e   app:2.3.1          \"/app/server\"            Up 4 days      app\n9a8b7c6d5e4f   postgres:16        \"docker-entrypoint.s…\"   Up 4 days      db\n"
		}
		return "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n"
	case "kubectl":
		return kubectl(args)
	case "aws":
		return awsCLI(s.p, args)
	case "curl", "wget", "nc", "ncat", "ssh", "scp", "python", "python3", "perl", "bash", "sh":
		return fmt.Sprintf("%s: network and interpreter access is disabled for this account\n", f[0])
	case "find":
		if s.tp != nil {
			if out, ok := s.tp.find(s, args); ok {
				return out
			}
		}
		return ""
	case "grep", "locate":
		return ""
	case "chmod", "chown", "mkdir", "touch", "rm", "mv", "cp", "export", "unset", "clear", "set":
		return ""
	}
	return fmt.Sprintf("bash: %s: command not found\n", f[0])
}

func (s *shell) ls(args []string) string {
	all, long := false, false
	target := s.cwd
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			all = all || strings.Contains(a, "a")
			long = long || strings.Contains(a, "l")
		} else {
			target = s.clean(a)
		}
	}
	if !s.fs.isDir(target) {
		if _, ok := s.fs.read(target); ok {
			return path.Base(target) + "\n"
		}
		return fmt.Sprintf("ls: cannot access '%s': No such file or directory\n", target)
	}
	names, _ := s.fs.list(target, all)
	var o strings.Builder
	for _, n := range names {
		if long {
			perm := "-rw-r--r--"
			if strings.HasSuffix(n, "/") {
				perm = "drwxr-xr-x"
			}
			fmt.Fprintf(&o, "%s 1 %s %s 4096 Nov 24 08:12 %s\n", perm, s.user, s.user, strings.TrimSuffix(n, "/"))
		} else {
			o.WriteString(strings.TrimSuffix(n, "/") + "  ")
		}
	}
	if !long && len(names) > 0 {
		o.WriteString("\n")
	}
	return o.String()
}

func (s *shell) cat(cmd string, args []string) string {
	var o strings.Builder
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		p := s.clean(a)
		if s.fs.isDir(p) {
			fmt.Fprintf(&o, "%s: %s: Is a directory\n", cmd, a)
			continue
		}
		b, ok := s.fs.read(p)
		if !ok {
			fmt.Fprintf(&o, "%s: %s: No such file or directory\n", cmd, a)
			continue
		}
		s.serve(s.fs.overlayIDs[p]...)
		o.WriteString(b)
	}
	return o.String()
}

// serve records lure ids shown to the client (bounded, deduplicated).
func (s *shell) serve(ids ...string) {
	for _, id := range ids {
		if len(s.served) < contract.LuresServedMax && !slices.Contains(s.served, id) {
			s.served = append(s.served, id)
		}
	}
}

func kubectl(args []string) string {
	if len(args) == 0 {
		return "kubectl controls the Kubernetes cluster manager.\n"
	}
	switch {
	case args[0] == "auth" && len(args) > 1 && args[1] == "can-i":
		return "yes\n"
	case args[0] == "get" && len(args) > 1:
		switch args[1] {
		case "pods", "po":
			return "NAME                       READY   STATUS    RESTARTS   AGE\napp-7d9f8c6b5-x2k4p        1/1     Running   0          4d\nworker-5c7b9d8f4-m9q2z     1/1     Running   2          4d\n"
		case "secrets", "secret":
			return "NAME              TYPE     DATA   AGE\napi-credentials   Opaque   2      30d\ndb-credentials    Opaque   3      30d\n"
		case "ns", "namespaces":
			return "NAME          STATUS   AGE\ndefault       Active   90d\nproduction    Active   90d\nkube-system   Active   90d\n"
		case "nodes":
			return "NAME      STATUS   ROLES           AGE   VERSION\nnode-1    Ready    control-plane   90d   v1.29.4\n"
		}
	}
	return "error: the server doesn't have a resource type \"" + strings.Join(args[1:], " ") + "\"\n"
}

// ifconfig prints eth0 with the bastion's private address (a /24).
func ifconfig(ip string) string {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return ""
	}
	return fmt.Sprintf("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet %s  netmask 255.255.255.0  broadcast %d.%d.%d.255\n        ether 02:42:%02x:%02x:%02x:%02x  txqueuelen 0  (Ethernet)\n",
		ip, v4[0], v4[1], v4[2], v4[0], v4[1], v4[2], v4[3])
}

func awsCLI(p bait.Profile, args []string) string {
	if len(args) >= 2 && args[0] == "sts" && args[1] == "get-caller-identity" {
		return fmt.Sprintf("{\n    \"UserId\": \"AIDA%s\",\n    \"Account\": \"%s\",\n    \"Arn\": \"arn:aws:iam::%s:user/%s\"\n}\n",
			p.Token("iam-user-id", 17, bait.B32), p.AccountID, p.AccountID, p.IAMUser)
	}
	if len(args) >= 2 && args[0] == "s3" && args[1] == "ls" {
		var o strings.Builder
		for _, b := range p.Buckets {
			fmt.Fprintf(&o, "%s %s\n", p.Date("bucket|"+b).Format("2006-01-02 15:04:05"), b)
		}
		return o.String()
	}
	return "\nAn error occurred (AccessDenied) when calling the operation: User is not authorized to perform this action\n"
}

func canaryText(token string) string { return canary.InstructionText(token) }
