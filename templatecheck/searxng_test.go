package templatecheck_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// The searxng variant's firewall: the output policy drops, and the only ways out are the metadata
// server (root's HTTP, NTP), DHCP, and the egress filter's user (DNS to the metadata server, TCP
// 443 to public addresses). Nothing else in the VM gets a rule.
func TestSearxngFirewall(t *testing.T) {
	conf := read(t, "searxng", "nftables.conf")
	if !strings.HasPrefix(conf, "#!/usr/sbin/nft -f\n") || !strings.Contains(conf, "\nflush ruleset\n") {
		t.Error("nftables.conf does not start from an empty ruleset")
	}
	chain := func(name string) []string {
		m := regexp.MustCompile(`(?s)\n\tchain ` + name + ` \{\n(.*?)\n\t\}`).FindStringSubmatch(conf)
		if m == nil {
			t.Fatalf("no %s chain", name)
		}
		var rules []string
		for _, line := range strings.Split(m[1], "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				rules = append(rules, line)
			}
		}
		return rules
	}
	want := map[string][]string{
		"input": {"type filter hook input priority filter; policy drop;", `iif "lo" accept`,
			"ct state established,related accept", "tcp dport 8080 accept", "udp sport 67 udp dport 68 accept"},
		"forward": {"type filter hook forward priority filter; policy drop;"},
		"output": {"type filter hook output priority filter; policy drop;", `oif "lo" accept`,
			"ct state established,related accept", "meta skuid 0 ip daddr $metadata tcp dport 80 accept",
			`meta skuid "systemd-timesync" ip daddr $metadata udp dport 123 accept`, "udp sport 68 udp dport 67 accept",
			`meta skuid "chutes-egress" ip daddr $metadata udp dport 53 accept`,
			`meta skuid "chutes-egress" ip daddr $metadata tcp dport 53 accept`,
			`meta skuid "chutes-egress" ip daddr != @nonpublic4 tcp dport 443 accept`},
	}
	for name, rules := range want {
		if got := chain(name); strings.Join(got, "\n") != strings.Join(rules, "\n") {
			t.Errorf("chain %s:\n%s\nwant:\n%s", name, strings.Join(got, "\n"), strings.Join(rules, "\n"))
		}
	}
	if !strings.Contains(conf, "define metadata = 169.254.169.254\n") {
		t.Error("$metadata is not the metadata server")
	}
	set := regexp.MustCompile(`(?s)set nonpublic4 \{.*?elements = \{([^}]*)\}`).FindStringSubmatch(conf)
	if set == nil {
		t.Fatal("no nonpublic4 set")
	}
	// The firewall's set is the egress filter's own list of addresses that are not public.
	nft := map[string]bool{}
	for _, p := range strings.FieldsFunc(set[1], func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		nft[p] = true
	}
	src := read(t, "searxng", "cmd", "egress-filter", "main.go")
	list := regexp.MustCompile(`(?s)for _, s := range \[\]string\{(.*?)\} \{`).FindStringSubmatch(src)
	if list == nil {
		t.Fatal("no blocked list in the egress filter")
	}
	filter := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([0-9./]+)"`).FindAllStringSubmatch(list[1], -1) {
		filter[m[1]] = true
	}
	if len(nft) != len(filter) || len(nft) < 15 {
		t.Errorf("nonpublic4 has %d ranges, the egress filter %d", len(nft), len(filter))
	}
	for p := range filter {
		if !nft[p] {
			t.Errorf("nonpublic4 lacks %s", p)
		}
	}
	if !strings.Contains(read(t, "searxng", "sysusers.conf"), "\nu chutes-egress - ") {
		t.Error("sysusers.conf does not make the chutes-egress user")
	}
}

// Every unit of the variant needs the firewall; the egress filter runs as the one user the firewall
// lets out, and nothing else does.
func TestSearxngUnits(t *testing.T) {
	for _, name := range []string{"egress-filter.service", "searxng.service", "search-adapter.service"} {
		unit := read(t, "searxng", "units", name)
		if !has(setting(unit, "Requires"), "nftables.service") || !has(setting(unit, "After"), "nftables.service") {
			t.Errorf("%s does not require and follow nftables.service", name)
		}
		for _, line := range []string{"NoNewPrivileges=yes\n", "LimitCORE=0\n", "CapabilityBoundingSet=\n", "PrivateDevices=yes\n",
			"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n", "MemoryMax="} {
			if !strings.Contains(unitSection(unit, "Service"), line) {
				t.Errorf("%s lacks %q", name, strings.TrimSpace(line))
			}
		}
		if name != "egress-filter.service" {
			for _, line := range []string{"IPAddressDeny=any\n", "IPAddressAllow=localhost\n", "RestrictNetworkInterfaces=lo\n"} {
				if !strings.Contains(unitSection(unit, "Service"), line) {
					t.Errorf("%s lacks %q (loopback only)", name, strings.TrimSpace(line))
				}
			}
		}
		user := setting(unit, "User")
		if name == "egress-filter.service" {
			if !has(user, "chutes-egress") {
				t.Error("the egress filter does not run as chutes-egress")
			}
		} else if len(user) != 0 || !has(setting(unit, "DynamicUser"), "yes") {
			t.Errorf("%s runs as a named user (only the egress filter may)", name)
		}
	}
	searx := read(t, "searxng", "units", "searxng.service")
	if !strings.Contains(unitSection(searx, "Service"), "StandardOutput=null\nStandardError=null\n") {
		t.Error("searxng.service keeps SearXNG's output (it logs failed engine URLs, with the query)")
	}
	if !has(setting(searx, "RootDirectory"), "/usr/lib/searxng/rootfs") || !has(setting(searx, "EnvironmentFile"), "/run/searxng/secret.env") ||
		!has(setting(searx, "Requires"), "searxng-secret.service") {
		t.Error("searxng.service does not run the pinned root with its per-boot secret")
	}
	filter := read(t, "searxng", "units", "egress-filter.service")
	if !strings.Contains(filter, "--listen 127.0.0.1:3128 --hosts /etc/chutes-egress/hosts --resolver 169.254.169.254:53\n") {
		t.Error("the egress filter's command line differs from the firewall's assumptions")
	}
}

// build.sh's searxng case installs what the units and the firewall expect, enables nftables, keeps
// the kernel modules its rules load, and has no key window.
func TestSearxngBuild(t *testing.T) {
	build := read(t, "build", "build.sh")
	m := regexp.MustCompile(`(?s)\nsearxng\)\n(.*?)\n    ;;\n`).FindStringSubmatch(build)
	if m == nil {
		t.Fatal("build.sh has no searxng case")
	}
	body := m[1]
	for _, s := range []string{
		`/src/searxng/gate-config.json "$EXTRA/etc/tdx-gate/config.json"`,
		`/src/searxng/egress-hosts "$EXTRA/etc/chutes-egress/hosts"`,
		`/src/searxng/nftables.conf "$EXTRA/etc/nftables.conf"`,
		`/src/searxng/sysusers.conf "$EXTRA/usr/lib/sysusers.d/chutes-egress.conf"`,
		`oci-rootfs.py extract --lock /src/searxng/rootfs.lock.json`,
		`/src/searxng/settings.yml "$R/etc/searxng/settings.yml"`,
		"nftables.service tdx-gate.service egress-filter.service searxng-secret.service searxng.service",
		"Packages=nftables",
	} {
		if !strings.Contains(body, s) {
			t.Errorf("build.sh's searxng case lacks %s", s)
		}
	}
	if strings.Contains(body, "chutes-key-fetch") || strings.Contains(body, "/keys/") {
		t.Error("the searxng variant has a key window")
	}
	var patterns []string
	inModules := false
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "KernelModulesInclude=") {
			inModules = true
			line = strings.TrimPrefix(line, "KernelModulesInclude=")
		} else if !strings.HasPrefix(line, "        ^") {
			inModules = false
		}
		if inModules {
			patterns = append(patterns, strings.TrimRight(strings.TrimSpace(line), "'"))
		}
	}
	re := regexp.MustCompile(strings.Join(patterns, "|"))
	for _, p := range []string{"net/netfilter/nf_tables.ko.zst", "net/netfilter/nfnetlink.ko.zst", "net/netfilter/nft_ct.ko.zst",
		"net/netfilter/nf_conntrack.ko.zst", "net/ipv4/netfilter/nf_defrag_ipv4.ko.zst", "net/ipv6/netfilter/nf_defrag_ipv6.ko.zst"} {
		if !re.MatchString(p) {
			t.Errorf("the searxng variant keeps no %s", p)
		}
	}
	if re.MatchString("net/netfilter/nf_conntrack_ftp.ko.zst") || re.MatchString("net/netfilter/xt_conntrack.ko.zst") {
		t.Error("the searxng variant's module patterns keep more than its rules load")
	}
	if !strings.Contains(read(t, "mkosi", "mkosi.postinst.chroot"), "sh -eu /usr/lib/chutes-build/postinst.extra") {
		t.Error("the postinst does not run the variant's step")
	}
}

// SearXNG answers JSON only, sends the engines' requests through the egress filter, makes none of
// its own (no metrics, autocomplete, favicons, image proxy, plugins), and keeps the placeholder
// secret so it refuses to start without the per-boot one.
func TestSearxngSettings(t *testing.T) {
	s := read(t, "searxng", "settings.yml")
	for _, want := range []string{
		"\n  formats:\n    - json\n\n",
		"\n  proxies:\n    all://:\n      - http://127.0.0.1:3128\n",
		"\n  secret_key: \"ultrasecretkey\"\n",
		"\n  limiter: false\n", "\n  image_proxy: false\n", "\n  enable_metrics: false\n",
		"\n  autocomplete: \"\"\n", "\n  favicon_resolver: \"\"\n", "\n  bind_address: \"127.0.0.1\"\n",
		"\nplugins: {}\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("settings.yml lacks %q", want)
		}
	}
	if strings.Contains(s, "SXNGPlugin") || strings.Contains(s, "pool_maxsize") {
		t.Error("settings.yml lists a plugin (any plugin listed is registered and its init runs)")
	}
	// Each kept engine's hosts are on the allowlist.
	hosts := read(t, "searxng", "egress-hosts")
	needs := map[string][]string{"duckduckgo": {"html.duckduckgo.com", "duckduckgo.com"}, "brave": {"search.brave.com"},
		"bing": {"www.bing.com"}}
	keep := regexp.MustCompile(`(?s)keep_only:\n((?:      - [a-z]+\n)+)`).FindStringSubmatch(s)
	if keep == nil {
		t.Fatal("settings.yml keeps no engine list")
	}
	for _, line := range strings.Split(strings.TrimSpace(keep[1]), "\n") {
		engine := strings.TrimPrefix(strings.TrimSpace(line), "- ")
		need, ok := needs[engine]
		if !ok {
			t.Errorf("engine %s is kept without its hosts in this test (add them to egress-hosts and here)", engine)
		}
		for _, h := range need {
			if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(h) + `$`).MatchString(hosts) {
				t.Errorf("egress-hosts lacks %s (%s)", h, engine)
			}
		}
	}
}

// The gate serves the one non-stream search route in front of the adapter on 127.0.0.1:9000.
func TestSearxngGateConfig(t *testing.T) {
	var c struct {
		Listen string `json:"listen"`
		App    struct {
			Base       string `json:"base"`
			HealthPath string `json:"health_path"`
		} `json:"app"`
		Routes []struct {
			Path    string `json:"path"`
			Stream  bool   `json:"stream"`
			AppPath string `json:"app_path"`
		} `json:"routes"`
		Identity struct {
			Source string `json:"source"`
		} `json:"identity"`
	}
	if err := json.Unmarshal([]byte(read(t, "searxng", "gate-config.json")), &c); err != nil {
		t.Fatal(err)
	}
	if c.Listen != "0.0.0.0:8080" || c.App.Base != "http://127.0.0.1:9000" || c.App.HealthPath != "/health" ||
		c.Identity.Source != "gce-metadata" || len(c.Routes) != 1 || c.Routes[0].Path != "/v1/search" ||
		c.Routes[0].Stream || c.Routes[0].AppPath != "/v1/search" {
		t.Errorf("gate-config.json: %+v", c)
	}
	adapter := read(t, "searxng", "units", "search-adapter.service")
	if !strings.Contains(adapter, "--listen 127.0.0.1:9000 --searxng http://127.0.0.1:8888\n") {
		t.Error("the adapter does not listen where the gate forwards")
	}
}

// The SearXNG image is pinned by digest: its platform manifest, its config and every layer.
func TestSearxngLock(t *testing.T) {
	var lock struct {
		Schema         string `json:"schema"`
		ManifestDigest string `json:"manifest_digest"`
		ConfigDigest   string `json:"config_digest"`
		Platform       string `json:"platform"`
		Layers         []struct {
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"layers"`
		Source struct {
			Revision string `json:"revision"`
		} `json:"source"`
	}
	if err := json.Unmarshal([]byte(read(t, "searxng", "rootfs.lock.json")), &lock); err != nil {
		t.Fatal(err)
	}
	digest := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	if lock.Schema != "chutes.oci-rootfs-lock.v1" || lock.Platform != "linux/amd64" || !digest.MatchString(lock.ManifestDigest) ||
		!digest.MatchString(lock.ConfigDigest) || len(lock.Layers) == 0 || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(lock.Source.Revision) {
		t.Errorf("rootfs.lock.json: %+v", lock)
	}
	for _, l := range lock.Layers {
		if !digest.MatchString(l.Digest) || l.Size <= 0 {
			t.Errorf("layer %+v", l)
		}
	}
}
