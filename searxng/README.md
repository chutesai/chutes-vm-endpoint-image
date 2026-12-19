# The searxng variant: web search in a TDX VM endpoint

An example of an owner's own image built from this template: a web search service whose callers
verify the VM and end-to-end encrypt each query to it. `make image VARIANT=searxng` builds it.

A caller (for example a browser) lists the endpoint's instances, fetches a VM's `/attest` for a
nonce it chose, checks the quote (Intel DCAP, debug off), the REPORTDATA binding of the VM's E2E key
(SPEC 4.1) and the registers against this image's signed measurement document (SPEC 4.2), and then
sends each search as an E2E v2 request sealed to that key. The relay in between sees ciphertext and
sizes. Inside the VM the gate opens the request, the search adapter runs it through SearXNG, and
the answer goes back sealed to the caller.

## What runs in the VM

| Program | Where | What |
|---|---|---|
| `tdx-gate` | `0.0.0.0:8080` | the template's gate at `GATE_COMMIT`: `/attest`, `/health` and one E2E v2 route, `POST /v1/search` (non-stream), forwarded to the adapter (`gate-config.json`) |
| `search-adapter` (`cmd/search-adapter`) | `127.0.0.1:9000` | the gate's application: checks the request, asks SearXNG, answers a bounded result list; `/health` follows SearXNG's `/healthz` |
| SearXNG | `127.0.0.1:8888` | the upstream container image pinned by digest (`rootfs.lock.json`), its root filesystem extracted at build time onto the image's verified root and run in place (`units/searxng.service`, `RootDirectory=`), with `settings.yml` |
| `egress-filter` (`cmd/egress-filter`) | `127.0.0.1:3128` | SearXNG's proxy: an HTTP CONNECT tunnel to a host on `egress-hosts`, port 443 only, to a public IPv4 address the metadata server's resolver gives for it |
| nftables | kernel | `nftables.conf`: the firewall below, loaded before the network is up; the filter, SearXNG and the adapter need it |

There is no key window and no app partition: nothing in this image is secret, so everything is on
the dm-verity root, covered by the root hash on the measured command line. The image has no
login: no SSH, no getty, root locked, the template's masks. SearXNG's secret key is random per boot
(`units/searxng-secret.service`, in memory only).

### `POST /v1/search`

Request (a JSON object; any other member is refused):

| Member | Value |
|---|---|
| `query` | 1 to 500 characters (Unicode code points) after trimming; no control, format or line-separator characters |
| `language` | optional: `all`, `auto` or a code such as `en` or `en-US` |
| `time_range` | optional: `day`, `week`, `month` or `year` |
| `safesearch` | optional: 0, 1 (default) or 2 |
| `max_results` | optional: 1 to 10 (default 5) |
| `page` | optional: 1 to 3 (default 1) |

Answer: `200 {"results": [{"url", "title", "snippet", "engine"}], "suggestions": [...]}`. Results
keep only absolute `http` and `https` URLs without credentials, at most 2,048 bytes, each URL once;
titles are cut to 300 characters, snippets to 1,500, at most 5 suggestions of 200; control and
format characters are removed. Refusals: `400 {"error": "invalid_request", "field"}`, `413
too_large`, `502 search_unavailable` (SearXNG did not answer) and `503 busy` (32 searches at once).
The adapter never answers 401 or 403. Everything it answers reaches the caller only sealed.

The adapter logs no query, no result and no per-request line. SearXNG's output is discarded
(`StandardOutput=null`): it logs a failed engine request with its URL, which holds the query.
SearXNG keeps its engine cache in its private, in-memory `/tmp`; nothing is written to disk.

## Egress

| Who | May reach |
|---|---|
| root (`tdx-gate`) | the metadata server's HTTP (the instance's identity) |
| `systemd-timesync` | the metadata server's NTP |
| any user | DHCP |
| `chutes-egress` (the egress filter) | DNS at the metadata server's resolver; TCP 443 at public IPv4 addresses |
| everything else (SearXNG, the adapter) | the loopback only; their units also allow only `localhost` (`IPAddressAllow=`) on `lo` |

The firewall is the measured `nftables.conf`; the filter's user is the only one allowed out, and the
filter (measured code) opens a tunnel only to a name on `egress-hosts`, resolving it itself and
refusing addresses that are not public. TLS runs end to end between SearXNG and the engine, so the
filter, the VM's network and the host see host names (DNS, SNI) and sizes, never a query.

The VM therefore needs a network that gives it outbound HTTPS and DNS through the metadata server.
A network with no path out of the VM (Chutes' customer-VM network has none by default) leaves every
engine unreachable: the VM still boots, attests and answers, with empty results.

### Engines

`settings.yml` keeps three engines that need no API key: DuckDuckGo, Brave and Bing (Brave and
Bing are off in SearXNG's defaults and turned on here). It registers no plugin: a plugin's start-up
code can fetch from the network before SearXNG's proxy settings apply. Their hosts are on `egress-hosts`. To add
an engine, add its name to `keep_only` (and turn it on if SearXNG's defaults turn it off), its
hosts to `egress-hosts` and to `templatecheck/searxng_test.go`, then rebuild: the new image has new
measurements. Engines that need an API key or a contact address (Wikipedia's API asks for one) are
not configured.

The search engines see each query, from the VM's address, without the caller's identity.

## Build

```sh
make searxng-check                 # the gate's tests and vectors at GATE_COMMIT, and gate-config.json
make image VARIANT=searxng         # also fetches SearXNG's layers (make searxng-blobs)
make repro VARIANT=searxng
```

`make searxng-blobs` (python3 on the host, network access to `ghcr.io`) downloads the image's
platform manifest and layers by the digests in `rootfs.lock.json` and keeps each only when its
SHA-256 is its digest; `build/build.sh` checks them again and applies the layers in order
(`build/oci-rootfs.py`: whiteouts first, then the entries with their modes without set-ID bits and
their times, never through a symbolic link); mkosi's copy into the image makes every file root's
and clamps the times, so two builders get the same root.
`build/oci-rootfs.py lock --image ghcr.io/searxng/searxng:<tag> -o searxng/rootfs.lock.json` pins
another release.

The variant adds the `nftables` package and the kernel modules its rules load (`nf_tables`,
`nfnetlink`, `nft_ct`, `nf_conntrack`, `nf_defrag_ipv4`, `nf_defrag_ipv6`) to the template.

## Measurements

```sh
searxng/measure.py --archive out/images/searxng/disk.tar.gz \
    --platform-data ../chutes-tdx-measure/platform-data/gcp-tdx.json --machine-type c3-standard-4 \
    --out out/measure/searxng
chutes-tdx-measure sign --key key.pem out/measure/searxng/measurements.json -o out/measure/searxng/measurements.json.sig
```

`measure.py` writes a document of **exact entries only**: one for each firmware build the platform
data lists, on each kind of host (the standard ACPI tables, and each host variant such as `acpi4`,
whose RTMR0 is the variant's template folded at the build's CFV), with RTMR1 and RTMR2 from
`chutes-tdx-measure predict` over the archive. A caller without a firmware index (a browser)
matches exact entries only, so a firmware-following entry would not help it; a VM on a host or
firmware build the document does not list is refused until a new document is signed. It signs
nothing: sign with your measurement key, and give callers its public key (`B64` of the 32 bytes).
Confirm the prediction with a capture of a test boot before you rely on it (BUILD.md, section 4).

For such a caller the document is the whole firmware policy: it has no floor and no expiry. A
firmware build that is later denied stays accepted by it until it moves to a newer document (or a
new key), so sign a new document when the platform data changes and retire old ones by rotating
the key callers pin.

## Licence

SearXNG is AGPL-3.0-or-later. The image runs the upstream container image unmodified (its
settings file, an empty `resolv.conf` and an empty `/run` aside); SearXNG's source is the revision
`rootfs.lock.json` names, at <https://github.com/searxng/searxng>. That image is built on SearXNG's
base image (Void Linux with glibc, Python and the Python packages SearXNG uses), whose components
keep their own licences. The rest of this directory is under this repository's licence.
