#!/usr/bin/env python3
"""The searxng variant's measurement document: exact entries only, for one machine type.

    searxng/measure.py --archive out/images/searxng/disk.tar.gz \\
        --platform-data ../chutes-tdx-measure/platform-data/gcp-tdx.json --machine-type c3-standard-4 \\
        --out out/measure/searxng
    chutes-tdx-measure sign --key <measurement key> out/measure/searxng/measurements.json \\
        -o out/measure/searxng/measurements.json.sig

A caller without a firmware index (such as a browser) matches exact entries only: it cannot fold
a firmware-following entry's RTMR0 template. This tool therefore writes one exact entry for every
firmware build the platform data lists on every kind of host: the build's own RTMR0 (the standard
ACPI tables) and, for each host variant, the variant's template folded at the build's CFV (the fold
of chutes-vm-endpoint-gate's `spec/SPEC.md` §4.2). RTMR1 and RTMR2 come from
`chutes-tdx-measure predict` over the archive, which must be signable (systemd-stub 257 or later).

It writes into --out: prediction.json (predict's output), entries.json, measurements.json (the
unsigned document, from `chutes-tdx-measure write`) and summary.json. It signs nothing: the
measurement key is the operator's. Needs `chutes-tdx-measure` on PATH (or --tool).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HEX96 = re.compile(r"[0-9a-f]{96}")
PLATFORM_SCHEMA = "chutes.cvm-platform-data.v3"
MAX_ENTRIES = 32


class MeasureError(Exception):
    pass


def fold(template, cfv):
    """RTMR0 = SHA-384(before_cfv || cfv), then SHA-384(r || d) for each later event (lower hex)."""
    register = hashlib.sha384(bytes.fromhex(template["before_cfv"]) + bytes.fromhex(cfv)).digest()
    for digest in template["after_cfv"]:
        register = hashlib.sha384(register + bytes.fromhex(digest)).digest()
    return register.hex()


def _template_ok(template):
    return (isinstance(template, dict) and set(template) == {"before_cfv", "after_cfv"}
            and HEX96.fullmatch(template["before_cfv"] or "") and isinstance(template["after_cfv"], list)
            and 1 <= len(template["after_cfv"]) <= 32 and all(HEX96.fullmatch(d or "") for d in template["after_cfv"]))


def exact_entries(platform, machine_type, rtmr1, rtmr2):
    """One exact entry per (firmware build, host kind) of machine_type: the standard tables first,
    then each host variant, builds in the platform data's order."""
    if platform.get("schema") != PLATFORM_SCHEMA:
        raise MeasureError(f"the platform data is not {PLATFORM_SCHEMA}")
    machine = (platform.get("machine_types") or {}).get(machine_type)
    if machine is None:
        raise MeasureError(f"the platform data has no {machine_type}")
    if not HEX96.fullmatch(rtmr1 or "") or not HEX96.fullmatch(rtmr2 or "") or rtmr2 == "0" * 96:
        raise MeasureError("RTMR1 and RTMR2 must be 96 lower-case hex characters, RTMR2 not all zero")
    template = machine.get("rtmr0_template")
    if not _template_ok(template):
        raise MeasureError(f"{machine_type}'s RTMR0 template is malformed")
    kinds = [("standard", template)]
    for variant in machine.get("host_variants") or []:
        if not _template_ok(variant.get("rtmr0_template")) or not re.fullmatch(r"[a-z0-9-]{1,32}", variant.get("name") or ""):
            raise MeasureError("a host variant is malformed")
        kinds.append((variant["name"], variant["rtmr0_template"]))
    builds = machine.get("builds") or []
    if not builds:
        raise MeasureError(f"the platform data lists no firmware build for {machine_type}")
    entries, rows = [], []
    for kind, kind_template in kinds:
        for build in builds:
            mrtd, cfv = build.get("mrtd"), build.get("cfv_sha384")
            if not HEX96.fullmatch(mrtd or "") or not HEX96.fullmatch(cfv or ""):
                raise MeasureError("a build's MRTD or CFV is malformed")
            rtmr0 = fold(kind_template, cfv)
            if kind == "standard" and rtmr0 != build.get("rtmr0"):
                raise MeasureError(f"build {build.get('uefi_sha384', '?')[:8]}: its RTMR0 is not the template folded at its CFV")
            entries.append({"machine_type": machine_type, "mrtd": mrtd, "rtmr0": rtmr0, "rtmr1": rtmr1, "rtmr2": rtmr2,
                            "rtmr3": None})
            rows.append({"host": kind, "uefi_sha384": build.get("uefi_sha384"), "captured_at": build.get("captured_at"),
                         "mrtd": mrtd, "rtmr0": rtmr0})
    if len(entries) > MAX_ENTRIES:
        raise MeasureError(f"{len(entries)} entries: a document holds at most {MAX_ENTRIES}")
    if len({(e["mrtd"], e["rtmr0"]) for e in entries}) != len(entries):
        raise MeasureError("two entries have the same MRTD and RTMR0")
    return entries, rows


def run(argv):
    result = subprocess.run(argv, capture_output=True, text=True)
    if result.returncode != 0:
        raise MeasureError(f"{' '.join(argv[:2])} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--archive", required=True, help="out/images/searxng/disk.tar.gz")
    parser.add_argument("--platform-data", required=True, help="chutes-tdx-measure's platform-data/gcp-tdx.json")
    parser.add_argument("--machine-type", default="c3-standard-4")
    parser.add_argument("--out", required=True)
    parser.add_argument("--tool", default="chutes-tdx-measure")
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    with open(args.archive, "rb") as f:
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    image_sha256 = h.hexdigest()
    prediction_path = os.path.join(args.out, "prediction.json")
    run([args.tool, "predict", "--archive", args.archive, "--platform-data", args.platform_data,
         "--machine-type", args.machine_type, "-o", prediction_path])
    with open(prediction_path) as f:
        prediction = json.load(f)
    if prediction.get("signable") is not True or prediction.get("layout") != "uki":
        raise MeasureError(f"the prediction is not signable: {prediction.get('not_signable', '')}")
    if prediction.get("image_sha256") != image_sha256:
        raise MeasureError("the prediction is for another archive")
    with open(args.platform_data) as f:
        platform = json.load(f)
    rtmr1, rtmr2 = prediction["rtmr1"]["value"], prediction["rtmr2"]["value"]
    entries, rows = exact_entries(platform, args.machine_type, rtmr1, rtmr2)
    # The standard-table entries are predict's own exact entries.
    predicted = [e for e in prediction["entries"] if "rtmr0" in e]
    builds = len(platform["machine_types"][args.machine_type]["builds"])
    if len(predicted) != builds or predicted != entries[:builds]:
        raise MeasureError("the standard-table entries differ from predict's exact entries")
    entries_path = os.path.join(args.out, "entries.json")
    with open(entries_path, "w") as f:
        f.write(json.dumps(entries, indent=1) + "\n")
    document_path = os.path.join(args.out, "measurements.json")
    run([args.tool, "write", "--image-sha256", image_sha256, "--entries", entries_path, "-o", document_path])
    with open(document_path, "rb") as f:
        raw = f.read()
    summary = {"image_sha256": image_sha256, "machine_type": args.machine_type, "rtmr1": rtmr1, "rtmr2": rtmr2,
               "document_sha256": hashlib.sha256(raw).hexdigest(), "entries": rows}
    with open(os.path.join(args.out, "summary.json"), "w") as f:
        f.write(json.dumps(summary, indent=1) + "\n")
    print(f"{document_path}: {len(entries)} exact entries for {args.machine_type} "
          f"({len(entries) // max(1, len({r['host'] for r in rows}))} builds x {len({r['host'] for r in rows})} host kinds), "
          f"image {image_sha256}, document sha256 {summary['document_sha256']}")
    print("Sign it with the measurement key (the operator's), then check it:")
    print(f"  {args.tool} sign --key <key.pem> {document_path} -o {document_path}.sig")
    print(f"  {args.tool} verify-document --public-key <B64 public key> --image-sha256 {image_sha256} "
          f"{document_path} {document_path}.sig")


if __name__ == "__main__":
    try:
        main()
    except MeasureError as exc:
        sys.exit(f"measure: {exc}")
