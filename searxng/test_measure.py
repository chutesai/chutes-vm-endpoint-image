"""Tests of searxng/measure.py's exact entries (python3 -m unittest discover -s searxng -p 'test_*.py')."""

import copy
import hashlib
import unittest

import measure


def h(n):
    return hashlib.sha384(bytes([n])).hexdigest()


TEMPLATE = {"before_cfv": h(1), "after_cfv": [h(2), h(3)]}
VARIANT = {"before_cfv": h(1), "after_cfv": [h(4), h(3)]}
BUILDS = [{"uefi_sha384": h(10), "cfv_sha384": h(11), "mrtd": h(12), "captured_at": "2026-11-29T19:36"},
          {"uefi_sha384": h(20), "cfv_sha384": h(21), "mrtd": h(22), "captured_at": None}]
for b in BUILDS:
    b["rtmr0"] = measure.fold(TEMPLATE, b["cfv_sha384"])
PLATFORM = {"schema": "chutes.cvm-platform-data.v3", "machine_types": {"c3-standard-4": {
    "rtmr0_template": TEMPLATE, "builds": BUILDS, "host_variants": [{"name": "acpi4", "rtmr0_template": VARIANT}]}}}
R1, R2 = h(30), h(31)


class ExactEntries(unittest.TestCase):
    def test_fold_is_the_spec_fold(self):
        r = hashlib.sha384(bytes.fromhex(TEMPLATE["before_cfv"]) + bytes.fromhex(h(11))).digest()
        for d in TEMPLATE["after_cfv"]:
            r = hashlib.sha384(r + bytes.fromhex(d)).digest()
        self.assertEqual(measure.fold(TEMPLATE, h(11)), r.hex())

    def test_fold_known_answer(self):
        # chutes-tdx-measure spec/vectors/rtmr0_template.json (b8fc8a6), its first case.
        template = {"before_cfv": "b3ab2b19bf8b37dae0b3f533b48a53d48c486e2d0fcb5976808dfc69f85f55c7669fa6bcb85e66e770fa454125a1ab6c",
                    "after_cfv": ["44f0dc613f37aebdcbc73a506802ee48f071031a6d3861bafaee177128519ec653799fb7d7581365209042663469af3c",
                                  "b8cd239cc7a5ff469174d8d27bfcac4f207c3de0a7914007f84cbe2ab79cc7fe5b7e8a0136f73fbfe97e4529930d156b",
                                  "d30ee06aed6887336faf2aa36e394bd0b55cce56a0a3e2f7e5327ffabede5727625cf0b26fa8a805830e4006282bd3c9"]}
        cfv = "429fcb6787c3ef6ec0ecdba84e5d95514e5822bb15a65cb375f4ddcfccbe4dbfa5a67676b8fac3389c0165324c2ff471"
        self.assertEqual(measure.fold(template, cfv),
                         "263c19af8b273acdfb6cfc633ce0d34aaf3a9339cbc76c461b83478c0ea0cd6fce2b6aaa73e726337d694814d23d9251")

    def test_one_exact_entry_per_build_and_host_kind(self):
        entries, rows = measure.exact_entries(PLATFORM, "c3-standard-4", R1, R2)
        self.assertEqual([(r["host"], r["uefi_sha384"]) for r in rows],
                         [("standard", h(10)), ("standard", h(20)), ("acpi4", h(10)), ("acpi4", h(20))])
        self.assertEqual(entries[0], {"machine_type": "c3-standard-4", "mrtd": h(12), "rtmr0": BUILDS[0]["rtmr0"],
                                      "rtmr1": R1, "rtmr2": R2, "rtmr3": None})
        self.assertEqual(entries[2]["rtmr0"], measure.fold(VARIANT, h(11)))
        self.assertEqual(entries[3]["mrtd"], h(22))
        for e in entries:
            self.assertEqual(set(e), {"machine_type", "mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"})

    def test_refusals(self):
        bad = copy.deepcopy(PLATFORM)
        bad["machine_types"]["c3-standard-4"]["builds"][1]["rtmr0"] = h(99)
        cases = {
            "a build's RTMR0 that is not its fold": (bad, "c3-standard-4", R1, R2),
            "another schema": (dict(PLATFORM, schema="chutes.cvm-platform-data.v2"), "c3-standard-4", R1, R2),
            "an unknown machine type": (PLATFORM, "c3-standard-8", R1, R2),
            "an all-zero RTMR2": (PLATFORM, "c3-standard-4", R1, "0" * 96),
            "upper-case RTMR1": (PLATFORM, "c3-standard-4", R1.upper(), R2),
        }
        for name, args in cases.items():
            with self.subTest(name), self.assertRaises(measure.MeasureError):
                measure.exact_entries(*args)
        many = copy.deepcopy(PLATFORM)
        builds = many["machine_types"]["c3-standard-4"]["builds"]
        for n in range(17):
            cfv = h(100 + n)
            builds.append({"uefi_sha384": h(150 + n), "cfv_sha384": cfv, "mrtd": h(200 + n),
                           "rtmr0": measure.fold(TEMPLATE, cfv), "captured_at": None})
        with self.assertRaises(measure.MeasureError):
            measure.exact_entries(many, "c3-standard-4", R1, R2)


if __name__ == "__main__":
    unittest.main()
