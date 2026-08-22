# MCFP acquisition — the positive mass Phase 1 needs

**Why:** CTU-13 gives 1.98M working host-days but only **42 malicious** ones.
Held-out recall intervals come out 0.36–0.62 wide, which cannot support a go/kill
comparison. MCFP is hundreds of captures, each contributing infected host-days.
CTU-13 supplies the benign denominator; MCFP supplies the positives. §2 of the
runbook names them together for exactly this reason.

**Why you have to run these and not me:** the sandbox has no route to
`mcfp.felk.cvut.cz`, and my fetch tool refuses URLs outside its provenance set.
The `mcfp` module was written to parse pages you have already saved, so this is
one command plus a parse.

---

## 1. Save the index

```bash
cd C:\Data\Pangolin\Projects\Tiresias
mkdir -p work\mcfp\pages
curl -s https://mcfp.felk.cvut.cz/publicDatasets/ > work\mcfp\index.html
```

## 2. Build the manifest

```bash
cd <repo>
python -m tiresias.cli mcfp --index C:\Data\Pangolin\Projects\Tiresias\work\mcfp\index.html \
    --out C:\Data\Pangolin\Projects\Tiresias\work\mcfp\manifest.csv
```

This prints the family-attribution breakdown and exits non-zero if fewer than
seven distinct families could be attributed. Unattributable captures are
**excluded, not labelled `unknown`** — a shared `unknown` label would make the
splitter treat dozens of unrelated samples as one coherent family.

Expect most first-pass attributions to come from the capture *name*, which the
report flags as the weakest source.

## 3. Improve attribution with MalwareBazaar (optional but worth it)

Save each capture's page so hashes can be extracted:

```bash
# for the captures the manifest could not attribute
curl -s https://mcfp.felk.cvut.cz/publicDatasets/<CAPTURE>/ > work\mcfp\pages\<CAPTURE>.html
```

Then look up hashes (free key at https://auth.abuse.ch/):

```bash
curl -s -H "Auth-Key: $ABUSECH_KEY" -d "query=get_info&hash=<sha256>" \
     https://mb-api.abuse.ch/api/v1/
```

Merge responses into `work\mcfp\attribution.json` keyed by hash, then re-run
step 2 with `--capture-pages work\mcfp\pages\*.html --attribution
work\mcfp\attribution.json`. MalwareBazaar's `signature` field beats a capture
name; an explicit `{"<capture>": {"family": "emotet"}}` override beats both.

## 4. Download and ingest

`mcfp.fetch_plan(manifest)` prints resume-friendly `curl -C -` commands for the
usable captures. MCFP ships pcap, so this path needs Zeek — which is the same
dependency as the JA4 baseline, so installing it unblocks both.

```bash
zkg install zeek/foxio/ja4
make zeek labels features
```

---

## What "enough" looks like

The binding constraint is malicious host-days per family, not captures. Target:

- **≥ 7 families** with **≥ 20 malicious host-days each**, so a held-out family
  yields a recall with an interval narrower than ~0.25.
- At that point the family-disjoint comparison against JA4+ becomes decidable,
  and the pre-registered thresholds in `THRESHOLDS.md` mean something.

Below roughly 10 malicious host-days per held-out family, the result is not
worth computing — see `RECONCILIATION.md` §C for the interval arithmetic.
