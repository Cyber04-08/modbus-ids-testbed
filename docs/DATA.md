# Recorded data

The experiments' recorded data are not stored in the git history (about 1 GB in
total, mostly packet captures). They are published as release assets of this
repository instead, so every number in the reports can be re-computed from
exactly the files that produced it.

| asset | contents | size |
|---|---|---|
| `modbus-ids-data-processed.zip` | every per-request CSV, attack manifest (JSON), labeled session, result table and provenance file under `data/` (testbed runs, varied and harder attacks, GRFICSv2 plant sessions of Weeks 9-13, NIDS outputs, archived earlier versions `v1`-`v5`) | ~29 MB |
| `modbus-ids-data-pcaps.zip` | the raw packet captures (`.pcap`) the CSVs were made from | ~121 MB |
| `SHA256SUMS.txt` | a SHA-256 checksum for every file in both zips | |

Both zips keep the repository paths (`data/...`), so unzipping them in the
repository root puts every file where the scripts expect it:

    # from the repository root, after downloading the assets
    python -c "import zipfile; zipfile.ZipFile('modbus-ids-data-processed.zip').extractall('.')"
    python -c "import zipfile; zipfile.ZipFile('modbus-ids-data-pcaps.zip').extractall('.')"
    python -m pytest tests                       # code checks (no data needed)
    python detectors/multi_run.py --reuse        # testbed official runs
    python detectors/grfics_eval.py              # plant, Weeks 9-12
    python detectors/grfics_week13.py            # plant, pre-registered Week 13 test
    python detectors/session_level_ci.py         # every headline rate, session-level intervals

**Not included: CIC Modbus 2023.** That dataset belongs to the Canadian Institute
for Cybersecurity (Boakye-Boateng, Ghorbani & Lashkari, PST 2023) and is
downloaded from the CIC website; `tools/cic_to_csv.py` and `detectors/cic_eval.py`
(see EVALUATION_PROTOCOL.md section 12 for the exact command) rebuild every CIC
number from it. Only the small summary `data/cic/cic_results.csv` is in the
repository.
