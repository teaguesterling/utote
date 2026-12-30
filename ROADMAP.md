# utote roadmap: work that crosses parts

Each part has its own ROADMAP. This file holds only work that changes more than one part.

- **Shipped: share with a person** (utote.js 0.10.0, 2026-11-17): a second account in one household, in `clients/utote.js/unlock.js`.
  Extended in 0.11.0 to 0.13.0: shared keys for a group of apps, the device key, and device join.
- **Open: a guard against a second household.** `setUp` must not split a household by accident. The item is in
  `clients/utote.js/ROADMAP.md`, under "Later".
- **Pockets**: a new entity below the instance, with sealed or plain and owned or cached rules. Spec, servers and utote.js.
- **Blob range requests**: the spec, utotepy, utote.php and utote.js, for the DuckDB extension and large sealed files.
- **Collection-scoped grants on the relay**: utote.php, for a writer that may touch only one collection.
- **The generated docs site**: help pages generated from `spec/` and `clients/utote.js/`, not copied by hand.
- **A public release**: the licence (Apache-2.0 today), whether history is kept or starts fresh, CONTRIBUTING and a code of conduct.
  `tools/clean_check.py` must pass.
