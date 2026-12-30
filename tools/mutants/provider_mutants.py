"""Does the comparison with the daemon notice a broken browser provider? Each mutant breaks one promise in clients/utote.js/local-provider.js,
on a copy, and names the test that caught it. Usage: python tools/mutants/provider_mutants.py [name-part ...]"""
import os, pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
MUTANTS = [
 ("baseline_unchanged", "export class LocalProvider {", "export class LocalProvider {"),
 ("version_unchecked", "    if (want === null) return;\n    const live", "    return;\n    const live"),
 ("sealed_like_plain", "if (sealed ? (row ? row.version === want : want === 0) : (", "if (false ? (row ? row.version === want : want === 0) : ("),
 ("no_version_required", "if (sealed && want === null) throw", "if (false) throw"),
 ("envelope_unchecked", "    if (sealed) checkEnvelope(spec, body, want + 1);\n", ""),
 ("clear_any_type", "else if (!Object.values(clear).every(v => typeof v === 'string')) problem", "else if (false) problem"),
 ("later_format_refused", "else if (!Number.isInteger(sealed.v) || sealed.v < 1) problem", "else if (sealed.v !== 1) problem"),
 ("patch_on_sealed", "if (isSealed(spec)) throw new Refusal(422, 'sealed_collection', `the server cannot merge", "if (false) throw new Refusal(422, 'sealed_collection', `the server cannot merge"),
 ("merge_replaces", "return this.write(ns, col, key, mergePatch(row && !row.deleted ? row.body : {}, patch), row);", "return this.write(ns, col, key, patch, row);"),
 ("delete_drops_row", "const version = row.version + 1;\n    await this.backend.put(`doc:${ns}:${col}:${key}`, { collection: col, key, version, body: null, deleted: true,", "const version = row.version + 1;\n    await this.backend.delete(`doc:${ns}:${col}:${key}`); if (false) await this.backend.put(`doc:${ns}:${col}:${key}`, { collection: col, key, version, body: null, deleted: true,"),
 ("recreate_resets_count", "const version = (row?.version ?? 0) + 1, updated_at", "const version = (row && !row.deleted ? row.version : 0) + 1, updated_at"),
 ("list_shows_tombstones", "if (since === null ? row.deleted : row.seq <= +since) continue;", "if (since !== null && row.seq <= +since) continue;"),
 ("where_on_any_field", "if (!Object.keys(where).every(f => (spec.clear ?? []).includes(f))) throw", "if (false) throw"),
 ("where_reads_top_level", "const fields = isSealed(spec) ? row.body?.clear ?? {} : row.body ?? {};", "const fields = row.body ?? {};"),
 ("no_serial_writes", "const out = await this.backend.exclusive(() => this.route(url, init));", "const out = await this.route(url, init);"),
 ("key_pattern_unchecked", "      checkDocKey(spec, name);\n", "      checkKey(name);\n"),
 ("archive_loses_tombstones", "for (const row of await this.rows(ns, null)) {\n      const doc", "for (const row of (await this.rows(ns, null)).filter(r => !r.deleted)) {\n      const doc"),
 ("archive_no_format", "      tarEntry('.format', '2'),\n", ""),
 ("import_unchecked", "        if (isSealed(spec)) checkEnvelope(spec, doc.body, doc.version);\n", ""),
]


def main():
    wanted, bad = sys.argv[1:], []
    source = (ROOT / "clients/utote.js/local-provider.js").read_text()
    for name, old, new in MUTANTS:
        if wanted and name != "baseline_unchanged" and not any(w in name for w in wanted):
            continue
        if source.count(old) != 1:
            print(f"STALE     {name}: the text occurs {source.count(old)} times")
            bad.append(name)
            continue
        with tempfile.TemporaryDirectory() as tmp:
            tree = pathlib.Path(tmp)
            shutil.copytree(ROOT / "clients/utote.js", tree / "clients/utote.js", ignore=shutil.ignore_patterns("node_modules"))
            for link in ("servers", ".venv", "spec", "docs", "examples"):
                (tree / link).symlink_to(ROOT / link)
            (tree / "clients/utote.js/local-provider.js").write_text(source.replace(old, new))
            r = subprocess.run(["bash", str(tree / "clients/utote.js/test/run_adapter.sh")], capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, timeout=300)
        failed = [l for l in r.stdout.splitlines() if l.startswith("not ok")]
        if name == "baseline_unchanged":
            if r.returncode or failed:
                print("BROKEN COPY:", r.stdout[-300:], r.stderr[-300:])
                return 2
            print("baseline  the unchanged copy passes")
        elif failed:
            print(f"caught    {name}: {failed[0][:90]}")
        else:
            print(f"SURVIVED  {name}")
            bad.append(name)
    print(f"{len(bad)} not caught: {bad}" if bad else "all caught")
    return 1 if bad else 0


raise SystemExit(main())
