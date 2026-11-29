# Scanner, review and test measurements

Measured on Linux x86-64 against PR 48 at `46f7ec5`. Both scanner builds used Rust 1.88, locked dependencies, release optimization and LTO disabled. Times below are local medians. They include process startup.

| Workload | PR 48 | Updated | Output check |
| --- | ---: | ---: | --- |
| One JavaScript file, full scan | 83.3 ms | 35.3 ms | Byte-identical scan JSON |
| 26 files across six languages, full scan | 144.9 ms | 127.8 ms | Byte-identical scan JSON, including the existing parse failure |
| Prepare a native inventory for the JavaScript file | 94.2 ms | 27.8 ms | Byte-identical overview, inventory and scan cache |
| Render JSON and triaged SARIF from one retained attempt | 33.6 ms | 15.8 ms | Both documents equal the standalone renders |

The scan comparison ran `scan PATH --jobs 1 --include-tests --timings --format json` against the same directory with both executables. It used one warm-up and seven alternating measured pairs. The small input exported a single greeting function. The six-language input combined the repository fixtures `java-review-convergence`, `csharp-filesystem-operands`, `frontend-review-packets`, `kotlin-files` and `angular-review-packets`.

The inventory comparison used `investigate review-inventory` against the same JavaScript file with a fixed repository key, the same output path and seven measured pairs. Preparation also reuses the computed inventory fingerprint when writing the overview and inventory.

Compiling structural rules for the languages actually analyzed reduced median rule compilation on the JavaScript input from 55.8 ms to 3.8 ms. Razor-generated C# is included when its frontend is enabled. The full catalog is still compiled by the engine tests. Seventeen native-owned rules declare their capture roles directly in the catalog. Existing declarative YAML uses `match.any` as before. Rust callers constructing `MatchSpec` literals for structural rules supply an empty `native_captures` vector.

The report comparison used the installed Changed-review smoke attempt, one warm-up and nine alternating pairs on the updated executable. The first path runs the original two report commands. The second uses `report --format json-sarif` to validate once. The GitHub Action also runs a help probe so it can recognize older scanners.

Repeated calls to `scan_path_profiled` in one process share validated embedded rules and relations. On the same JavaScript fixture, median warm catalog loading fell from 14.7 ms to below the profiler’s one-microsecond resolution. Total warm scan time fell from 18.1 ms to 3.3 ms. Each version ran in three fresh processes with the first scan excluded and 11 subsequent scans measured per process. Source contents, ignore rules, file discovery and per-scan language selection are evaluated on each call.

## Juice Shop Rust baseline

The benchmark uses the published Linux x86-64 Mehscan v0.19.1 binary and a clean Juice Shop checkout at `1618a611b173b4bf114028e6e02549950606e29d`. The [baseline manifest](../research/juice_shop_baseline.json) records the commit and tree, release checksums, and reference output hashes. This checkout yields 391 attempted files, 39 parse failures, 870 evidence records, 77 security paths, and 119 inventory reviews.

From the Mehscan repository root, prepare the inputs and run the benchmark on Linux x86-64 with four available CPUs and Python 3.9 or later.

```sh
benchmark_dir=$(mktemp -d)
gh release download v0.19.1 --repo meh-security/mehscan \
  --pattern 'mehscan-v0.19.1-linux-x86_64.zip*' --dir "$benchmark_dir"
(
  cd "$benchmark_dir" &&
  sha256sum --check mehscan-v0.19.1-linux-x86_64.zip.sha256 &&
  unzip mehscan-v0.19.1-linux-x86_64.zip mehscan &&
  chmod u+x mehscan
)
git init -q "$benchmark_dir/juice-shop"
git -C "$benchmark_dir/juice-shop" fetch --depth=1 https://github.com/juice-shop/juice-shop.git \
  1618a611b173b4bf114028e6e02549950606e29d
git -C "$benchmark_dir/juice-shop" switch --detach FETCH_HEAD
python3 research/juice_shop_baseline.py --scanner "$benchmark_dir/mehscan" \
  --source "$benchmark_dir/juice-shop" --output "$benchmark_dir/baseline"
```

The harness pins each process to the same four CPUs. It warms each workload once, then rotates the order across five measured rounds. Each round uses fresh processes for the one-worker and four-worker JSON scans and for a fresh four-worker review inventory. `results.json` records wall time, per-process peak RSS, and complete phase profiles for every measured run. Multi-worker per-file phase values sum elapsed time across files.

| Workload | Median wall time | Wall-time range | Median peak RSS |
| --- | ---: | ---: | ---: |
| Raw scan, 1 worker | 4.29 s | 4.26–4.33 s | 55.3 MiB |
| Raw scan, 4 workers | 2.10 s | 2.06–2.18 s | 63.4 MiB |
| Review inventory, 4 workers | 3.23 s | 3.15–3.26 s | 76.8 MiB |

These local results used CPU affinity 0–3. The one-worker scan profile recorded a median of 2.41 s in summaries and 0.75 s in project symbols plus Node context.

Every invocation checks the full parsed scan or inventory outputs against the reference hashes. JSON object order and whitespace are immaterial. The inventory cache’s source root is verified and normalized so different checkout paths can use the same reference. The `reference/` directory contains one complete raw scan and all three inventory documents from the run. A mismatch exits with an error and saves the sample under `failure/`.

For an optimization build, run the same command with `--candidate`, point `--scanner` to that build, and choose a new output directory. The candidate is held to the same output hashes. Compare timings and RSS from runs on the same machine with the same CPU affinity.

### Shared JavaScript file lookups

The filesystem pass now builds the generic binding and Python import indexes only when a language-specific check uses them. The browser, Node API, and filesystem passes share a file-local index of calls, imports, and binding candidates. Browser analysis also reuses fetch response bindings and message callback ranges within the pass.

The comparison rotated the published v0.19.1 binary and two local Rust 1.88.0 release builds across five measured rounds on CPUs 0–3. Both local builds used locked dependencies and the repository’s release profile. Every sample matched the corresponding reference output hashes.

| Workload | v0.19.1 wall / RSS | Lazy filesystem indexes only | Shared lookups and lazy indexes |
| --- | ---: | ---: | ---: |
| Raw scan, 1 worker | 4.34 s / 55.3 MiB | 3.97 s / 55.1 MiB | 3.17 s / 55.1 MiB |
| Raw scan, 4 workers | 2.16 s / 63.5 MiB | 1.97 s / 63.3 MiB | 1.64 s / 63.5 MiB |
| Review inventory, 4 workers | 3.29 s / 75.9 MiB | 3.07 s / 76.9 MiB | 2.67 s / 76.8 MiB |
| One-worker summary phase | 2.42 s | 2.11 s | 1.32 s |

One-worker summary times ranged from 2.34–2.45 s in the release, 2.10–2.21 s with lazy filesystem indexes, and 1.30–1.36 s with both changes.

### JavaScript project parse reuse

Module indexing and Node summaries can pass a parsed JavaScript, TypeScript, or TSX document to the next stage of the same scan. The cache admits up to 8 MiB by an estimate based on syntax node count and source length. File analysis takes ownership of a cached document when its parser matches. Uncached files and files that need a different parser are parsed on demand.

`--timings` reports actual parser calls and elapsed parsing time separately for module indexing, Node project summaries, and primary file analysis. The project and file analysis profiles also report how many documents each reused. The existing phase timings continue to include the other work each stage performs.

The pinned Juice Shop comparison alternated both local Rust 1.88.0 release builds over five measured rounds on CPUs 0–3. All 30 samples matched the reference scan or inventory hashes. The original module indexing count follows the export filter on the 391 prepared inputs. The original Node and primary analysis passes each parsed all 391 inputs.

| Stage | Parse calls before | Parse calls with reuse | Median parser time with reuse, 1 worker |
| --- | ---: | ---: | ---: |
| Module indexing | 341 | 341 | 100 ms |
| Node summaries | 391 | 254 | 96 ms |
| Primary file analysis | 391 | 226 | 89 ms |

| Workload | Before wall / RSS | With reuse wall / RSS |
| --- | ---: | ---: |
| Raw scan, 1 worker | 3.30 s / 54.7 MiB | 3.14 s / 63.1 MiB |
| Raw scan, 4 workers | 1.61 s / 62.5 MiB | 1.48 s / 71.6 MiB |
| Review inventory, 4 workers | 2.74 s / 75.7 MiB | 2.69 s / 77.0 MiB |

Median one-worker project setup fell from 0.722 s to 0.673 s. The inventory wall-time ranges overlap across the two builds.

### SQL rule matching

The two general `rust-database-query` patterns cover the six former receiver-specific variants. JavaScript, TypeScript, and TSX SQL patterns with a literal member-call name use that name as an additional prefilter. The file's shared call index provides the exact method names, including Prisma's `$queryRawUnsafe` and `$executeRawUnsafe`. When a file needs parser recovery with a different grammar, the scanner uses the text prefilter and normal matching.

Within a language, equivalent SQL patterns share a candidate search even when they name their captures differently. Each rule still resolves its own captures, receiver ownership, and argument roles. The `declarative_patterns_executed` counter counts eligible file-pattern pairs. Subtract `declarative_patterns_reused` to get the number of tree walks.

In the `v2-php-native` fixture, shared searches avoided 24 of 1,048 walks. The Go and Java SQL protection fixtures also exercised shared searches. Each fixture produced byte-identical scan JSON.

Sequelize's two-argument query patterns locate `bind` or `replacements` by key and capture the value at its source location. A later spread or computed key can make an earlier binding uncertain. Query sink evidence remains independent of the parameterization observation.

On pinned Juice Shop, the SQL prefilters and catalog changes reduced declarative tree walks from 7,746 to 5,115. The median one-worker declarative phase fell from 521 ms to 437 ms, including the cost of building the method index. Shared search reuse accounted for zero walks on this corpus.

Both Rust 1.88.0 release builds ran on CPUs 0–3 with one warm-up per workload and five alternating measured pairs. All 30 measured runs matched the reference scan or inventory hashes.

| Workload | Before wall / peak RSS | With SQL changes wall / peak RSS |
| --- | ---: | ---: |
| Raw scan, 1 worker | 3.17 s / 60.4 MiB | 3.00 s / 64.0 MiB |
| Raw scan, 4 workers | 1.48 s / 68.4 MiB | 1.44 s / 71.8 MiB |
| Review inventory, 4 workers | 2.59 s / 73.9 MiB | 2.56 s / 77.3 MiB |

The observed wall-time ranges overlapped for each workload. Median peak RSS increased by 3.4–3.6 MiB.

A separate matcher comparison used the 19 SQL shapes per grammar shared by the original Rust and C# catalogs and the same 391 Juice Shop documents. On pre-parsed trees, both engines admitted 507 file-pattern pairs and returned identical byte ranges for all 30 matches and their captures. Median matching time was 26.6 ms in Rust and 2.47 ms in C# Native AOT at `147339c`. Five alternating process pairs measured seven warm iterations per process. The comparison includes pattern admission and capture collection. It excludes parsing, project setup, and rule-specific analysis.

## Test build footprint

The 15 Go integration targets built 1,412,550,064 bytes of test executables. The combined target built 108,519,680 bytes with the same Rust test profile and debug info disabled. These totals count the executables in Cargo's build messages. They exclude shared dependencies and build intermediates.

After the Go pilot, the same grouping was applied to Java, Kotlin, C#, Node, Python, PHP and Rust. Cargo now discovers **139 engine integration targets**, down from 326. The 195 original modules are compiled in eight suites, with 389 active cases and 11 optional cases. Their test bodies match PR 48. The documented standalone Roslyn targets retain their names.

Use `cargo test -p mehscan-engine --test LANGUAGE` with one of `go`, `java`, `kotlin`, `csharp`, `node`, `python`, `php` or `rust`. Add the old target name as a module filter to select a specific group. For example, `cargo test -p mehscan-engine --test go v2_go_g4::` runs the former Go G4 target.

All 21 historical scan-schema goldens retain their own named test. Python's research tier also owns the frozen pilot-arm comparison and its source-parity check.

## Journal replay

With one JavaScript input and a single journal stream, a native claim followed by an incomplete close produced two journal transactions per generation. Seven warm `state status` calls per measurement gave the following medians.

| Generations | Journal bytes | Status latency |
| ---: | ---: | ---: |
| 1 | 1,603 | 2.25 ms |
| 25 | 42,408 | 2.46 ms |
| 100 | 170,237 | 3.71 ms |
| 250 | 427,037 | 6.53 ms |

A second release-build measurement admitted 16 cited decisions per generation. The benchmark created eight more streams from each baseline, each using claim, plan, record, and close. Each writer ran a separate CLI process against the same journal. All eight closes succeeded in every run.

| Baseline generations | Journal bytes | Median record, one writer | Median record, four writers | Elapsed for eight streams, one / four writers |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 82,392 | 15.2 ms | 28.6 ms | 0.39 / 0.25 s |
| 16 | 1,319,728 | 30.9 ms | 99.0 ms | 0.91 / 0.83 s |
| 33 | 2,722,142 | 64.4 ms | 192.2 ms | 2.13 / 2.08 s |

A follow-up compared the writer at `041e987` with the revised writer on the same 2,722,142-byte starting journal. Each version started from the same bytes three times per concurrency level. The record medians cover 24 calls per configuration. The eight-stream elapsed times are medians across the three runs. Every stream reached its finished state.

| Writers | Record latency, before → after | Waiting for journal locks | Replay and prefix verification inside exclusive lock | Elapsed for eight streams |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 49.17 → 42.61 ms | <0.01 → 0.01 ms | 38.22 → 0.57 ms | 1.55 → 1.37 s |
| 4 | 164.44 → 51.37 ms | 114.85 → 0.03 ms | 37.43 → 1.47 ms | 1.32 → 0.45 s |

Starting at 256 KiB, each writer copies the journal under a shared lock, releases it, and validates that snapshot. Under the exclusive lock it verifies the prefix bytes, replays intervening transactions and then processes the requested operation. Smaller journals keep the single-lock path. The lock-wait column includes both acquisitions. The locked replay column ends before validation and durable append of the new command.

With four writers, validating the prefix outside the lock still took a median 35.56 ms per record. Replay cost grows with history and the existing 512 MiB ceiling still applies. These measurements support shortening the critical section without introducing a second durable state format.

The Rust engine retains its opt-in literal-secret detector. The CLI disables it, the engine crate is unpublished, and a public GitHub code search found no external Cargo manifests referencing `mehscan-engine`. Private and unindexed path dependencies are outside that search.

## Retained and published assessment reads

Reading a nonempty batch now takes three assessment-content queries regardless of its size. One loads the assessments in review order, one loads their questions, and one loads their evidence. Previously, each assessment added two queries. A 1,024-assessment batch went from 2,049 queries to three. Empty batches still take one query.

| CLI workflow | Assessments in batch | Before (`c4d51e9`) | Batched reads |
| --- | ---: | ---: | ---: |
| `memory assessments` | 0 | 18.03 ms | 18.96 ms |
| `memory assessments` | 1 | 17.56 ms | 18.70 ms |
| `memory assessments` | 128 | 26.80 ms | 23.68 ms |
| `memory assessments` | 1,024 | 98.33 ms | 54.04 ms |
| `memory sync context` on a pulled replica | 1,024 | 130.38 ms | 82.80 ms |

These end-to-end medians include process startup, inventory validation and JSON output. Each release binary ran once to warm up, then five times in alternating order. The local fixtures included 2,048 additional assessments outside the selected batch and varied the number of questions and evidence records per assessment. The replica measurement used the same 1,024-assessment batch after staging, pushing to a local Turso sync server and pulling into a separate reader. Sync transport time is excluded.

The complete JSON output matched byte for byte in every comparison, including the published context and its resolution projection. The larger local batch took 45% less time and the published context took 36% less time. Empty and single-assessment reads were about 1 ms slower in this sample.

### Histories with many small publications

For each nonempty publication, `memory sync context` executes four queries to load assessments, questions, evidence and file dependencies. Turso now reuses the compiled statements on the same connection. Each execution binds the selected batch ID and reads the current rows.

| Selected publications | Assessments per publication | Before (`bc496c0`) | With statement reuse |
| ---: | ---: | ---: | ---: |
| 0 | — | 21.61 ms | 20.18 ms |
| 1 | 1 | 20.95 ms | 20.22 ms |
| 32 | 1 | 28.90 ms | 23.12 ms |
| 256 | 1 | 98.19 ms | 40.56 ms |
| 1,024 | 1 | 310.69 ms | 105.03 ms |
| 1 | 1,024 | 83.80 ms | 80.09 ms |

The small-publication fixtures used disposable copies of the pulled replica described above. Each selected publication had one assessment and one file dependency. Sixty-four additional publications belonged to a different stream. The final row used the original large publication as a control.

Both release binaries ran `memory sync context` offline against the same replica and inventory for each fixture. Times are end-to-end medians from five alternating pairs after one warm-up per binary. Complete JSON matched byte for byte across all six fixtures. For 1,024 small publications, elapsed time fell by 66% while returning the same 3.35 MB of context.
