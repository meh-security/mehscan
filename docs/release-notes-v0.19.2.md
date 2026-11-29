# Mehscan 0.19.2

## Scan performance

- JavaScript, TypeScript, and TSX analysis share call, import, and binding indexes across browser, Node API, and filesystem checks. Project indexing and file analysis can reuse parsed documents within an 8 MiB cache budget.
- SQL matching skips files that lack the required method, shares searches for equivalent patterns, and removes six redundant Rust patterns. Sequelize parameterization evidence now recognizes `bind` and `replacements` in any option order.
- On the pinned Juice Shop benchmark, the SQL changes reduced declarative tree walks by 34%. The median one-worker scan went from 3.17 s to 3.00 s. All measured scan and inventory outputs matched the reference hashes.

[Benchmark details](https://github.com/meh-security/mehscan/blob/317e2de/docs/performance.md) · [Full changelog](https://github.com/meh-security/mehscan/compare/v0.19.1...v0.19.2)
