## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue

<!-- Fixes #... -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Security hardening
- [ ] Performance / Auto-improve optimization
- [ ] Documentation / Release

## Verification Checklist

- [ ] `cargo test --workspace` passes with zero warnings
- [ ] `pnpm install --frozen-lockfile && pnpm -r build && pnpm -r test` passes
- [ ] `cargo run --release -p hive-bench` verified (if core/indexing/FL changed)
- [ ] `pnpm hive demo` verified (if API/SDK/forager/CLI changed)
- [ ] Privacy-by-default (`LocalOnly`) and strictly defensive security boundaries preserved
