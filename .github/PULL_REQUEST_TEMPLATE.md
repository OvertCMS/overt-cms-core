## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Related Issue

<!-- Link any related issue, e.g. Fixes #123 -->

## Checklist

- [ ] Commits are signed off with DCO (`git commit -s`) per [CONTRIBUTING.md](https://github.com/OvertCMS/overt-cms-core/blob/main/CONTRIBUTING.md)
- [ ] Preserves pure-Go invariants (`CGO_ENABLED=0`, no `unsafe`, no `init()`, no `context.TODO()`)
- [ ] Formatted with `gofmt` and passes `CGO_ENABLED=0 go build ./...` and `go vet ./...`
- [ ] Passes `go test -race -count=1 ./...` and `golangci-lint run ./...`
- [ ] Updated `internal/openapi/*.json` (and docs) if any HTTP route or schema contract changed
- [ ] Added or updated tests covering the behavior change
