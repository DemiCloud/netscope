# Dependencies

Read when touching go.mod or building offline.

### Module / dependencies

- No network access during CI. All dependencies must already be in the module
  cache or vendor directory.
- If `golang.org/x/sync` is missing, add a `replace` directive pinning it to
  `v0.10.0` as a workaround until `go mod tidy` can run with network access.
- Use `GONOSUMDB='*'` when running `go mod tidy` in an air-gapped environment.
- Gio (`gioui.org`) has been removed from the project. Do not re-introduce it.
