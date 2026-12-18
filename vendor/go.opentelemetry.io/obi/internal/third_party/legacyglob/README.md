# Legacy glob implementation

This directory contains the Go sources and tests from
[github.com/gobwas/glob v0.2.3](https://github.com/gobwas/glob/tree/v0.2.3),
licensed under the [MIT license](LICENSE).
The upstream commit is `5ccd90ef52e1e632236f7326478d4faa74f99438`.
Upstream command-line tools and non-Go assets are omitted.

OBI keeps this implementation private to preserve existing selector behavior
without constraining the glob version selected by Collector distributions or
other Go module consumers. Glob v1 removes APIs used by older Collector
libraries and changes some matching behavior.

Local changes are limited to import paths and replacing three non-constant
`fmt.Fprintf` calls in the test debug helper with `fmt.Fprint` for current Go
vet compatibility. Keep the upstream tests when updating this copy.
