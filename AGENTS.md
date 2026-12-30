# AnonSession TypeScript SDK

Keep the package name `anonsession` and the root, `/client`, and `/server` entry points compatible. Keep runtime dependencies at zero. Document public APIs with JSDoc and update README examples when usage changes.

Use Bun for dependencies and Node.js 24.7+ for tests. Check that `globalThis.localStorage?.setItem` is a function before using browser storage. Keep project secrets and webhook signing secrets on the server.

Run `bun install --frozen-lockfile`, `bun run check`, `bun run test`, `bun run prove`, and `npm pack --dry-run` before shipping. When a local server checkout is available, set `ANONSESSION_ROOT` and run `bun run test:e2e`. Never point integration tests at a hosted service.
