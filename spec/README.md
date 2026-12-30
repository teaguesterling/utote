# The utote spec

Version: see `VERSION` (0.1.0). Not 1.0.0 yet: breaking changes are allowed, and each one gets a line in `CHANGELOG.md`.

- `CONTRACT.md`: every route and rule. Where another document differs, the contract wins.
- `MANIFEST.md`: the manifest format, and the file layout of an export.
- `conformance/`: the suite that any server runs to prove it follows the contract. It uses only the wire protocol.
- `ROADMAP.md`: what the spec may add or change.

## Prove a server

The suite starts the reference server (utotepy) by default:

    bash spec/conformance/run_conformance.sh

To test another server, start it, then give the suite its address and a root token, and tell the script not to start one:

    DS_SKIP_START=1 DS_BASE_URL=http://127.0.0.1:18900 DS_ROOT_TOKEN=<root token> bash spec/conformance/run_conformance.sh

The suite reads the server's profile from `/whoami`. A relay that sends `profile: "relay"` skips the parts a relay does not offer.
