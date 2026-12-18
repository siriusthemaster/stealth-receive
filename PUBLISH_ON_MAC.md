# Publish @ephmoney/stealth-receive

Publishing is a manual step done by Sirius on the Mac mini. Nothing else publishes: CI, the release-check workflow and `scripts/release-reproducible.sh` never run `npm publish`. The version to publish is the one in `package.json`; this note names no fixed version.

```bash
VERSION=$(node -p "require('./package.json').version")
npm whoami                                          # expect: ephemeral_sirius
npm view @ephmoney/stealth-receive versions --json  # $VERSION must not be listed yet
npm pack                                            # writes ephmoney-stealth-receive-$VERSION.tgz
npm publish "./ephmoney-stealth-receive-$VERSION.tgz" --access public
npm view @ephmoney/stealth-receive version          # expect: $VERSION
```

To publish a tarball built from an exact commit instead, run `scripts/release-reproducible.sh` (see [docs/REPRODUCIBLE-RELEASE.md](docs/REPRODUCIBLE-RELEASE.md)) and publish the tarball from `release-artifacts/<short hash>/` after `sha256sum -c SHA256SUMS`.

After publishing, add the version, the publish time, the sha256 of the tarball the registry serves and the source commit to [RELEASES.md](RELEASES.md).
